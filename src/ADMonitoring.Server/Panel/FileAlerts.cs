using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Baza plików jest opcjonalna; null = nieskonfigurowana.</summary>
public sealed record FileFeature(IFileStore? Store);

/// <summary>Folder pod szczególnym nadzorem, np. z wynagrodzeniami: alert, gdy działa w nim ktoś spoza listy dozwolonych.</summary>
public sealed record WatchedFolder
{
    public string Id { get; init; } = "";
    /// <summary>Ścieżka lokalna na serwerze, np. D:\Dane\Kadry.</summary>
    public string Path { get; init; } = "";
    /// <summary>Pełna nazwa serwera; pusta = każdy.</summary>
    public string Server { get; init; } = "";
    public string[] Actions { get; init; } = [];
    /// <summary>Konta i grupy, które mogą tu pracować bez alertu.</summary>
    public AllowedPrincipal[] Allowed { get; init; } = [];
    public string Severity { get; init; } = "high";

    public const string Key = "files.watch";
    public static IReadOnlyList<WatchedFolder> Parse(string? json) { try { return json is null ? [] : JsonSerializer.Deserialize<WatchedFolder[]>(json, Json.Options) ?? []; } catch (JsonException) { return []; } }

    public static Txt? Validate(IReadOnlyList<WatchedFolder> l) =>
        l.Count > 200 ? new Txt("Najwyżej 200 folderów.", "At most 200 folders.")
        : l.Any(w => w.Path is not { Length: >= 3 and <= 1000 } p || !Regex.IsMatch(p, @"^[A-Za-z]:\\")) ? new Txt("Podaj ścieżkę lokalną na serwerze, np. D:\\Dane\\Kadry.", "Enter a local path on the server, e.g. D:\\Data\\HR.")
        : l.Any(w => w.Actions is not { Length: > 0 } || w.Actions.Any(a => FileActions.Code(a) is null)) ? new Txt("Wybierz co najmniej jedno działanie.", "Select at least one action.")
        : l.Any(w => w.Server is not { Length: <= 255 } || w.Allowed is not { Length: <= 50 } || w.Allowed.Any(a => a.Sid is null || !Regex.IsMatch(a.Sid, @"^S-1-[0-9-]{1,180}$")) || w.Severity is not ("critical" or "high" or "medium" or "low")) ? new Txt("Niepoprawny wpis.", "Invalid entry.") : null;

    public bool Covers(FileRow e) =>
        Actions.Contains(e.Action) && (Server.Length == 0 || Server.Equals(e.Server, StringComparison.OrdinalIgnoreCase)) && (Inside(e.Path) || e.Target is not null && Inside(e.Target));
    private bool Inside(string p) { var f = Path.TrimEnd('\\'); return p.StartsWith(f, StringComparison.OrdinalIgnoreCase) && (p.Length == f.Length || p[f.Length] == '\\'); }
}
public sealed record AllowedPrincipal(string Sid, string Name);

/// <summary>
/// Alerty z bazy plików. Osobna pętla i osobna pozycja: zaległości albo awaria bazy plików nie opóźniają alertów o AD.
/// </summary>
public sealed class FileAlertEngine(IPanelStore store, FileFeature feature, AdLookup? ad, ILogger<FileAlertEngine> log) : BackgroundService
{
    private const string PositionKey = "alerts.files.position";
    private const int Page = 5000, Warm = 20_000, MaxPerActor = 20_000;
    private static readonly TimeSpan MaxAge = TimeSpan.FromDays(7);
    private readonly IFileStore files = feature.Store!;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { if (await files.IsReadyAsync(ct) && await store.IsReadyAsync(ct)) while (await RunAsync(DateTime.UtcNow, ct)) { } }
            catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogError(ex, "Alerty plików: błąd, ponowienie za 30 s."); }
            try { await Task.Delay(TimeSpan.FromSeconds(30), ct); } catch (OperationCanceledException) { return; }
        }
    }

    private static readonly HashSet<string> Destructive = [FileActions.Modified, FileActions.Deleted, FileActions.Renamed];
    // ostatnie operacje każdej osoby dla reguł masowych; po starcie odtwarzane z bazy
    private readonly Dictionary<string, List<(long Id, DateTime Time, string Path)>> _recent = [];
    /// <summary>Seria, o której powstał alert. Key się nie zmienia, bo jest w kluczu alertu; spóźnione operacje mogą przesunąć Start wstecz.</summary>
    private sealed class Wave(DateTime key) { public DateTime Key { get; } = key; public DateTime Start { get; set; } = key; public DateTime Last { get; set; } = key; }
    private readonly Dictionary<string, List<Wave>> _waves = [];
    private long _pos = -1;
    private int _failedRuns;

    public async Task<bool> RunAsync(DateTime now, CancellationToken ct)
    {
        var settings = (await store.SettingsAsync(ct)).ToDictionary(s => s.Key, s => s.Value);
        var cfg = AlertRules.All.ToDictionary(r => r.Id, r => AlertEngine.Config(r, settings));
        var mass = new[] { ("files_mass_change", cfg["files_mass_change"], (Func<FileRow, bool>)(e => Destructive.Contains(e.Action))), ("files_mass_read", cfg["files_mass_read"], e => e.Action == FileActions.Read), ("files_denied", cfg["files_denied"], e => e.Action == FileActions.Denied) };
        if (_pos < 0)
        {
            _pos = settings.TryGetValue(PositionKey, out var p) ? long.Parse(p) : 0;
            if (_pos > 0) Remember([.. (await files.NewAsync(Math.Max(0, _pos - Warm), Warm, ct)).Where(e => e.Id <= _pos)], mass);
        }
        var events = await files.NewAsync(_pos, Page, ct); var fresh = events.Where(e => e.Time > now - MaxAge).ToList();
        var failed = 0;
        async Task Unit(string what, Func<Task> run) { try { await run(); } catch (Exception ex) when (!ct.IsCancellationRequested) { failed++; log.LogError(ex, "Alerty plików: błąd przy: {What}.", what); } }

        Remember(fresh, mass);
        foreach (var (rule, c, match) in mass.Where(m => m.Item2.Enabled)) await Unit(rule, () => Mass(rule, c, [.. fresh.Where(match)], now, ct));
        Forget(fresh, mass);
        if (cfg["files_watched"].Enabled) await Unit("obserwowane foldery", () => Watched(fresh, WatchedFolder.Parse(settings.GetValueOrDefault(WatchedFolder.Key)), now, ct));
        if (cfg["files_broad_access"].Enabled) await Unit("szerokie uprawnienia", () => Broad(fresh, now, ct));
        if (cfg["files_audit_off"].Enabled) await Unit("audyt plików", () => AuditOff(fresh, now, ct));
        if (cfg["files_share_changed"].Enabled)
            foreach (var e in fresh.Where(e => e.Action is FileActions.ShareCreated or FileActions.ShareChanged or FileActions.ShareDeleted))
                await Unit($"udział, operacja {e.Id}", () => Raise("files_share_changed", $"{e.Server}|{e.RecordId}|{e.Time.Ticks}", e.Domain, e.Action switch { FileActions.ShareCreated => new($"Nowy udział {e.Path} na {Short(e)}", $"New share {e.Path} on {Short(e)}"), FileActions.ShareDeleted => new($"Usunięty udział {e.Path} na {Short(e)}", $"Share {e.Path} deleted on {Short(e)}"), _ => new Txt($"Zmieniony udział {e.Path} na {Short(e)}", $"Share {e.Path} changed on {Short(e)}") },
                    By(e), e, e.Time, e.Time, 1, new() { ["server"] = e.Server, ["exact"] = e.Path }, now, ct));
        if (events.Count < Page) try { await Health(cfg, now, ct); } catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogError(ex, "Alerty plików: błąd przy sprawdzaniu stanu."); }

        // jak w AlertEngine: dwa ponowienia, potem dalej, żeby jeden zły wpis nie wyłączył alertów na stałe
        if (failed > 0 && _failedRuns < 2) { _failedRuns++; return false; }
        _failedRuns = 0;
        if (events.Count > 0) { await store.SetSettingAsync(new(PositionKey, events[^1].Id.ToString(), "system", now), ct); _pos = events[^1].Id; }
        return events.Count == Page;
    }

    private static string Actor(FileRow e) => e.ActorSid ?? $"{e.ActorDomain}\\{e.ActorName}".ToLowerInvariant();
    private static string Who(FileOp e) => e.ActorName is null ? "?" : string.IsNullOrEmpty(e.ActorDomain) ? e.ActorName : $"{e.ActorDomain}\\{e.ActorName}";
    private static string Short(FileRow e) => e.Server.Split('.')[0].ToUpperInvariant();
    private static string Short(string path) => path.TrimEnd('\\').Split('\\')[^1] is { Length: > 0 } n ? n : path;
    private static Txt By(FileRow e) => new($"Wykonał: {Who(e)}{(e.SourceIp is null ? "" : $" z {e.SourceIp}")}.", $"By {Who(e)}{(e.SourceIp is null ? "" : $" from {e.SourceIp}")}.");

    private Task Raise(string rule, string key, string domain, Txt title, Txt details, FileRow? who, DateTime first, DateTime last, int count, Dictionary<string, string> query, DateTime now, CancellationToken ct, string? severity = null, bool reopen = true) =>
        AlertEngine.RaiseAsync(store, rule, key, domain, title, details, who?.ActorSid, who?.ActorName, first, last, count, new(query) { ["_page"] = "files" }, now, ct, severity, reopen);

    private void Remember(List<FileRow> rows, (string Rule, RuleConfig Config, Func<FileRow, bool> Match)[] mass)
    {
        foreach (var (rule, c, match) in mass)
            foreach (var g in rows.Where(match).GroupBy(e => $"{rule}|{Actor(e)}"))
            {
                if (!_recent.TryGetValue(g.Key, out var l)) _recent[g.Key] = l = [];
                // po błędzie ten sam zakres przychodzi drugi raz
                var known = l.Select(x => x.Id).ToHashSet(); l.AddRange(g.Where(e => !known.Contains(e.Id)).Select(e => (e.Id, e.Time, $"{e.Server}|{e.Path}".ToLowerInvariant())));
                l.Sort((a, b) => a.Time.CompareTo(b.Time));
            }
        if (_recent.Count > 10_000) foreach (var k in _recent.OrderBy(x => x.Value[^1].Time).Take(_recent.Count - 10_000).Select(x => x.Key).ToList()) _recent.Remove(k);
    }

    /// <summary>
    /// Skraca historię, zawsze dopiero po ocenie: przy nadrabianiu zaległości jedna strona obejmuje godziny i cała fala może być starsza niż ostatni wpis.
    /// Granicę liczymy od najstarszej z nowych operacji, bo serwery nadrabiają w różnym tempie i reszta spóźnionej fali może dopiero przyjść.
    /// </summary>
    private void Forget(List<FileRow> rows, (string Rule, RuleConfig Config, Func<FileRow, bool> Match)[] mass)
    {
        foreach (var (rule, c, match) in mass)
            foreach (var g in rows.Where(match).GroupBy(e => $"{rule}|{Actor(e)}"))
            {
                if (!_recent.TryGetValue(g.Key, out var l)) continue;
                var from = g.Min(e => e.Time).AddMinutes(-2 * Math.Max(1, c.Minutes)); l.RemoveAll(x => x.Time < from);
                if (l.Count > MaxPerActor) { var id = l.Select(x => x.Id).Order().ElementAt(l.Count - MaxPerActor); l.RemoveAll(x => x.Id < id); }
            }
    }

    /// <summary>Rozłączne serie, w których liczba różnych plików osiąga próg; dopóki seria trwa, rośnie ten sam alert. Wynik nie zależy od podziału operacji na strony.</summary>
    private static List<(DateTime Start, DateTime Last)> Waves(List<(long Id, DateTime Time, string Path)> l, RuleConfig c)
    {
        var r = new List<(DateTime Start, DateTime Last)>(); var seen = new Dictionary<string, int>(); var window = TimeSpan.FromMinutes(c.Minutes);
        for (int a = 0, b = 0; b < l.Count; b++)
        {
            seen[l[b].Path] = seen.GetValueOrDefault(l[b].Path) + 1;
            while (l[b].Time - l[a].Time > window) { if (--seen[l[a].Path] == 0) seen.Remove(l[a].Path); a++; }
            if (seen.Count < c.Threshold) continue;
            if (r.Count > 0 && l[a].Time <= r[^1].Last + window) r[^1] = (r[^1].Start, l[b].Time); else r.Add((l[a].Time, l[b].Time));
        }
        return r;
    }

    private async Task Mass(string rule, RuleConfig c, List<FileRow> fresh, DateTime now, CancellationToken ct)
    {
        foreach (var all in fresh.GroupBy(Actor))
        {
            var key = $"{rule}|{all.Key}"; if (!_recent.TryGetValue(key, out var l)) continue;
            foreach (var (start, last) in Waves(l, c))
            {
                var g = all.Where(e => e.Time >= start && e.Time <= last).ToList(); if (g.Count == 0) continue;       // seria tylko z wcześniejszych przebiegów
                if (!_waves.TryGetValue(key, out var known)) _waves[key] = known = [];
                var w = known.FirstOrDefault(x => start <= x.Last.AddMinutes(c.Minutes) && last >= x.Start.AddMinutes(-c.Minutes)); if (w is null) known.Add(w = new(start));
                if (start < w.Start) w.Start = start; if (last > w.Last) w.Last = last;
                var to = w.Last.AddSeconds(1); var e = g[0];
                string[] acts = rule switch { "files_mass_change" => [.. Destructive], "files_mass_read" => [FileActions.Read], _ => [FileActions.Denied] };
                var q = new FileQuery { Domains = [.. g.Select(x => x.Domain).Distinct()], From = w.Start, To = to, Actions = acts, ActorSid = e.ActorSid, Actor = e.ActorSid is null ? Who(e) : null };
                var top = (await files.TopAsync(q, "actor", 1, ct)).FirstOrDefault(); if (top is null) continue;
                var n = top.Files; var where = string.Join(", ", g.Select(x => $"{Short(x)}: {Folder(x.Path)}").Distinct().Take(5));
                var title = rule switch
                {
                    "files_mass_change" => new Txt($"{Who(e)}: masowa zmiana lub usuwanie, plików: {n}", $"{Who(e)}: mass change or deletion, files: {n}"),
                    "files_mass_read" => new Txt($"{Who(e)}: masowy odczyt, plików: {n}", $"{Who(e)}: mass read, files: {n}"),
                    _ => new Txt($"{Who(e)}: odmowy dostępu, plików: {n}", $"{Who(e)}: access denied, files: {n}"),
                };
                await Raise(rule, $"{all.Key}|{w.Key:yyyyMMddHHmmss}", e.Domain, title, new Txt("Foldery: ", "Folders: ") + where + ". " + By(e), e, w.Start, w.Last, (int)Math.Min(int.MaxValue, top.Count),
                    new() { ["actorSid"] = e.ActorSid ?? "", ["actor"] = e.ActorSid is null ? Who(e) : "", ["action"] = string.Join(',', acts), ["from"] = w.Start.AddSeconds(-1).ToString("O"), ["to"] = to.ToString("O") }, now, ct);
            }
        }
        foreach (var (k, v) in _waves.ToList()) { v.RemoveAll(x => x.Last < now - MaxAge); if (v.Count == 0) _waves.Remove(k); }
    }
    private static string Folder(string p) => p.LastIndexOf('\\') is > 0 and var i ? p[..i] : p;

    private readonly Dictionary<string, (DateTime Until, HashSet<string> Groups)> _groups = [];
    private async Task<HashSet<string>> Groups(string sid, CancellationToken ct)
    {
        if (_groups.TryGetValue(sid, out var c) && c.Until > DateTime.UtcNow) return c.Groups;
        HashSet<string> r = [];
        // bez katalogu i AD alert powstaje: lepszy zbędny niż przemilczany
        if (sid.StartsWith("S-1-5-21-", StringComparison.Ordinal))
        {
            // zsynchronizowany katalog zna wszystkie domeny, AD na żywo tylko domenę logowania
            if ((await store.DirectoryBySidAsync([sid], ct)).FirstOrDefault(o => o.DeletedAt is null) is { } o) r = [.. (await DirectoryApi.Parents(store, o, ct)).Select(g => g.Sid).OfType<string>()];
            try { if (ad is not null && (await Task.Run(() => ad.Find(sid), ct))?.Groups is { } live) r.UnionWith(live); }
            catch (Exception ex) when (ex is System.DirectoryServices.Protocols.DirectoryException or ArgumentException) { log.LogWarning("Alerty plików: nie udało się sprawdzić grup {Sid} w AD: {Error}", sid, ex.Message); }
        }
        if (_groups.Count > 5000) _groups.Clear();
        _groups[sid] = (DateTime.UtcNow.AddMinutes(10), r); return r;
    }

    private async Task Watched(List<FileRow> fresh, IReadOnlyList<WatchedFolder> folders, DateTime now, CancellationToken ct)
    {
        foreach (var w in folders)
            foreach (var g in fresh.Where(w.Covers).GroupBy(e => (Actor: Actor(e), e.Action, Day: e.Time.Date)))
            {
                var e = g.First(); var sid = e.ActorSid ?? "";
                if (w.Allowed.Any(a => a.Sid == sid) || w.Allowed.Length > 0 && await Groups(sid, ct) is { Count: > 0 } mine && w.Allowed.Any(a => mine.Contains(a.Sid))) continue;
                var q = new FileQuery { Domains = [e.Domain], From = g.Key.Day, To = g.Key.Day.AddDays(1), Folder = w.Path, Server = w.Server, Actions = [e.Action], ActorSid = e.ActorSid, Actor = e.ActorSid is null ? Who(e) : null };
                var top = (await files.TopAsync(q, "actor", 1, ct)).FirstOrDefault(); var n = top?.Files ?? g.Select(x => x.Path).Distinct().Count();
                var verb = Verb(e.Action);
                await Raise("files_watched", $"{w.Id}|{g.Key.Actor}|{e.Action}|{g.Key.Day:yyyyMMdd}", e.Domain, new($"{Who(e)}: {verb.Pl} w {Short(w.Path)}", $"{Who(e)}: {verb.En} in {Short(w.Path)}"),
                    new Txt($"{w.Path} na {Short(e)}, plików: {n}. Np. {string.Join(", ", g.Select(x => Short(x.Path)).Distinct().Take(5))}. ", $"{w.Path} on {Short(e)}, files: {n}. E.g. {string.Join(", ", g.Select(x => Short(x.Path)).Distinct().Take(5))}. ") + By(e),
                    e, g.Min(x => x.Time), g.Max(x => x.LastTime), (int)Math.Min(int.MaxValue, top?.Count ?? g.Count()), new() { ["folder"] = w.Path, ["server"] = w.Server, ["actorSid"] = sid, ["action"] = e.Action, ["from"] = g.Key.Day.ToString("O"), ["to"] = g.Key.Day.AddDays(1).ToString("O") }, now, ct, w.Severity);
            }
    }

    public static Txt Verb(string action) => action switch
    {
        FileActions.Created => new("utworzenie", "create"), FileActions.Modified => new("zmiana", "change"), FileActions.Deleted => new("usunięcie", "delete"), FileActions.Renamed => new("zmiana nazwy lub przeniesienie", "rename or move"), FileActions.Read => new("odczyt", "read"),
        FileActions.Denied => new("odmowa dostępu", "access denied"), FileActions.Permissions => new("zmiana uprawnień", "permission change"), FileActions.Owner => new("zmiana właściciela", "owner change"), FileActions.Audit => new("zmiana audytu", "audit change"),
        FileActions.ShareCreated => new("nowy udział", "share created"), FileActions.ShareChanged => new("zmiana udziału", "share changed"), FileActions.ShareDeleted => new("usunięcie udziału", "share deleted"), _ => new("wyczyszczenie dziennika", "log cleared"),
    };

    /// <summary>Everyone, Anonymous, Authenticated Users, Interactive, Network, Users, Guests i Domain Users/Guests/Computers.</summary>
    public static bool IsBroad(string sid) => sid is "S-1-1-0" or "S-1-5-7" or "S-1-5-11" or "S-1-5-4" or "S-1-5-2" or "S-1-5-32-545" or "S-1-5-32-546" || Regex.IsMatch(sid, @"-(513|514|515)$");
    public static (string? Old, string? New) Descriptors(string? detail)
    {
        try { using var d = JsonDocument.Parse(detail ?? "{}"); string? S(string n) => d.RootElement.ValueKind == JsonValueKind.Object && d.RootElement.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null; return (S("oldSd"), S("newSd")); } catch (JsonException) { return default; }
    }

    private async Task Broad(List<FileRow> fresh, DateTime now, CancellationToken ct)
    {
        foreach (var e in fresh.Where(e => e.Action is FileActions.Permissions or FileActions.ShareChanged))
        {
            var (old, cur) = Descriptors(e.Detail); if (old is null || cur is null || !cur.Contains("D:", StringComparison.Ordinal)) continue;
            var dom = e.ActorSid?.StartsWith("S-1-5-21-", StringComparison.Ordinal) == true ? e.ActorSid[..e.ActorSid.LastIndexOf('-')] : null;
            List<AceChange> Bad(bool en) => [.. FileAcl.Diff(old, cur, dom, en).Where(a => a is { Added: true, Allow: true, Inherited: false } && IsBroad(a.Trustee))];
            var bad = Bad(false); if (bad.Count == 0) continue;
            string List(bool en) => string.Join("; ", Bad(en).Select(b => $"{WellKnownSids.Name(b.Trustee, en) ?? b.Trustee}: {b.Rights}")); var share = e.Action == FileActions.ShareChanged;
            await Raise("files_broad_access", $"{e.Server}|{e.RecordId}|{e.Time.Ticks}", e.Domain, share ? new($"Udział {e.Path} otwarty dla szerokiej grupy", $"Share {e.Path} opened to a broad group") : new($"{Short(e.Path)} otwarty dla szerokiej grupy", $"{Short(e.Path)} opened to a broad group"),
                new Txt($"{e.Path} na {Short(e)}. {List(false)}. ", $"{e.Path} on {Short(e)}. {List(true)}. ") + By(e), e, e.Time, e.Time, 1, new() { ["server"] = e.Server, ["exact"] = e.Path, ["action"] = e.Action }, now, ct, share ? "medium" : null);      // przy udziale dostęp ograniczają jeszcze uprawnienia NTFS
        }
    }

    private async Task AuditOff(List<FileRow> fresh, DateTime now, CancellationToken ct)
    {
        foreach (var e in fresh.Where(e => e.Action == FileActions.LogCleared))
            await Raise("files_audit_off", $"{e.Server}|{e.RecordId}|{e.Time.Ticks}", e.Domain, new($"Wyczyszczono dziennik Security na {Short(e)}", $"Security log cleared on {Short(e)}"), By(e), e, e.Time, e.Time, 1, new() { ["server"] = e.Server, ["action"] = e.Action }, now, ct, "critical");
        // Set-Acl w skrypcie potrafi zdjąć audyt z wielu plików naraz; jeden alert na osobę, serwer i godzinę
        foreach (var g in fresh.Where(e => e.Action == FileActions.Audit && Descriptors(e.Detail) is var (o, n) && o is not null && n is not null && FileAcl.AuditReduced(o, n)).GroupBy(e => $"{e.Server}|{Actor(e)}|{e.Time:yyyyMMddHH}"))
        {
            var e = g.First(); var h = new DateTime(e.Time.Year, e.Time.Month, e.Time.Day, e.Time.Hour, 0, 0, DateTimeKind.Utc);
            await Raise("files_audit_off", g.Key, e.Domain, new($"Ograniczony audyt plików na {Short(e)}", $"File auditing reduced on {Short(e)}"), Txt.Same(string.Join(", ", g.Select(x => x.Path).Distinct().Take(5))) + ". " + By(e), e, g.Min(x => x.Time), g.Max(x => x.Time), g.Count(),
                new() { ["server"] = e.Server, ["action"] = FileActions.Audit, ["from"] = h.ToString("O"), ["to"] = h.AddHours(1).ToString("O") }, now, ct);
        }
    }

    private async Task Health(Dictionary<string, RuleConfig> cfg, DateTime now, CancellationToken ct)
    {
        var agents = await files.StatusAsync(ct);
        if (cfg["agent_problem"].Enabled) foreach (var a in agents) await AlertEngine.AgentAsync(store, a, FileOp.DomainOf(a.Agent), true, now, ct);
        if (cfg["files_server_silent"] is { Enabled: true } c && agents.Any(a => a.SentAt > now.AddMinutes(-5) && a.QueuedBatches < 10))
            foreach (var s in (await files.ServersAsync(ct)).Where(s => s.LastEventTime < now.AddHours(-c.Threshold) && s.LastEventTime > now.AddDays(-60)))
                await Raise("files_server_silent", $"{s.Name}|{s.LastEventTime:yyyyMMddHHmm}", s.Domain, new($"{s.Name}: brak zdarzeń z plików", $"{s.Name}: no file events"),
                    new($"Ostatnia operacja: {s.LastEventTime:yyyy-MM-dd HH:mm} UTC. Sprawdź, czy działa WinRM oraz audyt (GPO i SACL).", $"Last operation: {s.LastEventTime:yyyy-MM-dd HH:mm} UTC. Check WinRM and auditing (GPO and SACL)."), null, s.LastEventTime, now, 1, new() { ["server"] = s.Name }, now, ct, reopen: false);     // trwająca cisza to ten sam stan, nie nowe zdarzenie
    }
}

/// <summary>Uprawnienia do plików i udziałów. Bity maski znaczą tu co innego niż w AD, więc nie używamy nazw z Sddl.</summary>
public static partial class FileAcl
{
    [GeneratedRegex(@"\(([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^;()]*);([^()]*?)\)")] private static partial Regex Ace();
    private static readonly Dictionary<string, uint> Rights = new()
    {
        ["FA"] = 0x1f01ff, ["FR"] = 0x120089, ["FW"] = 0x120116, ["FX"] = 0x1200a0, ["GA"] = 0x1f01ff, ["GR"] = 0x120089, ["GW"] = 0x120116, ["GX"] = 0x1200a0, ["SD"] = 0x10000, ["RC"] = 0x20000, ["WD"] = 0x40000, ["WO"] = 0x80000,
        ["CC"] = 1, ["DC"] = 2, ["LC"] = 4, ["SW"] = 8, ["RP"] = 0x10, ["WP"] = 0x20, ["DT"] = 0x40, ["LO"] = 0x80, ["CR"] = 0x100,
    };
    public static uint Mask(string s)
    {
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return uint.TryParse(s.AsSpan(2), System.Globalization.NumberStyles.HexNumber, null, out var m) ? m : 0;
        uint r = 0; for (var i = 0; i + 1 < s.Length; i += 2) r |= Rights.GetValueOrDefault(s.Substring(i, 2)); return r;
    }
    public static Txt Name(uint m)
    {
        // prawa ogólne z wpisów „tylko dla obiektów podrzędnych”
        if ((m & 0x10000000) != 0) m |= 0x1f01ff; if ((m & 0x80000000) != 0) m |= 0x120089; if ((m & 0x40000000) != 0) m |= 0x120116; if ((m & 0x20000000) != 0) m |= 0x1200a0;
        if ((m & 0x1f01ff) == 0x1f01ff) return new("pełna kontrola", "full control");
        var l = new List<Txt>();
        if ((m & 0x1301bf) == 0x1301bf) l.Add(new("modyfikacja", "modify"));
        else { if ((m & 1) != 0) l.Add(new("odczyt", "read")); if ((m & 6) != 0) l.Add(new("zapis", "write")); if ((m & 0x10000) != 0) l.Add(new("usuwanie", "delete")); }
        if ((m & 0x40) != 0) l.Add(new("usuwanie zawartości", "delete contents")); if ((m & 0x40000) != 0) l.Add(new("zmiana uprawnień", "change permissions")); if ((m & 0x80000) != 0) l.Add(new("przejęcie własności", "take ownership"));
        return l.Count == 0 ? new("prawa specjalne", "special rights") : new(string.Join(", ", l.Select(x => x.Pl)), string.Join(", ", l.Select(x => x.En)));
    }

    /// <summary>Część D: albo S: deskryptora: wpisy (rodzaj, flagi, maska, konto).</summary>
    private static List<(string Type, string Flags, uint Mask, string Sid)> Aces(string sd, char part, string? domain)
    {
        var i = part == 'S' ? sd.LastIndexOf("S:", StringComparison.Ordinal) : sd.IndexOf("D:", StringComparison.Ordinal); if (i < 0) return [];
        var end = part == 'S' ? sd.Length : Regex.Match(sd[i..], @"(?<=^D:[^(]*(\([^)]*\))*)S:") is { Success: true } m ? i + m.Index : sd.Length;
        return [.. Ace().Matches(sd[i..end]).Select(x => (x.Groups[1].Value, x.Groups[2].Value, Mask(x.Groups[3].Value), Sddl.Sid(x.Groups[6].Value, domain)))];
    }

    public static IReadOnlyList<AceChange> Diff(string? before, string? after, string? domain, bool en)
    {
        if (before is null || after is null) return [];
        // „ID” i kolejność flag nie zmieniają prawa; wpis zostaje ten sam, gdy konto, rodzaj i maska są te same
        static (string, uint, string, bool) K((string Type, string Flags, uint Mask, string Sid) a) => (a.Type, a.Mask, a.Sid, a.Flags.Contains("ID"));
        var a = Aces(before, 'D', domain).Select(K).ToHashSet(); var b = Aces(after, 'D', domain).Select(K).ToHashSet();
        AceChange One((string Type, uint Mask, string Sid, bool Inherited) x, bool added) => new(added, x.Type.Contains('A'), x.Sid, Name(x.Mask).For(en), x.Inherited, added && x.Type.Contains('A') && FileAlertEngine.IsBroad(x.Sid));
        var o = Regex.Match(before, @"^O:(.+?)(?=[GDS]:|$)").Groups[1].Value; var n = Regex.Match(after, @"^O:(.+?)(?=[GDS]:|$)").Groups[1].Value;
        AceChange[] owner = o.Length > 0 && n.Length > 0 && o != n ? [new(true, true, Sddl.Sid(n, domain), new Txt("właściciel", "owner").For(en), false, false)] : [];
        return [.. owner.Concat(b.Except(a).Select(x => One(x, true)).Concat(a.Except(b).Select(x => One(x, false))).OrderBy(x => x.Inherited).ThenByDescending(x => x.Added))];
    }

    /// <summary>Czy po zmianie jakieś konto jest audytowane w węższym zakresie niż przedtem.</summary>
    public static bool AuditReduced(string before, string after)
    {
        static Dictionary<(string, char), uint> Sum(string sd) => Aces(sd, 'S', null).Where(a => a.Type == "AU").SelectMany(a => new[] { ("SA", 'S'), ("FA", 'F') }.Where(f => a.Flags.Contains(f.Item1)).Select(f => (Key: (a.Sid, f.Item2), a.Mask))).GroupBy(x => x.Key).ToDictionary(g => g.Key, g => g.Aggregate(0u, (m, x) => m | x.Mask));
        var now = Sum(after); return Sum(before).Any(x => (x.Value & ~now.GetValueOrDefault(x.Key)) != 0);
    }
}
