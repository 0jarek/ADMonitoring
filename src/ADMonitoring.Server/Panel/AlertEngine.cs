using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Co 30 s sprawdza nowe eventy. Pozycję trzyma w ustawieniach panelu; klucz alertu nie dopuszcza powtórzeń.</summary>
public sealed partial class AlertEngine(IPanelStore store, NameResolver names, ILogger<AlertEngine> log) : BackgroundService
{
    private const string PositionKey = "alerts.position";
    private static readonly TimeSpan MaxAge = TimeSpan.FromDays(7);     // przy wczytywaniu starej historii nie zalewamy alertami

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { while (await RunAsync(DateTime.UtcNow, ct)) { } }
            catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogError(ex, "Alerty: błąd, ponowienie za 30 s."); }
            try { await Task.Delay(TimeSpan.FromSeconds(30), ct); } catch (OperationCanceledException) { return; }
        }
    }

    public static RuleConfig Config(RuleInfo r, IReadOnlyDictionary<string, string> s)
    {
        var d = new RuleConfig(true, r.DefaultThreshold, r.DefaultMinutes);
        return s.TryGetValue("rule." + r.Id, out var v) ? JsonSerializer.Deserialize<RuleConfig>(v, Json.Options) ?? d : d;
    }

    private long _confirmed = -1;
    private int _failedRuns;
    private readonly HashSet<string> _invalid = [];

    /// <summary>
    /// Zwraca true, gdy zostały kolejne eventy do sprawdzenia. Każdy event i każda reguła liczą się osobno: błąd jednej nie zatrzymuje
    /// reszty. Po błędzie ten sam zakres sprawdzamy jeszcze dwa razy (baza mogła na chwilę zniknąć), a potem idziemy dalej,
    /// bo inaczej jeden zły event wyłączyłby wszystkie alerty na stałe.
    /// </summary>
    public async Task<bool> RunAsync(DateTime now, CancellationToken ct)
    {
        var failed = 0;
        async Task Unit(string what, Func<Task> run)
        {
            try { await run(); }
            catch (Exception ex) when (!ct.IsCancellationRequested) { failed++; log.LogError(ex, "Alerty: błąd przy: {What}.", what); }
        }

        var all = await store.SettingsAsync(ct); var settings = all.ToDictionary(s => s.Key, s => s.Value);
        var custom = CustomRules.Parse(all).Where(r => r.Enabled).ToList();
        foreach (var r in custom.Where(r => CustomRules.Validate(r) is not null && _invalid.Add($"{r.Id}|{r.UpdatedAt:O}"))) log.LogWarning("Reguła własna {Name} ({Id}) jest niepoprawna i nie działa: {Error}", r.Name, r.Id, CustomRules.Validate(r)!.Value.Pl);
        custom.RemoveAll(r => CustomRules.Validate(r) is not null);
        var cfg = AlertRules.All.ToDictionary(r => r.Id, r => Config(r, settings));
        var pos = _confirmed >= 0 ? _confirmed : settings.TryGetValue(PositionKey, out var p) ? long.Parse(p) : 0;
        var events = await store.NewEventsAsync(pos, 2000, ct);

        var domains = await store.DomainsAsync(ct);
        var dcs = await DomainControllers.NamesAsync(store, domains, ct);
        var gpos = await names.AllGposAsync(ct);

        var fresh = events.Where(e => e.Time > now - MaxAge).ToList();
        foreach (var e in fresh)
            await Unit($"event {e.Id} ({e.EventId}, {e.Computer})", async () =>
            {
                foreach (var h in SingleEventRules.Check(e, dcs, id => gpos.GetValueOrDefault(id)?.Name).Where(h => cfg[h.Rule].Enabled))
                    await Raise(h.Rule, h.Key, e.Domain, h.Title, h.Details, h.SubjectSid, h.SubjectName, e.Time, e.Time, 1, h.Query, now, ct, h.Severity);
            });
        if (cfg["gpo_sensitive"].Enabled || cfg["gpo_bypass"].Enabled)
            foreach (var e in fresh.Where(e => e.EventId == GpoContent.EventId && e.CorrelationId is not null && GpoHistory.Trusted(e, dcs)).DistinctBy(e => e.CorrelationId))
                await Unit($"treść GPO, event {e.Id}", () => Gpo(e, dcs, cfg, now, ct));
        if (cfg["dangerous_acl"].Enabled) await Acl(fresh, domains, Unit, now, ct);
        if (cfg["cert_impersonation"].Enabled || cfg["cert_powerful"].Enabled) await Unit("certyfikaty", () => Certificates(fresh, domains, dcs, cfg, Unit, now, ct));
        if (fresh.Count > 0) await Thresholds(fresh, cfg, Unit, now, ct);
        if (fresh.Count > 0 && custom.Count > 0) await Unit("reguły własne", () => Custom(custom, fresh, dcs, Unit, now, ct));
        if (events.Count < 2000 && cfg["cert_template_risk"].Enabled) try { await PkiRisks(domains, settings, now, ct); } catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogError(ex, "Alerty: błąd przy ocenie szablonów certyfikatów."); }
        // stan agentów liczymy co przebieg od nowa, więc błąd tutaj nie wstrzymuje pozycji
        if (events.Count < 2000) try { await Health(cfg, dcs, now, ct); } catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogError(ex, "Alerty: błąd przy sprawdzaniu stanu agentów."); }

        if (failed > 0 && _failedRuns < 2) { _failedRuns++; return false; }
        if (failed > 0) log.LogError("Alerty: po trzech próbach pominięto {Count} błędów dla eventów o id {From}-{To}. Powód jest we wcześniejszych wpisach.", failed, events[0].Id, events[^1].Id);
        _failedRuns = 0;
        if (events.Count > 0) { await store.SetSettingAsync(new(PositionKey, events[^1].Id.ToString(), "system", now), ct); _confirmed = events[^1].Id; }
        return events.Count == 2000;
    }

    private Task Raise(string rule, string key, string domain, Txt title, Txt details, string? sid, string? name, DateTime first, DateTime last, int count, Dictionary<string, string> query, DateTime now, CancellationToken ct, string? severity = null, bool reopen = true) =>
        RaiseAsync(store, rule, key, domain, title, details, sid, name, first, last, count, query, now, ct, severity, reopen);
    internal static Task RaiseAsync(IPanelStore store, string rule, string key, string domain, Txt title, Txt details, string? sid, string? name, DateTime first, DateTime last, int count, Dictionary<string, string> query, DateTime now, CancellationToken ct, string? severity = null, bool reopen = true) =>
        store.RaiseAlertAsync(new()
        {
            Id = Guid.NewGuid().ToString("N"), DedupeKey = DedupeKey($"{rule}|{key}"), Rule = rule, Severity = severity ?? AlertRules.Get(rule).Severity, Domain = domain, Title = title.Pl, Details = details.Pl, TitleEn = title.En, DetailsEn = details.En, SubjectSid = sid?.Clip(190), SubjectName = name?.Clip(1000),
            FirstEvent = first, LastEvent = last, EventCount = count, Query = JsonSerializer.Serialize(query.Where(x => x.Value.Length > 0).ToDictionary(), Json.Options), CreatedAt = now, UpdatedAt = now,
        }, ct, reopen);

    /// <summary>SPN i DN w kluczu bywają długie, a indeks nie: SQL Server mieści 850 znaków, PostgreSQL ok. 2700 bajtów. Długi klucz zastępuje skrót.</summary>
    internal static string DedupeKey(string k) => k.Length <= 850 && Encoding.UTF8.GetByteCount(k) <= 2600 ? k : $"{k.Clip(200)}|{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(k)))}";

    private async Task Acl(List<EventFull> events, IReadOnlyList<DomainRow> domains, Func<string, Func<Task>, Task> unit, DateTime now, CancellationToken ct)
    {
        foreach (var g in events.Where(e => e is { EventId: 5136, ValueChange: "added", CorrelationId: not null } && string.Equals(e.Attribute, "nTSecurityDescriptor", StringComparison.OrdinalIgnoreCase)).GroupBy(e => (e.CorrelationId, e.ObjectGuid)))
        {
            var e = g.First();
            await unit($"uprawnienia, event {e.Id}", () => One(e));
        }
        async Task One(EventFull e)
        {
            var all = await store.EventsAsync(new() { Domains = [e.Domain], CorrelationId = e.CorrelationId, ObjectGuid = e.ObjectGuid, From = e.Time.AddMinutes(-5), To = e.Time.AddMinutes(5) }, null, 50, false, ct);
            var before = all.FirstOrDefault(x => x.ValueChange == "deleted" && x.Attribute == e.Attribute)?.AttributeValue;
            if (before is null) return;       // bez starej wartości nie wiadomo, co jest nowe
            var dom = domains.FirstOrDefault(d => d.Domain == e.Domain);
            List<AceChange> Bad(bool en) => [.. Sddl.Diff(before, e.AttributeValue, dom?.Sid, en).Where(c => c.Critical && !c.Inherited && !c.Trustee.EndsWith("-512") && !c.Trustee.EndsWith("-519") && c.Trustee is not "S-1-5-18" and not "S-1-5-32-544")];
            var bad = Bad(false);
            if (bad.Count == 0) return;
            var trustees = (await store.DirectoryBySidAsync([.. bad.Select(b => b.Trustee).Distinct()], ct)).GroupBy(x => x.Sid!).ToDictionary(x => x.Key, x => x.First().SamName ?? x.First().Name);
            var obj = e.ObjectDn?.Split(',')[0].Split('=')[^1];
            string List(bool en) => string.Join("; ", Bad(en).Select(b => $"{trustees.GetValueOrDefault(b.Trustee, WellKnownSids.Name(b.Trustee, en) ?? b.Trustee)}: {b.Rights}"));
            await Raise("dangerous_acl", $"{e.CorrelationId}|{e.ObjectGuid}", e.Domain, new($"Uprawnienia do {obj}", $"Permissions on {obj}"),
                new($"{e.ObjectDn}. {List(false)}. Wykonał: {e.ActorDomain}\\{e.ActorName}.", $"{e.ObjectDn}. {List(true)}. By {e.ActorDomain}\\{e.ActorName}."),
                bad[0].Trustee, trustees.GetValueOrDefault(bad[0].Trustee), e.Time, e.Time, 1, new() { ["correlationId"] = e.CorrelationId! }, now, ct);
        }
    }

    /// <summary>Części jednej treści mogą przyjść w dwóch przebiegach; alarm powstaje przy tej, która ją domyka.</summary>
    private async Task Gpo(EventFull e, HashSet<string> dcs, Dictionary<string, RuleConfig> cfg, DateTime now, CancellationToken ct)
    {
        if (NameResolver.GpoId(e.ObjectDn) is not { } id) return;
        var all = GpoContent.Snapshots((await store.GpoContentAsync(e.Domain, e.ObjectDn!, e.Time.AddMinutes(5), 200, ct)).Where(x => GpoHistory.Trusted(x, dcs)));
        if (GpoContent.Changes(all).FirstOrDefault(c => c.Id == e.CorrelationId) is not { } c) return;
        var diffs = c.Diffs.Where(d => c.Bypass || d.Sensitive).ToList(); var name = all.First(s => s.Id == c.Id).Name; var rule = c.Bypass && cfg["gpo_bypass"].Enabled ? "gpo_bypass" : "gpo_sensitive";
        if (diffs.Count == 0 || !cfg[rule].Enabled || c.Reason == "deleted") return;
        var who = (await GpoHistory.WhoAsync(store, e.Domain, id, [c], ct))[c.Id]; var by = string.Join(", ", who.Select(w => string.IsNullOrEmpty(w.Domain) ? w.Name : $"{w.Domain}\\{w.Name}"));
        var text = await GpoHistory.SidNamesAsync(names, diffs.Take(5).SelectMany(d => new[] { d.Name, d.Before, d.After }), ct);
        string One(GpoDiff d) => $"{text(d.Name)}: {(d.Before is null ? "" : text(d.Before)!.Clip(150) + " → ")}{(d.After is null ? "∅" : text(d.After)!.Clip(150))}"; var list = string.Join("; ", diffs.Take(5).Select(One)) + (diffs.Count > 5 ? "; …" : "");
        await Raise(rule, $"{e.Domain}|{c.Id}", e.Domain, rule == "gpo_bypass" ? new($"Pliki GPO {name} zmienione poza edytorem", $"GPO {name} files changed outside the editor") : new($"GPO {name}: groźna zmiana ustawień", $"GPO {name}: sensitive settings change"),
            new($"{list}. {(by.Length > 0 ? "Wersję GPO podnosił: " + by : "Nie ma zdarzenia AD, które wskazuje wykonawcę")}.", $"{list}. {(by.Length > 0 ? "GPO version raised by: " + by : "No AD event points to the actor")}."),
            who.FirstOrDefault()?.Sid, who.FirstOrDefault()?.Name, c.Time, c.Time, 1, new() { ["category"] = "gpo", ["text"] = id, ["domain"] = e.Domain }, now, ct);
    }

    private static readonly int[] FailIds = [4625, 4771, 4776, 4768];

    // hasło było dobre albo nikt go nie sprawdzał: wygasłe, do zmiany, zegar, godziny i stacje logowania, brak prawa logowania, zapora uwierzytelniania, szyfrowanie
    private static readonly HashSet<string> NotGuessing = new(StringComparer.OrdinalIgnoreCase) { "0xc0000071", "0xc0000224", "0xc0000133", "0xc000006f", "0xc0000070", "0xc000015b", "0xc0000413", "0x17", "0x25", "0xe" };
    private static bool IsWrongPassword(EventRow e) => e.Status is null || !NotGuessing.Contains(e.Status);
    private const int MaxWindow = 50_000;

    /// <summary>Okno liczymy wstecz od nowych eventów, a nie od teraz, więc reguły działają tak samo po przerwie w łączności.</summary>
    private async Task Thresholds(List<EventFull> fresh, Dictionary<string, RuleConfig> cfg, Func<string, Func<Task>, Task> unit, DateTime now, CancellationToken ct)
    {
        foreach (var dom in fresh.GroupBy(e => e.Domain).Where(g => g.Key.Length > 0))
        {
            var fails = dom.Where(e => e.Category == Categories.Logon && !e.Success && FailIds.Contains(e.EventId) && IsWrongPassword(e)).ToList();
            async Task<List<EventRow>> Window(EventQuery q)
            {
                var all = new List<EventRow>(); Cursor? at = null;
                while (true)
                {
                    var page = await store.EventsAsync(q, at, 5000, false, ct); all.AddRange(page);
                    if (page.Count < 5000) return all;
                    if (all.Count >= MaxWindow) { log.LogWarning("Alerty: w oknie jest ponad {Max} eventów ({Domain}), liczę tylko najnowsze.", MaxWindow, dom.Key); return all; }
                    at = new(page[^1].Time, page[^1].Id);
                }
            }

            if (fails.Count > 0) await unit($"błędne hasła, {dom.Key}", async () =>
            {
                var c = cfg["password_spray"]; var b = cfg["brute_force"]; var from = fails.Min(e => e.Time).AddMinutes(-Math.Max(c.Minutes, b.Minutes));
                var w = (await Window(new() { Domains = [dom.Key], From = from, To = fails.Max(e => e.Time).AddSeconds(1), EventIds = FailIds, Success = false })).Where(IsWrongPassword).OrderBy(e => e.Time).ToList();
                // ten sam błąd zapisuje kilka eventów (4625 + 4771/4776), więc próba = konto i sekunda
                if (c.Enabled)
                    foreach (var src in w.Where(e => e.ActorName is not null).GroupBy(e => Source(e)))
                        foreach (var win in Windows([.. src], c.Minutes, x => x.Select(e => e.ActorName!.ToLowerInvariant()).Distinct().Count() >= c.Threshold))
                        {
                            var n = win.Select(e => e.ActorName!.ToLowerInvariant()).Distinct().Count();
                            await Raise("password_spray", $"{dom.Key}|{src.Key}|{win[0].Time:yyyyMMddHH}", dom.Key, new($"Błędne hasła dla {n} kont ze źródła {src.Key}", $"Wrong passwords for {n} accounts from {src.Key}"), new Txt("Konta: ", "Accounts: ") + $"{string.Join(", ", win.Select(e => e.ActorName).Distinct(StringComparer.OrdinalIgnoreCase).Take(15))}{(n > 15 ? "…" : "")}", null, src.Key, win[0].Time, win[^1].Time, n, Range(win, new() { ["category"] = "logon", ["success"] = "false", ["domain"] = dom.Key }), now, ct);
                        }
                if (b.Enabled)
                    foreach (var acc in w.Where(e => e.ActorName is not null).GroupBy(e => e.ActorSid ?? e.ActorName!.ToLowerInvariant()))
                        foreach (var win in Windows([.. acc.DistinctBy(e => e.Time.Ticks / TimeSpan.TicksPerSecond)], b.Minutes, x => x.Count >= b.Threshold))
                            await Raise("brute_force", $"{dom.Key}|{acc.Key}|{win[0].Time:yyyyMMddHH}", dom.Key, new($"{win.Count} błędnych haseł: {win[0].ActorName}", $"{win.Count} wrong passwords: {win[0].ActorName}"), new Txt("Źródła: ", "Sources: ") + string.Join(", ", win.Select(Source).Distinct().Take(5)), win[0].ActorSid, win[0].ActorName, win[0].Time, win[^1].Time, win.Count, Range(win, new() { ["actor"] = win[0].ActorName!, ["category"] = "logon", ["success"] = "false" }), now, ct);
            });

            var s = cfg["success_after_failures"];
            if (s.Enabled)
                foreach (var g in dom.Where(e => e is { EventId: 4624, ActorSid: not null }).GroupBy(e => e.ActorSid!))
                    await unit($"logowanie po błędach, {g.Key}", async () =>
                    {
                        var oks = g.OrderBy(e => e.Time).ToList();
                        var bad = (await Window(new() { Domains = [dom.Key], ActorSid = g.Key, From = oks[0].Time.AddMinutes(-s.Minutes), To = oks[^1].Time, EventIds = FailIds, Success = false })).Where(IsWrongPassword).OrderBy(e => e.Time).DistinctBy(e => e.Time.Ticks / TimeSpan.TicksPerSecond).ToList();
                        // liczy się każde udane logowanie, nie tylko pierwsze w paczce; jeden alert na konto i godzinę
                        int a = 0, b = 0; var done = new HashSet<string>();
                        foreach (var ok in oks)
                        {
                            while (b < bad.Count && bad[b].Time < ok.Time) b++;
                            while (a < b && bad[a].Time < ok.Time.AddMinutes(-s.Minutes)) a++;
                            if (b - a < s.Threshold || !done.Add($"{ok.Time:yyyyMMddHH}")) continue;
                            var w = bad.GetRange(a, b - a); var from = string.Join(", ", w.Select(Source).Distinct().Take(5));
                            await Raise("success_after_failures", $"{dom.Key}|{ok.ActorSid}|{ok.Time:yyyyMMddHH}", dom.Key, new($"{ok.ActorName}: logowanie po {w.Count} błędach", $"{ok.ActorName}: logon after {w.Count} failures"), new($"Udane z: {Source(ok)}. Błędy z: {from}", $"Succeeded from: {Source(ok)}. Failures from: {from}"), ok.ActorSid, ok.ActorName, w[0].Time, ok.Time, w.Count + 1, new() { ["actorSid"] = ok.ActorSid!, ["category"] = "logon", ["from"] = w[0].Time.ToString("O"), ["to"] = ok.Time.AddMinutes(1).ToString("O") }, now, ct);
                        }
                    });

            var k = cfg["kerberoasting"];
            // okno z bazy, a nie z samych nowych eventów: bilety pobierane powoli rozkładają się na wiele przebiegów
            if (k.Enabled && dom.Where(IsRc4).ToList() is { Count: > 0 } rc4)
                await unit($"kerberoasting, {dom.Key}", async () =>
                {
                    var w = await Window(new() { Domains = [dom.Key], EventIds = [4769], Success = true, DataField = new("TicketEncryptionType", "0x17"), From = rc4.Min(e => e.Time).AddMinutes(-k.Minutes), To = rc4.Max(e => e.Time).AddSeconds(1) });
                    foreach (var t in w.Where(IsServiceTicket).GroupBy(e => e.ActorSid ?? e.ActorName ?? ""))
                        foreach (var win in Windows([.. t.OrderBy(e => e.Time)], k.Minutes, x => x.Select(e => e.TargetName).Distinct().Count() >= k.Threshold))
                            await Raise("kerberoasting", $"{dom.Key}|{t.Key}|{win[0].Time:yyyyMMddHH}", dom.Key, new($"{win[0].ActorName}: bilety RC4 do wielu usług", $"{win[0].ActorName}: RC4 tickets for many services"), new Txt("Usługi: ", "Services: ") + string.Join(", ", win.Select(e => e.TargetName).Distinct().Take(10)), win[0].ActorSid, win[0].ActorName, win[0].Time, win[^1].Time, win.Count, Range(win, new() { ["actor"] = win[0].ActorName ?? "", ["eventId"] = "4769" }), now, ct);
                });

            var m = cfg["mass_lockout"];
            await unit($"masowe blokady, {dom.Key}", async () =>
            {
            if (m.Enabled && dom.Where(e => e.Action == "user_locked").ToList() is { Count: > 0 } locks)
                foreach (var win in Windows((await Window(new() { Domains = [dom.Key], Actions = ["user_locked"], From = locks.Min(e => e.Time).AddMinutes(-m.Minutes), To = locks.Max(e => e.Time).AddSeconds(1) })).OrderBy(e => e.Time).ToList(), m.Minutes, x => x.Select(e => e.TargetSid).Distinct().Count() >= m.Threshold))
                    await Raise("mass_lockout", $"{dom.Key}|{win[0].Time:yyyyMMddHH}", dom.Key, new($"Zablokowane konta: {win.Select(e => e.TargetSid).Distinct().Count()}", $"Locked accounts: {win.Select(e => e.TargetSid).Distinct().Count()}"), Txt.Same(string.Join(", ", win.Select(e => e.TargetName).Distinct().Take(20))), null, null, win[0].Time, win[^1].Time, win.Count, Range(win, new() { ["action"] = "user_locked", ["domain"] = dom.Key }), now, ct);
            });

            // 4738 z nową datą PasswordLastSet bez zmiany, resetu ani utworzenia konta obok: wiek hasła odnowiony sztuczką
            var pr = cfg["password_age_reset"];
            await unit($"wiek hasła, {dom.Key}", async () =>
            {
            if (pr.Enabled)
                foreach (var e in dom.Where(e => e is { EventId: 4738, TargetSid: not null } && e.TargetName?.EndsWith('$') != true && PasswordLastSet(e) is not (null or "-" or "%%1794")))
                {
                    if ((await store.EventsAsync(new() { Domains = [dom.Key], TargetSids = [e.TargetSid!], Actions = ["password_changed", "password_reset", "user_created"], From = e.Time.AddMinutes(-2), To = e.Time.AddMinutes(2) }, null, 1, false, ct)).Count > 0) continue;
                    var expired = dom.Any(x => x is { EventId: 4738 } && x.TargetSid == e.TargetSid && x.Time <= e.Time && x.Time > e.Time.AddHours(-24) && PasswordLastSet(x) == "%%1794");
                    await Raise("password_age_reset", $"{e.TargetSid}|{e.Computer}|{e.RecordId}", dom.Key, new($"Wiek hasła odnowiony bez zmiany: {e.TargetName}", $"Password age reset without a change: {e.TargetName}"),
                        (expired ? new Txt("Najpierw wymuszono zmianę hasła, potem ją wyłączono. ", "Password change was forced and then cleared. ") : new Txt("pwdLastSet ustawione na teraz bez zmiany hasła. ", "pwdLastSet set to now without a password change. ")) + new Txt($"Wykonał: {e.ActorDomain}\\{e.ActorName} na {e.Computer}.", $"By {e.ActorDomain}\\{e.ActorName} on {e.Computer}."),
                        e.TargetSid, e.TargetName, e.Time, e.Time, 1, new() { ["sid"] = e.TargetSid!, ["eventId"] = "4738", ["from"] = e.Time.AddMinutes(-30).ToString("O"), ["to"] = e.Time.AddMinutes(1).ToString("O") }, now, ct);
                }
            });

            var l = cfg["short_lived_account"];
            await unit($"krótko żyjące konta, {dom.Key}", async () =>
            {
            if (l.Enabled)
                foreach (var del in dom.Where(e => e is { Action: "user_deleted", TargetSid: not null }))
                    if ((await store.EventsAsync(new() { Domains = [dom.Key], TargetSids = [del.TargetSid!], Actions = ["user_created"], From = del.Time.AddHours(-l.Threshold), To = del.Time }, null, 1, false, ct)).FirstOrDefault() is { } born)
                        await Raise("short_lived_account", del.TargetSid!, dom.Key, new($"Konto {del.TargetName} istniało {Math.Max(1, (int)(del.Time - born.Time).TotalMinutes)} min", $"Account {del.TargetName} existed {Math.Max(1, (int)(del.Time - born.Time).TotalMinutes)} min"), new($"Utworzył: {born.ActorName}, usunął: {del.ActorName}.", $"Created by {born.ActorName}, deleted by {del.ActorName}."), del.TargetSid, del.TargetName, born.Time, del.Time, 2, new() { ["sid"] = del.TargetSid! }, now, ct);
            });
        }
    }

    // eventy pasujące do reguł progowych z ostatnich okien; po restarcie usługi i po zmianie reguły okna liczą się od nowa
    private readonly Dictionary<string, (DateTime? Version, List<EventFull> Hits, Dictionary<string, List<Series>> Series)> _buffer = [];
    /// <summary>Alert z progiem, który już powstał. Bufor gubi najstarsze eventy, a początek serii musi zostać ten sam, bo jest w kluczu alertu.</summary>
    private sealed class Series(DateTime start) { public DateTime Start { get; } = start; public DateTime Last { get; set; } = start; public int Count { get; set; } }
    private const int MaxBuffer = 200_000;

    private async Task Custom(List<CustomRule> rules, List<EventFull> fresh, HashSet<string> dcs, Func<string, Func<Task>, Task> unit, DateTime now, CancellationToken ct)
    {
        foreach (var id in _buffer.Keys.Except(rules.Where(r => r.Threshold is not null).Select(r => r.Id)).ToList()) _buffer.Remove(id);
        // bufor też, żeby klucz progu (np. DN celu z katalogu) wychodził tak samo jak w poprzednim przebiegu
        var ctx = await RuleContext.BuildAsync(store, rules, fresh.Concat(_buffer.Values.SelectMany(x => x.Hits)), dcs, ct);
        foreach (var r in rules) await unit($"reguła własna {r.Name} ({r.Id})", () => One(r));

        async Task One(CustomRule r)
        {
            var hits = fresh.Where(e => RuleMatcher.Matches(r, e, e.Data, ctx)).ToList();
            if (r.Threshold is not { } t)
            {
                foreach (var e in hits)
                    await Raise(r.Id, $"{e.Computer}|{e.Channel}|{e.RecordId}|{e.Time.Ticks}", e.Domain, CustomTitle(r, e), CustomDetails(e), e.TargetSid ?? e.ActorSid, e.TargetName ?? RuleMatcher.Rdn(e.ObjectDn) ?? e.ActorName, e.Time, e.Time, 1,
                        e.CorrelationId is not null ? new() { ["correlationId"] = e.CorrelationId } : new() { ["computer"] = e.Computer, ["eventId"] = e.EventId.ToString(), ["from"] = e.Time.AddSeconds(-1).ToString("O"), ["to"] = e.Time.AddSeconds(1).ToString("O") }, now, ct, r.Severity);
                return;
            }
            if (!_buffer.TryGetValue(r.Id, out var kept) || kept.Version != r.UpdatedAt) _buffer[r.Id] = kept = (r.UpdatedAt, [], []);
            if (hits.Count == 0) return;
            // po błędzie ten sam zakres przychodzi drugi raz, więc event dopisujemy tylko raz
            var buf = kept.Hits; var known = buf.Select(e => e.Id).ToHashSet(); var first = hits.Where(e => !known.Contains(e.Id)).Select(e => e.Id).ToHashSet(); buf.AddRange(hits.Where(e => first.Contains(e.Id)).Select(e => e with { Data = "{}" }));
            var oldest = hits.Min(e => e.Time);
            var added = hits.Select(e => e.Id).ToHashSet();
            int Size(List<EventFull> x) => t.Distinct is null ? x.Count : x.Select(e => RuleMatcher.Key(e, t.Distinct, ctx)).Distinct().Count();
            foreach (var g in buf.GroupBy(e => RuleMatcher.Key(e, t.GroupBy, ctx)).Where(g => g.Any(e => added.Contains(e.Id))))
            {
                if (!kept.Series.TryGetValue(g.Key, out var series)) kept.Series[g.Key] = series = [];
                series.RemoveAll(x => x.Last < oldest.AddMinutes(-3 * t.Minutes));
                foreach (var win in Split([.. g.OrderBy(e => e.Time)], t, Size, series.Select(x => x.Start)).Where(w => w.Any(e => added.Contains(e.Id))))
                {
                    var one = series.FirstOrDefault(x => t.Count == 1 ? x.Start <= win[0].Time && win[0].Time <= x.Start.AddMinutes(t.Minutes) : win[0].Time <= x.Last && win[^1].Time >= x.Start);
                    if (one is null) series.Add(one = new(win[0].Time) { Count = win.Count }); else one.Count += win.Count(e => first.Contains(e.Id));
                    if (win[^1].Time > one.Last) one.Last = win[^1].Time;
                    var label = RuleMatcher.Label(win[0], t.GroupBy); var n = Size(win);
                    var values = t.Distinct is null ? null : string.Join(", ", win.Select(e => RuleMatcher.Label(e, t.Distinct)).Distinct(StringComparer.OrdinalIgnoreCase).Take(15));
                    var q = new Dictionary<string, string> { ["domain"] = win[0].Domain };
                    if (r.Match.EventIds.Length == 1) q["eventId"] = r.Match.EventIds[0].ToString();
                    if (r.Match.Actions.Length == 1) q["action"] = r.Match.Actions[0];
                    switch (t.GroupBy) { case "actor" when win[0].ActorSid is { } s: q["actorSid"] = s; break; case "computer": q["computer"] = win[0].Computer; break; case "target" when win[0].TargetSid is { } s: q["sid"] = s; break; }
                    // prosta reguła ma obiekt w nazwie, więc nie powtarzamy go w tytule
                    var title = t.Count == 1 && r.Name.Contains(label, StringComparison.OrdinalIgnoreCase) ? r.Name : $"{r.Name}: {(t.Count > 1 ? $"{n} × " : "")}{label}";
                    var ids = string.Join(", ", win.Select(e => e.EventId).Distinct()); var who = string.Join(", ", win.Select(e => RuleMatcher.Label(e, "actor")).Distinct(StringComparer.OrdinalIgnoreCase).Take(5));
                    await Raise(r.Id, $"{g.Key}|{one.Start:yyyyMMddHHmmss}", win[0].Domain, Txt.Same(title),
                        values is null ? new($"Eventów: {one.Count} ({ids}). Wykonał: {who}.", $"Events: {one.Count} ({ids}). By: {who}.") : new($"Wartości: {values}{(n > 15 ? "…" : "")}", $"Values: {values}{(n > 15 ? "…" : "")}"),
                        t.GroupBy == "actor" ? win[0].ActorSid : t.GroupBy == "target" ? win[0].TargetSid : null, label, one.Start, one.Last, one.Count, new(Range(win, q)) { ["from"] = one.Start.AddSeconds(-1).ToString("O") }, now, ct, r.Severity);
                }
            }
            // skracanie dopiero po ocenie i od najstarszego z nowych eventów: przy nadrabianiu zaległości cała seria może być starsza niż ostatni event
            buf.RemoveAll(e => e.Time < oldest.AddMinutes(-2 * t.Minutes));
            // limit na grupę: głośne konto nie wypiera eventów cichego
            foreach (var g in buf.GroupBy(e => RuleMatcher.Key(e, t.GroupBy, ctx)).Where(g => g.Count() > CustomRules.MaxThreshold).ToList()) { var drop = g.OrderByDescending(e => e.Id).Skip(CustomRules.MaxThreshold).Select(e => e.Id).ToHashSet(); buf.RemoveAll(e => drop.Contains(e.Id)); }
            if (buf.Count > MaxBuffer) { log.LogWarning("Reguła własna {Name}: ponad {Max} eventów w oknie, najstarsze pominięte.", r.Name, MaxBuffer); buf.RemoveRange(0, buf.Count - MaxBuffer); }
        }
    }

    private static Txt CustomTitle(CustomRule r, EventRow e)
    {
        var target = e.TargetName ?? RuleMatcher.Rdn(e.ObjectDn) ?? e.ActorName ?? "?";
        return Txt.Same(e.MemberName is not null || e.MemberSid is not null ? $"{r.Name}: {RuleMatcher.Rdn(e.MemberName) ?? e.MemberSid} {(e.Action == "member_removed" ? "←" : "→")} {target}" : $"{r.Name}: {target}");
    }

    private static Txt CustomDetails(EventRow e)
    {
        var who = RuleMatcher.Label(e, "actor"); var attr = e.Attribute is null ? "" : $" {e.Attribute}";
        return new($"Event {e.EventId} ({e.Action}{attr}) na {e.Computer}. Wykonał: {who}.", $"Event {e.EventId} ({e.Action}{attr}) on {e.Computer}. By {who}.");
    }

    private async Task Health(Dictionary<string, RuleConfig> cfg, HashSet<string> dcs, DateTime now, CancellationToken ct)
    {
        var agents = await store.AgentsAsync(ct); var alive = agents.Any(a => a.SentAt > now.AddMinutes(-5) && a.QueuedBatches < 10);
        // gdy milczy agent, milczą wszystkie źródła; wtedy wystarczy jeden alert
        if (cfg["source_silent"] is { Enabled: true } c && alive)
            foreach (var s in (await store.SourcesAsync(ct)).Where(s => s.LastEventTime < now.AddMinutes(-c.Threshold) && s.LastEventTime > now.AddDays(-30)))
            {
                var dom = s.Computer[(s.Computer.IndexOf('.') + 1)..].ToLowerInvariant();
                if (!dcs.Contains(s.Computer)) continue;        // zwykły serwer może nie mieć eventów audytowych przez godziny
                await Raise("source_silent", $"{s.Computer}|{s.LastEventTime:yyyyMMddHHmm}", dom, new($"{s.Computer} milczy", $"{s.Computer} is silent"), new($"Ostatni event: {s.LastEventTime:yyyy-MM-dd HH:mm} UTC.", $"Last event: {s.LastEventTime:yyyy-MM-dd HH:mm} UTC."), null, s.Computer, s.LastEventTime, now, 1, new() { ["computer"] = s.Computer }, now, ct, reopen: false);
            }
        if (!cfg["agent_problem"].Enabled) return;
        foreach (var a in agents) await AgentAsync(store, a, a.Agent[(a.Agent.IndexOf('.') + 1)..].ToLowerInvariant(), false, now, ct);
    }

    /// <summary>Problemy jednej usługi zbierającej: zwykłego agenta albo osobnej usługi plików na WEC.</summary>
    internal static async Task AgentAsync(IPanelStore store, AgentStatus a, string dom, bool files, DateTime now, CancellationToken ct)
    {
        var id = files ? $"files|{a.Agent}" : a.Agent; var label = files ? "Agent plików" : "Agent"; var gen = files ? "agenta plików" : "agenta"; var labelEn = files ? "File agent" : "Agent";
        Task Raise(string rule, string key, string domain, Txt title, Txt details, string? sid, string? name, DateTime first, DateTime last, int count, Dictionary<string, string> query, DateTime at, CancellationToken c, bool reopen) => RaiseAsync(store, rule, key, domain, title, details, sid, name, first, last, count, query, at, c, reopen: reopen);
        if (a.SentAt < now.AddMinutes(-10)) await Raise("agent_problem", $"{id}|silent|{a.SentAt:yyyyMMddHHmm}", dom, new($"{label} {a.Agent} nie zgłasza się", $"{labelEn} {a.Agent} is not reporting"), new($"Ostatni sygnał: {a.SentAt:yyyy-MM-dd HH:mm} UTC. Eventy czekają na WEC.", $"Last signal: {a.SentAt:yyyy-MM-dd HH:mm} UTC. Events are waiting on WEC."), null, a.Agent, a.SentAt, now, 1, [], now, ct, reopen: false);
        if (a.MissingEvents > 0) await Raise("agent_problem", $"{id}|missing|{a.MissingEvents}", dom, new($"{label} {a.Agent}: brakuje {a.MissingEvents} eventów", $"{labelEn} {a.Agent}: {a.MissingEvents} events missing"), new("Tych eventów nie było już w dzienniku WEC ani w jego archiwach.", "These events were no longer in the WEC log or its archives."), null, a.Agent, now, now, 1, [], now, ct, reopen: false);
        // kolejny alert dopiero po podwojeniu liczby, żeby seria odrzuceń nie zalała listy
        if (a.RejectedEvents > 0) await Raise("agent_problem", $"{id}|rejected|{System.Numerics.BitOperations.Log2((ulong)a.RejectedEvents)}", dom, new($"{label} {a.Agent}: odrzuconych eventów: {a.RejectedEvents}", $"{labelEn} {a.Agent}: rejected events: {a.RejectedEvents}"), new($"Nie ma ich w bazie. Oryginały są na serwerze WEC w katalogu {(files ? "files" : "agent")}-data\\rejected, a powód w dzienniku Application.", $"They are not in the database. The originals are on the WEC server in {(files ? "files" : "agent")}-data\\rejected, the reason is in the Application log."), null, a.Agent, now, now, 1, [], now, ct, reopen: false);
        if (a.CertificateExpires < now.AddDays(30)) await Raise("agent_problem", $"{id}|cert|{a.CertificateExpires:yyyyMMdd}", dom, new($"Certyfikat {gen} {a.Agent} wygasa {a.CertificateExpires:yyyy-MM-dd}", $"{labelEn} {a.Agent} certificate expires {a.CertificateExpires:yyyy-MM-dd}"), new("Po wygaśnięciu agent przestanie wysyłać eventy.", "After it expires the agent will stop sending events."), null, a.Agent, now, now, 1, [], now, ct, reopen: false);
    }

    private static string? PasswordLastSet(EventFull e) { try { using var d = JsonDocument.Parse(e.Data); return d.RootElement.TryGetProperty("PasswordLastSet", out var v) ? v.GetString()?.Trim() : null; } catch (JsonException) { return null; } }
    private static bool IsRc4(EventFull e) => e.EventId == 4769 && e.Success && e.Data.Replace(" ", "").Contains("\"TicketEncryptionType\":\"0x17\"") && IsServiceTicket(e);
    private static bool IsServiceTicket(EventRow e) => e.TargetName?.EndsWith('$') == false && e.TargetName != "krbtgt";
    private static string Source(EventRow e) => e.SourceIp is { } ip and not "::1" and not "127.0.0.1" ? ip : e.SourceHost ?? e.Computer;
    private static Dictionary<string, string> Range(List<EventRow> w, Dictionary<string, string> q) { q["from"] = w[0].Time.AddSeconds(-1).ToString("O"); q["to"] = w[^1].Time.AddSeconds(1).ToString("O"); return q; }
    private static Dictionary<string, string> Range(List<EventFull> w, Dictionary<string, string> q) => Range([.. w.Cast<EventRow>()], q);

    /// <summary>Eventy jednej grupy podzielone na alerty. Próg 1: stałe odcinki, najwyżej jeden alert na Minutes. Wyższy próg: jedna seria, dopóki trwa.</summary>
    internal static IEnumerable<List<T>> Split<T>(List<T> sorted, ThresholdSpec t, Func<List<T>, int> size, IEnumerable<DateTime>? starts = null) where T : EventRow
    {
        if (t.Count > 1) return Windows(sorted, t.Minutes, x => size(x) >= t.Count);
        var known = starts?.Order().ToList() ?? []; var parts = new SortedDictionary<DateTime, List<T>>();
        foreach (var e in sorted)
        {
            var i = known.FindIndex(s => s <= e.Time && e.Time <= s.AddMinutes(t.Minutes));
            if (i < 0) { known.Add(e.Time); i = known.Count - 1; }
            if (!parts.TryGetValue(known[i], out var l)) parts[known[i]] = l = [];
            l.Add(e);
        }
        return parts.Values;
    }

    /// <summary>Rozłączne okna o zadanej długości, które spełniają próg; okno rośnie, dopóki kolejne eventy są blisko.</summary>
    internal static IEnumerable<List<T>> Windows<T>(List<T> sorted, int minutes, Func<List<T>, bool> hit) where T : EventRow
    {
        var i = 0; var check = true;
        while (i < sorted.Count)
        {
            // próg rośnie razem z oknem: gdy nie spełnia go cała reszta naraz, nie spełni go żadne okno
            if (check && !hit(sorted.GetRange(i, sorted.Count - i))) yield break;
            check = false;
            var end = i; while (end + 1 < sorted.Count && sorted[end + 1].Time - sorted[i].Time <= TimeSpan.FromMinutes(minutes)) end++;
            var w = sorted.GetRange(i, end - i + 1);
            if (!hit(w)) { i++; continue; }
            while (end + 1 < sorted.Count && sorted[end + 1].Time - sorted[end].Time <= TimeSpan.FromMinutes(minutes)) end++;
            yield return sorted.GetRange(i, end - i + 1); i = end + 1; check = true;
        }
    }
}
