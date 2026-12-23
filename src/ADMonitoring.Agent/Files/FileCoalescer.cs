using System.Text.Json;
using System.Text.RegularExpressions;
using ADMonitoring.Core;

namespace ADMonitoring.Agent.Files;

public sealed class FileAuditOptions
{
    /// <summary>Początki ścieżek, których nie zapisujemy.</summary>
    public string[] IgnorePaths { get; set; } = [];
    /// <summary>Konta (DOMENA\nazwa albo SID), których odczytów nie zapisujemy, np. kopia zapasowa i antywirus. Zmiany zapisujemy zawsze.</summary>
    public string[] IgnoreReadsBy { get; set; } = [];
    /// <summary>Powtórny zapis tego samego pliku przez tę samą osobę łączy się w jeden wpis w tym oknie.</summary>
    public int ModifyWindowMinutes { get; set; } = 5;
    public int ReadWindowMinutes { get; set; } = 15;
}

/// <summary>
/// Składa surowe eventy w operacje. Windows zapisuje użycie praw, a nie czynności: usunięcie to 4663 z prawem DELETE i 4660,
/// zmiana nazwy to 4663 z prawem DELETE i zapis do folderu, utworzenie to 4656 bez uzasadnienia dostępu (plik nie miał jeszcze uprawnień),
/// a zapis w Wordzie to kilkanaście eventów na plikach tymczasowych.
/// Zegarem jest czas eventów danego serwera, więc ponowne przeczytanie tych samych eventów daje te same operacje, a duble odrzuca baza.
/// </summary>
public sealed partial class FileCoalescer(FileAuditOptions o, Action<FileOp> emit)
{
    private static readonly TimeSpan Hold = TimeSpan.FromSeconds(5), TempHold = TimeSpan.FromSeconds(60), Fresh = TimeSpan.FromSeconds(60);
    private const int MaxSessions = 50_000, MaxRecent = 200_000;
    private const uint ReadData = 0x1, WriteData = 0x2, AppendData = 0x4, Delete = 0x10000, WriteDac = 0x40000, WriteOwner = 0x80000;

    // edytory i system tworzą je i kasują same; liczy się dopiero zmiana prawdziwego pliku
    [GeneratedRegex(@"^(~\$.*|~WR.*\.tmp|~.*\.tmp|[0-9A-F]{8}|[0-9A-F]{6,8}\.tmp|ppt[0-9A-F]*\.tmp|.*~RF[0-9A-F]+\.tmp|\.~lock\..*#|Thumbs\.db|desktop\.ini)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex TempName();
    [GeneratedRegex(@"^([A-Z]:\\(Windows|Program Files|Program Files \(x86\)|ProgramData|\$Recycle\.Bin|System Volume Information|\$Extend)(\\|$)|\\Device\\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SystemPath();
    /// <summary>WEF przy dużym ruchu miesza kolejność (zmierzone: do 0,2 s i kilkuset rekordów). Liczy się czas zdarzenia, nie kolejność w dzienniku WEC.</summary>
    private static readonly TimeSpan Reorder = TimeSpan.FromSeconds(3);

    /// <summary>Operacja czekająca na dalszy ciąg.</summary>
    public sealed class Item
    {
        public string Key { get; set; } = "";
        public required FileOp Op { get; set; }
        public required DateTime Due { get; set; }
        public string? Logon { get; set; }
        /// <summary>Usunięcie albo zmiana nazwy: uchwyt, po którym przyjdzie potwierdzenie 4660.</summary>
        public string? Handle { get; set; }
        public bool Temp { get; set; }
    }
    public sealed class Session { public string? Ip { get; set; } public DateTime Seen { get; set; } }
    public sealed class ServerState
    {
        public DateTime Clock { get; set; }
        /// <summary>Ostatnie sprzątanie zapamiętanych nazw; w stanie, żeby odtworzenie dało te same operacje.</summary>
        public DateTime Cleaned { get; set; }
        public Dictionary<string, Session> Sessions { get; set; } = [];
        /// <summary>Udział i jego ścieżka lokalna.</summary>
        public Dictionary<string, string> Shares { get; set; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, Item> Items { get; set; } = [];
        /// <summary>Koniec okna, w którym powtórka tej samej operacji czeka na połączenie.</summary>
        public Dictionary<string, DateTime> Recent { get; set; } = [];
        /// <summary>Pliki utworzone przed chwilą: „ktoś:ścieżka” i czas.</summary>
        public Dictionary<string, DateTime> Created { get; set; } = [];
        /// <summary>Sesja: jej ostatnie użycie prawa DELETE, które czeka na rozstrzygnięcie.</summary>
        public Dictionary<string, string> LastDelete { get; set; } = [];
        /// <summary>Sesja i folder: ostatni plik, który z niego zniknął. Może go zastąpić nowy (zapis przez podmianę).</summary>
        public Dictionary<string, string> LastGone { get; set; } = [];
        /// <summary>Eventy, przed którymi może jeszcze dojść starszy.</summary>
        public List<FileEvent> Pending { get; set; } = [];
        /// <summary>Czas najnowszego odebranego eventu; Clock to czas ostatniego przetworzonego.</summary>
        public DateTime Newest { get; set; }
        // pola nie trafiają do zapisu stanu
        internal DateTime Arrived;
        internal PriorityQueue<Item, (DateTime Due, long Record)> Queue = new();
        internal PriorityQueue<FileEvent, (DateTime Time, long Record)> Order = new();

        internal void Put(string key, Item i) { i.Key = key; Items[key] = i; Queue.Enqueue(i, (i.Due, i.Op.RecordId)); }
        internal bool Has(Item i) => Items.TryGetValue(i.Key, out var x) && ReferenceEquals(x, i);
    }

    private Dictionary<string, ServerState> _servers = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _ignoreReads = new(o.IgnoreReadsBy, StringComparer.OrdinalIgnoreCase);

    public int Waiting => _servers.Values.Sum(s => s.Items.Count + s.Order.Count);
    public byte[] Save()
    {
        foreach (var s in _servers.Values) s.Pending = [.. s.Order.UnorderedItems.Select(x => x.Element)];
        return Json.Pack(_servers);
    }
    public void Load(byte[] state)
    {
        _servers = new(Json.Unpack<Dictionary<string, ServerState>>(state) ?? [], StringComparer.OrdinalIgnoreCase);
        foreach (var s in _servers.Values) { s.Shares = new(s.Shares, StringComparer.OrdinalIgnoreCase); s.Arrived = DateTime.UtcNow; foreach (var i in s.Items.Values) s.Queue.Enqueue(i, (i.Due, i.Op.RecordId)); foreach (var e in s.Pending) s.Order.Enqueue(e, (e.Time, e.RecordId)); s.Pending = []; }
    }

    private static string Name(string path) => path[(path.LastIndexOf('\\') + 1)..];
    private static string Folder(string path) => path.LastIndexOf('\\') is > 0 and var i ? path[..i] : "";
    private static string Key(string? who, string action, string path) => $"{who}|{action}|{path.ToLowerInvariant()}";

    public void Add(FileEvent e, DateTime now)
    {
        if (!_servers.TryGetValue(e.Computer, out var s)) _servers[e.Computer] = s = new();
        s.Arrived = now; if (e.Time > s.Newest) s.Newest = e.Time;
        s.Order.Enqueue(e, (e.Time, e.RecordId));
        while (s.Order.TryPeek(out var next, out _) && next.Time <= s.Newest - Reorder) { s.Order.Dequeue(); Process(s, next); }
    }

    private void Process(ServerState s, FileEvent e)
    {
        if (e.Time > s.Clock) s.Clock = e.Time;
        Expire(s, s.Clock);
        var logon = e["SubjectLogonId"];
        switch (e.Id)
        {
            case 5140: Share(s, e, logon); return;
            case 5142 or 5143 or 5144: ShareChange(s, e); return;
            case 1102: emit(Op(s, e, FileActions.LogCleared, "Security")); return;
            case 4660: if (s.Items.TryGetValue(DeleteKey(e), out var d) && d.Op.Target is null) Deleted(s, d); return;
        }
        if (e["ObjectName"] is not { } path || e["ObjectType"] is not "File" || SystemPath().IsMatch(path) || o.IgnorePaths.Any(p => path.StartsWith(p, StringComparison.OrdinalIgnoreCase))) return;
        path = path.TrimEnd('\\') is { Length: > 2 } t ? t : path;
        var who = e["SubjectUserSid"];
        switch (e.Id)
        {
            case 4656 when !e.Success: Denied(s, e, who, path); return;
            // utworzenie: nie było jeszcze czyich uprawnień sprawdzać, więc Windows nie podaje uzasadnienia dostępu
            case 4656 when e["AccessReason"] is null:
                s.Created[$"{who}:{path.ToLowerInvariant()}"] = e.Time;
                Hold_(s, Key(who, FileActions.Created, path), Op(s, e, FileActions.Created, path) with { Detail = (e.Mask & (WriteData | AppendData)) == 0 ? Folder_ : null }, logon); return;
            // usunięcie przy zamknięciu uchwytu (np. del w wierszu poleceń): jedyny ślad
            case 4659 when (e.Mask & Delete) != 0: Deleted(s, new() { Op = Op(s, e, FileActions.Deleted, path), Due = e.Time, Logon = logon, Temp = TempName().IsMatch(Name(path)) }); return;
            case 4663: Access(s, e, who, logon, path); return;
            case 4670 or 4907:
                // zmiana na folderze schodzi na każdy plik pod nim; zapisujemy tylko obiekt, na którym ktoś ją wykonał
                if (e["OldSd"] is { } was && e["NewSd"] is { } now2 && Explicit(was) == Explicit(now2)) { s.Items.Remove(Key(who, FileActions.Permissions, path)); return; }
                var act = e.Id == 4907 ? FileActions.Audit : e["NewSd"] is { } sd && sd.StartsWith("O:", StringComparison.Ordinal) && !sd.Contains("D:", StringComparison.Ordinal) ? FileActions.Owner : FileActions.Permissions;
                // ślad samego użycia prawa zmiany uprawnień jest zbędny, gdy wiadomo, że zmienił się właściciel
                if (act == FileActions.Owner && s.Items.TryGetValue(Key(who, FileActions.Permissions, path), out var used) && used.Op.Detail is null) s.Items.Remove(used.Key);
                var k = Key(who, act, path);
                // jedna zmiana w oknie przechodzi przez kilka zapisów; liczy się stan przed pierwszym i po ostatnim
                var old = s.Items.GetValueOrDefault(k)?.Op.Detail is { } prev ? JsonSerializer.Deserialize<Dictionary<string, string?>>(prev)!.GetValueOrDefault("oldSd") ?? e["OldSd"] : e["OldSd"];
                Hold_(s, k, Op(s, e, act, path) with { Detail = Json_(("oldSd", old), ("newSd", e["NewSd"])) }, logon, replace: true); return;
        }
    }

    private static string Json_(params (string Key, string? Value)[] v) => JsonSerializer.Serialize(v.Where(x => x.Value is not null).ToDictionary(x => x.Key, x => x.Value!.Clip(8000)), Json.Options);

    private static readonly string Folder_ = Json_(("kind", "folder"));

    [GeneratedRegex(@"\(([^;()]*;){2}[^()]*(\([^()]*(\([^()]*\)[^()]*)*\)[^()]*)*\)", RegexOptions.CultureInvariant)] private static partial Regex Ace();
    [GeneratedRegex(@"([DS]:)([A-Z_]*)", RegexOptions.CultureInvariant)] private static partial Regex Flags();
    /// <summary>To, co w deskryptorze ustawiono wprost: właściciel, wyłączone dziedziczenie i wpisy bez znacznika ID.</summary>
    internal static string Explicit(string sd)
    {
        var x = Ace().Replace(sd, m => m.Value.Split(';')[1] is var f && Enumerable.Range(0, f.Length / 2).Any(i => f.AsSpan(i * 2, 2) is "ID") ? "" : m.Value);
        return Flags().Replace(x, m => m.Groups[1].Value + (m.Groups[2].Value.Replace("AI", "").Replace("AR", "").StartsWith('P') ? "P" : ""));
    }

    private void Access(ServerState s, FileEvent e, string? who, string? logon, string path)
    {
        var m = e.Mask;
        // program poprosił o więcej praw, niż potrzebował, dostał odmowę i zaraz zrobił swoje: to nie jest próba bez uprawnień
        if (m != ReadData && s.Items.TryGetValue(Key(who, FileActions.Denied, path), out var denied) && e.Time - denied.Op.LastTime < TimeSpan.FromSeconds(2)) s.Items.Remove(denied.Key);
        if ((m & Delete) != 0)
        {
            // rozstrzyga następny event tej samej sesji: 4660 = usunięcie, zapis do folderu = zmiana nazwy
            var k = DeleteKey(e); s.LastDelete[logon ?? ""] = k;
            s.Put(k, new Item { Op = Op(s, e, FileActions.Renamed, path), Due = e.Time + Hold, Logon = logon, Handle = e["HandleId"], Temp = TempName().IsMatch(Name(path)) });
            return;
        }
        if ((m & (WriteData | AppendData)) != 0)
        {
            if (s.LastDelete.TryGetValue(logon ?? "", out var dk) && s.Items.TryGetValue(dk, out var moving) && e.Time - moving.Op.Time < TimeSpan.FromSeconds(2) && LooksLikeFolder(s, moving.Op.Path, path, who))
            {
                // AddSubdirectory zamiast AddFile: przenoszony jest folder
                if ((m & (WriteData | AppendData)) == AppendData) moving.Op = moving.Op with { Detail = Folder_ };
                Renamed(s, moving, path); return;
            }
            if (s.Items.ContainsKey(Key(who, FileActions.Created, path)) || JustCreated(s, who, path, e.Time, TimeSpan.FromSeconds(3))) return;
            Hold_(s, Key(who, FileActions.Modified, path), Op(s, e, FileActions.Modified, path), logon); return;
        }
        // szczegóły zmiany uprawnień przychodzą w 4670; samo użycie prawa zostaje, gdyby 4670 nie przyszedł.
        // Wyjątek: własny, świeżo utworzony plik. Zapis przez podmianę (ReplaceFile) używa tego prawa, choć niczego nie zmienia
        if ((m & WriteDac) != 0) { if (!s.Items.ContainsKey(Key(who, FileActions.Permissions, path)) && !JustCreated(s, who, path, e.Time, Fresh)) Hold_(s, Key(who, FileActions.Permissions, path), Op(s, e, FileActions.Permissions, path), logon); return; }
        if ((m & WriteOwner) != 0) { Hold_(s, Key(who, FileActions.Owner, path), Op(s, e, FileActions.Owner, path), logon); return; }
        if ((m & ReadData) != 0)
        {
            if (who is not null && (_ignoreReads.Contains(who) || _ignoreReads.Contains($"{e["SubjectDomainName"]}\\{e["SubjectUserName"]}"))) return;
            if (TempName().IsMatch(Name(path)) || s.Items.ContainsKey(Key(who, FileActions.Created, path))) return;
            Hold_(s, Key(who, FileActions.Read, path), Op(s, e, FileActions.Read, path), logon);
        }
    }

    private static bool JustCreated(ServerState s, string? who, string path, DateTime at, TimeSpan within) => s.Created.TryGetValue($"{who}:{path.ToLowerInvariant()}", out var t) && at - t < within;

    /// <summary>Zapis zaraz po użyciu prawa DELETE: folder docelowy czy zwykły plik zapisywany w tym samym czasie.</summary>
    private static bool LooksLikeFolder(ServerState s, string source, string path, string? who) =>
        string.Equals(Folder(source), path, StringComparison.OrdinalIgnoreCase)
        || source.StartsWith(path + "\\", StringComparison.OrdinalIgnoreCase)
        || !Path.HasExtension(Name(path)) && !JustCreated(s, who, path, s.Clock, Fresh) && !s.Items.ContainsKey(Key(who, FileActions.Modified, path));

    private static string DeleteKey(FileEvent e) => $"del|{e["SubjectLogonId"]}|{e["HandleId"]}|{e["ProcessId"]}";

    private static void Gone(ServerState s, Item i)
    {
        i.Handle = null; i.Due = s.Clock + Hold; var k = $"gone|{i.Op.RecordId}";
        if (!i.Temp) s.LastGone[$"{i.Logon}|{Folder(i.Op.Path).ToLowerInvariant()}"] = k;
        s.Put(k, i);
    }

    private void Deleted(ServerState s, Item d)
    {
        var op = d.Op; s.Items.Remove(d.Key);
        s.Items.Remove(Key(op.ActorSid, FileActions.Created, op.Path), out var created);
        if (d.Temp) { s.Items.Remove(Key(op.ActorSid, FileActions.Modified, op.Path)); return; }      // plik tymczasowy: ani powstania, ani zniknięcia
        if (created is not null) emit(created.Op);
        if (s.Items.Remove(Key(op.ActorSid, FileActions.Modified, op.Path), out var modified)) emit(modified.Op);
        d.Op = op with { Action = FileActions.Deleted }; Gone(s, d);
    }

    /// <summary>
    /// Zapis „przez podmianę”: program tworzy nowy plik, odsuwa albo kasuje stary i zmienia nazwę nowego na starą.
    /// Dla człowieka to jedna zmiana starego pliku.
    /// </summary>
    private void Renamed(ServerState s, Item r, string folder)
    {
        var op = r.Op; s.Items.Remove(r.Key);
        if (r.Temp || JustCreated(s, op.ActorSid, op.Path, op.Time, Fresh))
        {
            if (s.LastGone.TryGetValue($"{r.Logon}|{folder.ToLowerInvariant()}", out var gk) && s.Items.TryGetValue(gk, out var original) && (original.Op.Target is null || string.Equals(original.Op.Target, folder, StringComparison.OrdinalIgnoreCase)))
            {
                s.Items.Remove(gk); s.Items.Remove(Key(op.ActorSid, FileActions.Created, op.Path)); s.Items.Remove(Key(op.ActorSid, FileActions.Modified, op.Path));
                Hold_(s, Key(op.ActorSid, FileActions.Modified, original.Op.Path), original.Op with { Action = FileActions.Modified, Target = null }, r.Logon);
                return;
            }
        }
        if (s.Items.Remove(Key(op.ActorSid, FileActions.Created, op.Path), out var created) && !created.Temp) emit(created.Op);
        if (s.Items.Remove(Key(op.ActorSid, FileActions.Modified, op.Path), out var modified) && !modified.Temp) emit(modified.Op);
        r.Op = op with { Target = folder }; Gone(s, r);
    }

    private void Denied(ServerState s, FileEvent e, string? who, string path)
    {
        var m = e.Mask; var want = new List<string>();
        if ((m & (WriteData | AppendData)) != 0) want.Add("write"); if ((m & Delete) != 0) want.Add("delete"); if ((m & WriteDac) != 0) want.Add("permissions"); if ((m & WriteOwner) != 0) want.Add("owner"); if ((m & ReadData) != 0) want.Add("read");
        if (want.Count == 0 || TempName().IsMatch(Name(path))) return;
        Hold_(s, Key(who, FileActions.Denied, path), Op(s, e, FileActions.Denied, path) with { Success = false, Detail = Json_(("wanted", string.Join(',', want))) }, e["SubjectLogonId"]);
    }

    private static void Share(ServerState s, FileEvent e, string? logon)
    {
        if (logon is not null && e["IpAddress"] is { } ip) s.Sessions[logon] = new() { Ip = ip.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase) ? ip[7..] : ip, Seen = e.Time };
        if (e["ShareName"] is { } n && e["ShareLocalPath"] is { } p && !n.EndsWith("IPC$", StringComparison.OrdinalIgnoreCase)) s.Shares[Name(n)] = p.Replace(@"\??\", "").TrimEnd('\\');
        if (s.Sessions.Count > MaxSessions) foreach (var k in s.Sessions.OrderBy(x => x.Value.Seen).ThenBy(x => x.Key, StringComparer.Ordinal).Take(MaxSessions / 5).Select(x => x.Key).ToList()) s.Sessions.Remove(k);
    }

    private void ShareChange(ServerState s, FileEvent e)
    {
        var name = Name(e["ShareName"] ?? "?"); if (e["ShareLocalPath"] is { } p) s.Shares[name] = p.Replace(@"\??\", "").TrimEnd('\\');
        emit(Op(s, e, e.Id switch { 5142 => FileActions.ShareCreated, 5143 => FileActions.ShareChanged, _ => FileActions.ShareDeleted }, name) with
            { Share = name, Detail = Json_(("path", e["ShareLocalPath"]?.Replace(@"\??\", "")), ("oldSd", e["OldSD"]), ("newSd", e["NewSD"]), ("oldRemark", e["OldRemark"]), ("newRemark", e["NewRemark"])) });
        if (e.Id == 5144) s.Shares.Remove(name);
    }

    private static FileOp Op(ServerState s, FileEvent e, string action, string path)
    {
        var logon = e["SubjectLogonId"]; string? ip = null;
        if (logon is not null && s.Sessions.TryGetValue(logon, out var x)) { ip = x.Ip; x.Seen = e.Time; }
        // przez sieć działa serwer SMB (jądro, bez nazwy programu)
        var program = e["ProcessName"];
        return new()
        {
            Time = e.Time, Server = e.Computer, RecordId = e.RecordId, Action = action, Success = e.Success, Path = path.Clip(4000), LastTime = e.Time, ActorSid = e["SubjectUserSid"], ActorName = e["SubjectUserName"], ActorDomain = e["SubjectDomainName"],
            SourceIp = program is null ? ip : null, Process = program?.Clip(500),
            Share = s.Shares.Where(h => path.Equals(h.Value, StringComparison.OrdinalIgnoreCase) || path.StartsWith(h.Value + "\\", StringComparison.OrdinalIgnoreCase)).OrderByDescending(h => h.Value.Length).ThenBy(h => h.Key, StringComparer.OrdinalIgnoreCase).Select(h => h.Key).FirstOrDefault(),
        };
    }

    private void Hold_(ServerState s, string key, FileOp op, string? logon, bool replace = false)
    {
        if (s.Items.TryGetValue(key, out var i))
        {
            i.Op = i.Op with { Count = i.Op.Count + (replace && i.Op.Detail is null ? 0 : 1), LastTime = op.Time, SourceIp = i.Op.SourceIp ?? op.SourceIp, Detail = replace ? op.Detail : i.Op.Detail ?? op.Detail };
            return;
        }
        var temp = TempName().IsMatch(Name(op.Path)); var due = op.Time + (temp ? TempHold : Hold);
        if (s.Recent.TryGetValue(key, out var until) && until > due) due = until;
        s.Put(key, new() { Op = op, Due = due, Logon = logon, Temp = temp });
    }

    private void Expire(ServerState s, DateTime clock)
    {
        while (s.Queue.TryPeek(out var i, out var at) && at.Due <= clock)
        {
            s.Queue.Dequeue(); if (!s.Has(i) || i.Due != at.Due) continue;      // rozstrzygnięte wcześniej
            s.Items.Remove(i.Key);
            // prawo DELETE użyte bez 4660 i bez folderu docelowego: nie wiadomo, co się stało, więc nie udajemy pewności
            emit(i.Handle is not null ? i.Op with { Detail = Json_(("uncertain", "1")) } : i.Op);
            var w = i.Op.Action switch { FileActions.Modified => o.ModifyWindowMinutes, FileActions.Read or FileActions.Denied => o.ReadWindowMinutes, _ => 0 };
            if (w > 0) s.Recent[i.Key] = i.Op.LastTime.AddMinutes(w);
        }
        if (clock - s.Cleaned < TimeSpan.FromSeconds(30)) return;
        s.Cleaned = clock; Trim(s.Recent, clock);
        foreach (var k in s.Created.Where(x => clock - x.Value > Fresh).Select(x => x.Key).ToList()) s.Created.Remove(k);
        foreach (var d in new[] { s.LastDelete, s.LastGone }) foreach (var k in d.Where(x => !s.Items.ContainsKey(x.Value)).Select(x => x.Key).ToList()) d.Remove(k);
    }

    private static void Trim(Dictionary<string, DateTime> d, DateTime clock)
    {
        foreach (var k in d.Where(x => x.Value <= clock).Select(x => x.Key).ToList()) d.Remove(k);
        if (d.Count > MaxRecent) foreach (var k in d.OrderBy(x => x.Value).ThenBy(x => x.Key, StringComparer.Ordinal).Take(d.Count - MaxRecent * 4 / 5).Select(x => x.Key).ToList()) d.Remove(k);
    }

    /// <summary>Serwer zamilkł: nie ma już na co czekać, więc zaległe operacje wychodzą. Powtórki czekają do końca swojego okna.</summary>
    public void Idle(DateTime now, TimeSpan silence)
    {
        foreach (var s in _servers.Values.Where(s => s.Items.Count + s.Order.Count > 0 && now - s.Arrived > silence))
        {
            while (s.Order.TryDequeue(out var e, out _)) Process(s, e);
            // przesunięcie o tyle, ile trwa cisza; zegar serwera się nie zmienia, bo spóźnione eventy mogą jeszcze przyjść
            Expire(s, s.Clock + (now - s.Arrived));
        }
    }
}
