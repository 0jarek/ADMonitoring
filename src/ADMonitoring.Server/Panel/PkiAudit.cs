using System.Globalization;
using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Słabość szablonu, urzędu albo kontenera PKI. Sids: kto może z niej skorzystać; Broad = wśród nich jest grupa, do której należy każdy.</summary>
public sealed record PkiRisk(string Code, string Severity, bool Broad, string[] Sids, string? Extra = null);
public record PkiObject(DirectoryRow Row, string Name, IReadOnlyDictionary<string, string> Data, PkiRisk[] Risks)
{
    public string[] List(string key) => PkiAudit.Lines(Data, key);
}
/// <param name="Logon">Certyfikatem z tego szablonu da się zalogować do AD.</param>
/// <param name="Direct">Wydawany od razu, bez zgody menedżera CA i bez podpisu innym certyfikatem.</param>
public sealed record PkiTemplate(DirectoryRow Row, string Name, IReadOnlyDictionary<string, string> Data, PkiRisk[] Risks, string[] PublishedOn, string[] Ekus, bool Logon, bool Agent, bool AnyPurpose, bool SuppliesSubject, bool Direct, int Schema, string[] Enroll, string[] Write)
    : PkiObject(Row, Name, Data, Risks);
public sealed record PkiState(List<PkiTemplate> Templates, List<PkiObject> Authorities, List<PkiObject> Objects)
{
    public IEnumerable<PkiObject> All => Templates.Concat(Authorities).Concat(Objects);
    /// <summary>Szablon z eventu: nazwa, nazwa wyświetlana albo OID. Najpierw z lasu urzędu, który zapisał event.</summary>
    public PkiTemplate? Find(string? name, string caHost)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        var forest = Authorities.FirstOrDefault(a => string.Equals(a.Data.GetValueOrDefault("dNSHostName"), caHost, StringComparison.OrdinalIgnoreCase))?.Row.Domain;
        bool Is(PkiTemplate t) { var oid = t.Data.GetValueOrDefault("msPKI-Cert-Template-OID"); return name.Equals(t.Row.Name, StringComparison.OrdinalIgnoreCase) || name.Equals(t.Name, StringComparison.OrdinalIgnoreCase) || oid is not null && (name == oid || name.StartsWith(oid + "(", StringComparison.Ordinal) || name.Contains($"({oid})")); }
        return Templates.Where(Is).OrderBy(t => t.Row.Domain == forest ? 0 : 1).FirstOrDefault();
    }
}

/// <summary>
/// Ocena szablonów i obiektów PKI z migawki katalogu. Nazwy w nawiasach to powszechne oznaczenia ataków na AD CS (ESC1 i dalsze).
/// Ustawień samego urzędu (ESC6, ESC7, ESC8, ESC11) w AD nie ma; ich zmiany widać tylko w eventach CA.
/// </summary>
public static class PkiAudit
{
    public const string SupplySubject = "supply_subject", AnyPurpose = "any_purpose", EnrollmentAgent = "enrollment_agent", WriteTemplate = "write", NoSid = "no_sid", GroupPolicy = "group_policy", AppPolicy = "app_policy", WriteCa = "write_ca", WritePki = "write_pki";
    private const string ClientAuth = "1.3.6.1.5.5.7.3.2", SmartCard = "1.3.6.1.4.1.311.20.2.2", PkInit = "1.3.6.1.5.2.3.4", Any = "2.5.29.37.0", Agent = "1.3.6.1.4.1.311.20.2.1", EnrollRight = "0e10c968-78fb-11d2-90d4-00c04f79dc55", AutoEnrollRight = "a05b8cc2-17bc-4802-a710-e7c15ab866a2";

    public static string[] Lines(IReadOnlyDictionary<string, string> d, string key) => d.GetValueOrDefault(key)?.Split('\n', StringSplitOptions.RemoveEmptyEntries) ?? [];
    /// <summary>Tytuł i wyjaśnienie dla alertów i raportów; panel ma własne, dłuższe.</summary>
    public static Txt Title(string code) => code switch
    {
        SupplySubject => new("wnioskodawca sam wpisuje, na kogo jest certyfikat do logowania (ESC1)", "the requester decides whose logon certificate it is (ESC1)"),
        AnyPurpose => new("certyfikat bez ograniczenia zastosowań (ESC2)", "certificate valid for any purpose (ESC2)"),
        EnrollmentAgent => new("certyfikat agenta rejestracji, który pozwala wnioskować w cudzym imieniu (ESC3)", "enrollment agent certificate, allows requests on behalf of others (ESC3)"),
        WriteTemplate => new("szablon może zmienić ktoś spoza administratorów (ESC4)", "the template can be changed by a non-administrator (ESC4)"),
        NoSid => new("certyfikat do logowania bez SID właściciela (ESC9)", "logon certificate without the owner's SID (ESC9)"),
        GroupPolicy => new("certyfikat daje członkostwo w grupie (ESC13)", "the certificate grants group membership (ESC13)"),
        AppPolicy => new("stary szablon, w którym wnioskodawca wpisuje nazwę i może dopisać zastosowania (ESC15)", "old template where the requester supplies the name and can add application policies (ESC15)"),
        WriteCa => new("obiekt urzędu może zmienić ktoś spoza administratorów (ESC5)", "the CA object can be changed by a non-administrator (ESC5)"),
        _ => new("obiekt PKI może zmienić ktoś spoza administratorów (ESC5)", "the PKI object can be changed by a non-administrator (ESC5)"),
    };

    private static readonly HashSet<string> TrustedSids = ["S-1-5-18", "S-1-5-9", "S-1-5-10", "S-1-3-0", "S-1-3-4", "S-1-5-32-544"];
    private static readonly HashSet<string> TrustedRids = ["498", "500", "512", "516", "517", "518", "519", "521"];
    private static string Rid(string sid) => sid[(sid.LastIndexOf('-') + 1)..];
    private static bool InDomain(string sid) => sid.StartsWith("S-1-5-21-", StringComparison.Ordinal);
    /// <summary>Grupy, w których jest każdy użytkownik albo komputer. Konto komputera domyślnie może założyć każdy użytkownik.</summary>
    public static bool IsBroad(string sid) => sid is "S-1-1-0" or "S-1-5-11" or "S-1-5-7" or "S-1-5-32-545" or "S-1-5-32-546" or "S-1-5-32-554" || InDomain(sid) && Rid(sid) is "513" or "514" or "515";

    private sealed record Ace(bool Allow, uint Mask, string Guid, string Sid);
    private static List<Ace> Acl(IReadOnlyDictionary<string, string> d) => [.. Lines(d, "acl").Select(l => l.Split('|')).Where(p => p.Length == 4).Select(p => new Ace(p[0] == "A", uint.TryParse(p[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var m) ? m : 0, p[2], p[3]))];
    /// <summary>Kto ma prawo: wpisy Allow bez tych, którym to samo prawo odbiera Deny dla tego samego SID-u albo dla wszystkich.</summary>
    private static string[] Who(List<Ace> acl, Func<Ace, bool> right, Func<string, bool> trusted)
    {
        var deny = acl.Where(a => !a.Allow && right(a)).Select(a => a.Sid).ToHashSet();
        return [.. acl.Where(a => a.Allow && right(a) && !deny.Contains(a.Sid) && !deny.Contains("S-1-1-0") && !trusted(a.Sid)).Select(a => a.Sid).Distinct().OrderBy(s => IsBroad(s) ? 0 : 1)];
    }
    private const uint GenericAll = 0x10000000, GenericWrite = 0x40000000, WriteDac = 0x40000, WriteOwner = 0x80000, WriteProperty = 0x20, CreateChild = 0x1, ExtendedRight = 0x100;
    private static bool CanEnroll(Ace a) => (a.Mask & GenericAll) != 0 || (a.Mask & ExtendedRight) != 0 && (a.Guid.Length == 0 || a.Guid.Equals(EnrollRight, StringComparison.OrdinalIgnoreCase));
    // domyślne szablony Windows mają wpis „odczyt, zapis, prawo rozszerzone” z identyfikatorem prawa Rejestrowanie; to nie jest atrybut, więc zapis nic tam nie daje
    private static bool CanWrite(Ace a) => (a.Mask & (GenericAll | GenericWrite | WriteDac | WriteOwner)) != 0
        || (a.Mask & WriteProperty) != 0 && !a.Guid.Equals(EnrollRight, StringComparison.OrdinalIgnoreCase) && !a.Guid.Equals(AutoEnrollRight, StringComparison.OrdinalIgnoreCase);

    public static async Task<PkiState> LoadAsync(IPanelStore store, IReadOnlyCollection<string> domains, CancellationToken ct)
    {
        var rows = await store.DirectoryAsync(new() { Domains = domains, Types = [DirectoryTypes.CertTemplate, DirectoryTypes.CertAuthority, DirectoryTypes.Pki], Limit = 20_000 }, ct);
        if (rows.Count == 0) return new([], [], []);
        // konkretne konta w uprawnieniach: administrator z nazwiska albo komputer samego urzędu to nie słabość
        var data = rows.ToDictionary(r => r.Guid, Data);
        var sids = data.Values.SelectMany(d => Acl(d).Select(a => a.Sid).Append(d.GetValueOrDefault("owner") ?? "")).Where(InDomain).Distinct().ToList(); var known = new List<DirectoryRow>();
        foreach (var part in sids.Chunk(900)) known.AddRange(await store.DirectoryBySidAsync(part, ct));
        var all = (await store.DomainsAsync(ct)).Select(d => d.Domain).ToList();
        var admins = (await DirectoryApi.PrivilegedAsync(store, all, ct)).Where(m => m.Group.Sid is { } s && TrustedRids.Contains(Rid(s)) || m.Group.Sid == "S-1-5-32-544").Select(m => m.Member.Sid).OfType<string>().ToHashSet();
        var hosts = rows.Where(r => r.Type == DirectoryTypes.CertAuthority).Select(r => data[r.Guid].GetValueOrDefault("dNSHostName")).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var cas = known.Where(k => k.Type == DirectoryTypes.Computer && hosts.Contains($"{(k.SamName ?? k.Name).TrimEnd('$')}.{k.Domain}")).Select(k => k.Sid!).ToHashSet();
        return Evaluate(rows, s => admins.Contains(s) || cas.Contains(s));
    }
    private static Dictionary<string, string> Data(DirectoryRow r) => JsonSerializer.Deserialize<Dictionary<string, string>>(r.Data, Json.Options) ?? [];

    /// <param name="admin">Czy ten SID to administrator albo komputer urzędu. Wbudowane grupy administracyjne są rozpoznawane tutaj.</param>
    public static PkiState Evaluate(IReadOnlyList<DirectoryRow> rows, Func<string, bool> admin)
    {
        bool Trusted(string sid) => TrustedSids.Contains(sid) || InDomain(sid) && TrustedRids.Contains(Rid(sid)) || admin(sid);
        var s = new PkiState([], [], []);
        foreach (var forest in rows.GroupBy(r => r.Domain))
        {
            var all = forest.Select(r => (Row: r, Data: Data(r))).ToList();
            var cas = all.Where(x => x.Row.Type == DirectoryTypes.CertAuthority).Select(x => (x.Row.Name, Templates: Lines(x.Data, "certificateTemplates"))).ToList();
            var groups = all.Where(x => x.Data.ContainsKey("msDS-OIDToGroupLink") && x.Data.ContainsKey("msPKI-Cert-Template-OID")).GroupBy(x => x.Data["msPKI-Cert-Template-OID"]).ToDictionary(g => g.Key, g => g.First().Data["msDS-OIDToGroupLink"]);
            foreach (var (row, d) in all)
            {
                var acl = Acl(d); string[] write = Who(acl, a => CanWrite(a) || row.Type != DirectoryTypes.CertTemplate && a.Allow && (a.Mask & CreateChild) != 0, Trusted);
                if (d.GetValueOrDefault("owner") is { } o && !Trusted(o) && !write.Contains(o)) write = [.. write, o];
                if (row.Type == DirectoryTypes.CertTemplate) s.Templates.Add(Template(row, d, acl, write, [.. cas.Where(c => c.Templates.Contains(row.Name, StringComparer.OrdinalIgnoreCase)).Select(c => c.Name)], groups, Trusted));
                else
                {
                    var ca = row.Type == DirectoryTypes.CertAuthority; if (!ca && d.ContainsKey("msDS-OIDToGroupLink") && write.Length == 0) continue;
                    PkiRisk[] risks = write.Length == 0 ? [] : [new(ca ? WriteCa : WritePki, write.Any(IsBroad) ? "critical" : "high", write.Any(IsBroad), write)];
                    (ca ? s.Authorities : s.Objects).Add(new(row, d.GetValueOrDefault("displayName") ?? row.Name, d, risks));
                }
            }
        }
        s.Templates.Sort((a, b) => Rank(a) != Rank(b) ? Rank(b) - Rank(a) : a.PublishedOn.Length > 0 != b.PublishedOn.Length > 0 ? (a.PublishedOn.Length > 0 ? -1 : 1) : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));
        return s;
    }
    public static int Rank(PkiObject o) => o.Risks.Length == 0 ? 0 : o.Risks.Max(r => Level(r.Severity));
    public static int Level(string severity) => severity switch { "critical" => 4, "high" => 3, "medium" => 2, _ => 1 };

    private static PkiTemplate Template(DirectoryRow row, Dictionary<string, string> d, List<Ace> acl, string[] write, string[] published, Dictionary<string, string> groups, Func<string, bool> trusted)
    {
        long N(string k) => long.TryParse(d.GetValueOrDefault(k), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var v) ? v : 0;
        var schema = (int)Math.Max(1, N("msPKI-Template-Schema-Version")); var name = N("msPKI-Certificate-Name-Flag"); var enrollment = N("msPKI-Enrollment-Flag");
        // zastosowania są w dwóch atrybutach; różne wersje Windows czytają różne, więc liczy się suma
        string[] ekus = [.. Lines(d, "pKIExtendedKeyUsage").Concat(Lines(d, "msPKI-Certificate-Application-Policy")).Where(e => e.All(ch => char.IsAsciiDigit(ch) || ch == '.')).Distinct()];
        var any = ekus.Length == 0 || ekus.Contains(Any); var logon = any || ekus.Any(e => e is ClientAuth or SmartCard or PkInit); var agent = ekus.Contains(Agent);
        // 0x1: podmiot od wnioskodawcy, 0x10000: SAN od wnioskodawcy; 0x2: zgoda menedżera; 0x80000: bez rozszerzenia z SID
        var supplies = (name & 0x10001) != 0; var direct = (enrollment & 0x2) == 0 && N("msPKI-RA-Signature") <= 0; string[] enroll = Who(acl, CanEnroll, trusted);
        var risks = new List<PkiRisk>(); var broad = enroll.Any(IsBroad);
        void Add(string code, string wide, string narrow, string? extra = null) => risks.Add(new(code, published.Length == 0 ? "low" : broad ? wide : narrow, broad, enroll, extra));
        if (direct && enroll.Length > 0)
        {
            if (supplies && logon) Add(SupplySubject, "critical", "high");
            if (any) Add(AnyPurpose, "critical", "high");
            if (agent) Add(EnrollmentAgent, "critical", "high");
            if (supplies && !logon && schema == 1) Add(AppPolicy, "high", "medium");
            if ((enrollment & 0x80000) != 0 && logon && !supplies) Add(NoSid, "high", "medium");
            foreach (var g in Lines(d, "msPKI-Certificate-Policy").Select(p => groups.GetValueOrDefault(p)).OfType<string>().Distinct()) if (logon) Add(GroupPolicy, "high", "medium", g);
        }
        if (write.Length > 0) { var wide = write.Any(IsBroad); risks.Add(new(WriteTemplate, published.Length == 0 ? "medium" : wide ? "critical" : "high", wide, write)); }
        return new(row, d.GetValueOrDefault("displayName") ?? row.Name, d, [.. risks.OrderByDescending(r => Level(r.Severity))], published, ekus, logon, agent, any, supplies, direct, schema, enroll, write);
    }
}

public static class PkiApi
{
    public static void MapPki(this RouteGroupBuilder g) => g.MapGet("/certificates", async (HttpContext http, IPanelStore store, NameResolver names, string? domain, CancellationToken ct) =>
    {
        var mine = http.Access().Domains(1); IReadOnlyCollection<string> doms = string.IsNullOrEmpty(domain) ? mine : [.. mine.Intersect(domain.Split(','), StringComparer.OrdinalIgnoreCase)];
        var s = await PkiAudit.LoadAsync(store, doms, ct); var sids = s.All.SelectMany(o => o.Risks).SelectMany(r => r.Sids).Concat(s.Templates.SelectMany(t => t.Enroll)).Distinct().ToList();
        var last = new Dictionary<string, DateTime?>(StringComparer.OrdinalIgnoreCase);
        foreach (var host in s.Authorities.Select(a => a.Data.GetValueOrDefault("dNSHostName")).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase))
            last[host] = (await store.EventsAsync(new() { Domains = mine, Computer = host, Categories = [Categories.Certificate], EventIds = CaEvents }, null, 1, false, ct)).FirstOrDefault()?.Time;
        return Results.Ok(new
        {
            Templates = s.Templates.Select(t => new { t.Row.Guid, t.Row.Domain, Cn = t.Row.Name, t.Name, t.Row.Dn, t.Row.CreatedAt, t.Row.ChangedAt, t.PublishedOn, t.Ekus, t.Logon, t.SuppliesSubject, t.Direct, t.Schema, t.Enroll, t.Risks }),
            Authorities = s.Authorities.Select(a => new { a.Row.Guid, a.Row.Domain, a.Name, Host = a.Data.GetValueOrDefault("dNSHostName"), Templates = a.List("certificateTemplates").Length, Certificates = a.List("cACertificate"), LastEvent = last.GetValueOrDefault(a.Data.GetValueOrDefault("dNSHostName") ?? ""), a.Risks }),
            Objects = s.Objects.Select(o => new { o.Row.Guid, o.Row.Domain, o.Name, Certificates = o.List("cACertificate"), o.Risks }),
            Names = await names.ForSidsAsync(sids, ct),
        });
    });
    /// <summary>Tylko eventy zapisane przez sam urząd, bez zmian obiektów w AD.</summary>
    public static readonly int[] CaEvents = [.. EventCatalog.All.Where(x => x.Entry.Category == Categories.Certificate).Select(x => x.Id)];
}
