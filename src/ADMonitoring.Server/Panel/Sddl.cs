using System.Text.RegularExpressions;

namespace ADMonitoring.Server;

public sealed record AceChange(bool Added, bool Allow, string Trustee, string Rights, bool Inherited, bool Critical);

/// <summary>Różnica dwóch deskryptorów zabezpieczeń w SDDL, przełożona na czytelne prawa.</summary>
public static partial class Sddl
{
    [GeneratedRegex(@"\(([^()]*)\)")] private static partial Regex Ace();
    [GeneratedRegex(@"^O:(.+?)(?=[GDS]:|$)")] private static partial Regex Owner();
    private static readonly Txt NewOwner = new("właściciel obiektu (może zmienić uprawnienia)", "object owner (can change permissions)");
    // kolejne bity maski szesnastkowej
    private static readonly (uint Bit, string Code)[] Mask = [(0x1, "CC"), (0x2, "DC"), (0x4, "LC"), (0x8, "SW"), (0x10, "RP"), (0x20, "WP"), (0x40, "DT"), (0x80, "LO"), (0x100, "CR"), (0x10000, "SD"), (0x20000, "RC"), (0x40000, "WD"), (0x80000, "WO"), (0x10000000, "GA"), (0x20000000, "GX"), (0x40000000, "GW"), (0x80000000, "GR")];

    private static readonly Dictionary<string, Txt> Guids = new(StringComparer.OrdinalIgnoreCase)
    {
        [DcSync1] = new("replikacja katalogu (DCSync)", "directory replication (DCSync)"), [DcSync2] = new("replikacja katalogu z hasłami (DCSync)", "directory replication with secrets (DCSync)"), [DcSync3] = new("replikacja filtrowana (DCSync)", "filtered replication (DCSync)"),
        [ResetPassword] = new("reset hasła", "password reset"), ["ab721a53-1e2f-11d0-9819-00aa0040529b"] = new("zmiana hasła", "password change"), [Members] = new("członkowie grupy", "group members"), ["f3a64788-5306-11d1-a9c5-0000f80367c1"] = Txt.Same("SPN"),
        ["f30e3bbe-9ff0-11d1-b603-0000f80367c1"] = new("link GPO", "GPO link"), ["f30e3bbf-9ff0-11d1-b603-0000f80367c1"] = new("opcje GPO", "GPO options"), [Rbcd] = new("delegacja RBCD", "RBCD delegation"), [KeyCredentials] = new("poświadczenia klucza (shadow credentials)", "key credentials (shadow credentials)"),
        ["bf967aba-0de6-11d0-a285-00aa003049e2"] = new("użytkownik", "user"), ["bf967a9c-0de6-11d0-a285-00aa003049e2"] = new("grupa", "group"), ["bf967a86-0de6-11d0-a285-00aa003049e2"] = new("komputer", "computer"), ["bf967aa5-0de6-11d0-a285-00aa003049e2"] = Txt.Same("OU"),
        ["0e10c968-78fb-11d2-90d4-00c04f79dc55"] = new("wystawianie certyfikatu", "certificate enrollment"), ["edacfd8f-ffb3-11d1-b41d-00a0c968f939"] = new("zastosowanie GPO", "apply GPO"), ["4c164200-20c0-11d0-a768-00aa006e0529"] = new("ograniczenia konta", "account restrictions"),
    };
    private const string DcSync1 = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", DcSync2 = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", DcSync3 = "89e95b76-444d-4c62-991a-0facbeda640c", ResetPassword = "00299570-246d-11d0-a768-00aa006e0529",
        Members = "bf9679c0-0de6-11d0-a285-00aa003049e2", Rbcd = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79", KeyCredentials = "5b47d60f-6090-40b2-9f37-2a4de88f3063";
    /// <summary>Prawa rozszerzone i atrybuty, których nadanie daje przejęcie konta, grupy lub domeny.</summary>
    private static readonly HashSet<string> Dangerous = new(StringComparer.OrdinalIgnoreCase) { DcSync1, DcSync2, DcSync3, ResetPassword, Members, Rbcd, KeyCredentials };
    private static readonly Dictionary<string, Txt> Codes = new()
    {
        ["GA"] = new("pełna kontrola", "full control"), ["GW"] = new("zapis", "write"), ["GR"] = new("odczyt", "read"), ["GX"] = new("wykonanie", "execute"), ["WD"] = new("zmiana uprawnień", "change permissions"), ["WO"] = new("zmiana właściciela", "take ownership"), ["SD"] = new("usunięcie", "delete"), ["DT"] = new("usunięcie poddrzewa", "delete subtree"), ["RC"] = new("odczyt uprawnień", "read permissions"),
        ["CC"] = new("tworzenie obiektów", "create child"), ["DC"] = new("usuwanie obiektów", "delete child"), ["LC"] = new("lista", "list"), ["LO"] = new("lista obiektu", "list object"), ["RP"] = new("odczyt właściwości", "read property"), ["WP"] = new("zapis właściwości", "write property"), ["SW"] = new("zapis zweryfikowany", "validated write"), ["CR"] = new("prawo rozszerzone", "extended right"),
    };
    /// <summary>Polskie nazwy praw z angielskimi odpowiednikami, do tłumaczenia starych alertów.</summary>
    public static IEnumerable<Txt> Words => Guids.Values.Concat(Codes.Values).Append(NewOwner);
    private static readonly Dictionary<string, string> WellKnown = new()
    {
        ["SY"] = "S-1-5-18", ["BA"] = "S-1-5-32-544", ["WD"] = "S-1-1-0", ["AU"] = "S-1-5-11", ["AN"] = "S-1-5-7", ["PS"] = "S-1-5-10", ["CO"] = "S-1-3-0", ["CG"] = "S-1-3-1", ["ED"] = "S-1-5-9", ["AO"] = "S-1-5-32-548", ["SO"] = "S-1-5-32-549", ["PO"] = "S-1-5-32-550", ["BO"] = "S-1-5-32-551", ["RU"] = "S-1-5-32-554", ["BU"] = "S-1-5-32-545", ["BG"] = "S-1-5-32-546",
        ["DA"] = "-512", ["DU"] = "-513", ["DG"] = "-514", ["DC"] = "-515", ["DD"] = "-516", ["CA"] = "-517", ["SA"] = "-518", ["EA"] = "-519", ["PA"] = "-520", ["KA"] = "-526", ["EK"] = "-527",
    };
    private static readonly HashSet<string> Full = ["CC", "DC", "LC", "SW", "RP", "WP", "DT", "LO", "CR", "SD", "RC", "WD", "WO"];

    public static IReadOnlyList<AceChange> Diff(string? before, string? after, string? domainSid, bool en = false)
    {
        var a = Aces(before); var b = Aces(after);
        // wpisy odziedziczone zmieniają się tylko w następstwie zmiany wyżej, więc idą na koniec
        var owner = Owner().Match(before ?? "").Groups[1].Value; var now = Owner().Match(after ?? "").Groups[1].Value;
        AceChange[] taken = owner.Length > 0 && now.Length > 0 && owner != now ? [new(true, true, Sid(now, domainSid), NewOwner.For(en), false, now is not ("SY" or "BA" or "DA" or "EA" or "SA"))] : [];
        return [.. taken.Concat(b.Except(a).Select(x => Describe(x, true, domainSid, en)).Concat(a.Except(b).Select(x => Describe(x, false, domainSid, en)))).OfType<AceChange>().OrderBy(x => x.Inherited).ThenByDescending(x => x.Critical)];
    }
    internal static string Sid(string s, string? domainSid) => WellKnown.TryGetValue(s, out var w) ? w.StartsWith('-') ? domainSid + w : w : s;
    private static HashSet<string> Aces(string? s) => s is null ? [] : [.. Ace().Matches(s).Select(m => m.Groups[1].Value).Where(v => !v.StartsWith("AU;") && !v.StartsWith("OU;"))];

    private static AceChange? Describe(string ace, bool added, string? domainSid, bool en)
    {
        var p = ace.Split(';'); if (p.Length < 6) return null;
        var rights = new List<string>(); if (p[2].StartsWith("0x", StringComparison.OrdinalIgnoreCase) && uint.TryParse(p[2].AsSpan(2), System.Globalization.NumberStyles.HexNumber, null, out var mask)) rights.AddRange(Mask.Where(m => (mask & m.Bit) != 0).Select(m => m.Code)); else for (var i = 0; i + 1 < p[2].Length; i += 2) rights.Add(p[2].Substring(i, 2));
        string Name(string g) => Guids.TryGetValue(g, out var t) ? t.For(en) : g;
        var obj = p[3].Length > 0 ? Name(p[3]) : null; var full = Full.IsSubsetOf(rights) || rights.Contains("GA");
        var text = full ? Codes["GA"].For(en) : rights.Contains("CR") && obj is not null && rights.Count == 1 ? obj : string.Join(", ", rights.Select(r => Codes.TryGetValue(r, out var c) ? c.For(en) : r)) + (obj is null ? rights.Contains("CR") ? (en ? " (all, including DCSync on the domain)" : " (wszystkie, w tym DCSync na domenie)") : "" : $": {obj}");
        if (p[4].Length > 0) text += en ? $" (applies to: {Name(p[4])})" : $" (dotyczy: {Name(p[4])})";
        var sid = Sid(p[5], domainSid);
        var allow = p[0].Contains('A');
        var critical = added && allow && (full || rights.Any(r => r is "WD" or "WO" or "GW") || (rights.Any(r => r is "WP" or "SW" or "CR") && (p[3].Length == 0 || Dangerous.Contains(p[3]))));
        return new(added, allow, sid, text, p[1].Contains("ID"), critical);
    }
}
