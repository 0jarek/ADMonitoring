using System.Text.Json;
using System.Text.RegularExpressions;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Kto: wzorce z * na SID, nazwę, DOMENA\nazwę albo DN; członkostwo w grupie (także pośrednie); położenie w OU (z pod-OU).</summary>
public sealed record SubjectFilter
{
    public string[] Is { get; init; } = [];
    public string[] IsNot { get; init; } = [];
    /// <summary>Grupa albo jej członek, także przez zagnieżdżone grupy. Wymaga synchronizacji katalogu.</summary>
    public GroupRef[] InGroups { get; init; } = [];
    /// <summary>DN jednostki organizacyjnej; pasują też obiekty w jej pod-OU.</summary>
    public string[] InOus { get; init; } = [];
    public bool ExcludeMachines { get; init; }
    [System.Text.Json.Serialization.JsonIgnore] public bool Empty => Is.Length == 0 && IsNot.Length == 0 && InGroups.Length == 0 && InOus.Length == 0 && !ExcludeMachines;
}
public sealed record GroupRef(string Sid, string Name);
/// <summary>Pole eventu: nazwa kolumny (computer, objectClass...) albo data.NazwaPola z danych eventu.</summary>
public sealed record FieldTest(string Field, string Op, string Value);
/// <summary>Alarm, gdy w oknie jest co najmniej Count eventów (albo Count różnych wartości Distinct) dla jednej wartości GroupBy.</summary>
public sealed record ThresholdSpec(int Count, int Minutes, string GroupBy, string? Distinct);

public sealed record RuleMatch
{
    public int[] EventIds { get; init; } = [];
    public string[] Categories { get; init; } = [];
    public string[] Actions { get; init; } = [];
    public bool? Success { get; init; }
    public string[] Computers { get; init; } = [];
    public bool OnDomainControllers { get; init; }
    public SubjectFilter? Actor { get; init; }
    public SubjectFilter? Target { get; init; }
    public SubjectFilter? Member { get; init; }
    public string[] Attributes { get; init; } = [];
    public FieldTest[] Fields { get; init; } = [];
}

public sealed record CustomRule
{
    public string Id { get; init; } = "";
    public string Name { get; init; } = "";
    public string Description { get; init; } = "";
    public string Severity { get; init; } = "medium";
    public bool Enabled { get; init; } = true;
    /// <summary>Wbudowana reguła, z której zrobiono kopię.</summary>
    public string? BasedOn { get; init; }
    public string[] Domains { get; init; } = [];
    public RuleMatch Match { get; init; } = new();
    public ThresholdSpec? Threshold { get; init; }
    public string? UpdatedBy { get; init; }
    public DateTime? UpdatedAt { get; init; }
}

public static class CustomRules
{
    public const string Prefix = "custom_rule.";
    /// <summary>Największy próg, jaki silnik potrafi policzyć (tyle eventów trzyma na jedną grupę).</summary>
    public const int MaxThreshold = 20_000;
    public static readonly string[] Severities = ["critical", "high", "medium", "low"];
    public static readonly string[] GroupBys = ["actor", "target", "member", "source", "computer", "object", "domain"];
    public static readonly string[] Ops = ["eq", "ne", "like", "notlike", "contains", "notcontains", "regex"];
    public static readonly string[] Columns = ["computer", "channel", "actorName", "actorDomain", "targetName", "targetDomain", "memberName", "objectDn", "objectClass", "attribute", "attributeValue", "valueChange", "sourceIp", "sourceHost", "logonType", "status"];

    public static async Task<List<CustomRule>> AllAsync(IPanelStore store, CancellationToken ct) => Parse(await store.SettingsAsync(ct));
    public static List<CustomRule> Parse(IEnumerable<Setting> settings) =>
        [.. settings.Where(s => s.Key.StartsWith(Prefix, StringComparison.Ordinal)).Select(One).OfType<CustomRule>().OrderBy(r => r.Name, StringComparer.CurrentCultureIgnoreCase)];
    /// <summary>Zepsuty wpis pomijamy: nie może zatrzymać pozostałych reguł.</summary>
    private static CustomRule? One(Setting s) { try { return JsonSerializer.Deserialize<CustomRule>(s.Value, Json.Options); } catch (JsonException) { return null; } }

    /// <summary>JSON z null w miejscu tekstu albo listy przechodzi przez deserializację mimo typów, które na to nie pozwalają.</summary>
    private static bool HasNulls(CustomRule r)
    {
        static bool Arr<T>(T[]? a) => a is null || a.Any(x => x is null);
        static bool Sub(SubjectFilter? s) => s is not null && (Arr(s.Is) || Arr(s.IsNot) || Arr(s.InOus) || Arr(s.InGroups) || s.InGroups.Any(g => g.Sid is null || g.Name is null));
        return r.Id is null || r.Description is null || Arr(r.Domains) || r.Match is not { } m || m.EventIds is null || Arr(m.Categories) || Arr(m.Actions) || Arr(m.Computers) || Arr(m.Attributes) || Arr(m.Fields)
            || m.Fields.Any(f => f.Field is null || f.Op is null || f.Value is null) || Sub(m.Actor) || Sub(m.Target) || Sub(m.Member) || r.Threshold is { GroupBy: null };
    }
    public static bool IsCustom(string id) => id.StartsWith("c-", StringComparison.Ordinal);

    /// <summary>Błąd w obu językach albo null.</summary>
    public static Txt? Validate(CustomRule r)
    {
        if (string.IsNullOrWhiteSpace(r.Name) || r.Name.Length > 120) return new("Podaj nazwę (do 120 znaków).", "Enter a name (up to 120 characters).");
        if (HasNulls(r)) return new("Reguła ma puste (null) pole.", "The rule has an empty (null) field.");
        if (!Severities.Contains(r.Severity)) return new("Nieznana ważność.", "Unknown severity.");
        var m = r.Match;
        if (m.EventIds.Length == 0 && m.Categories.Length == 0 && m.Actions.Length == 0 && m.Attributes.Length == 0)
            return new("Wskaż zdarzenia: ID eventu, kategorię, akcję albo atrybut. Reguła na wszystkie eventy zalałaby alertami.", "Choose events: event ID, category, action or attribute. A rule on every event would flood you with alerts.");
        if (m.Fields.FirstOrDefault(f => !Ops.Contains(f.Op) || !(Columns.Contains(f.Field) || f.Field == "data" || f.Field.StartsWith("data.") && f.Field.Length > 5)) is { } bad) return new($"Nieznane pole lub operator: {bad.Field} {bad.Op}.", $"Unknown field or operator: {bad.Field} {bad.Op}.");
        foreach (var f in m.Fields.Where(f => f.Op == "regex")) try { _ = new Regex(f.Value, RegexOptions.None, TimeSpan.FromMilliseconds(50)); } catch (ArgumentException) { return new($"Błędne wyrażenie regularne: {f.Value}", $"Invalid regular expression: {f.Value}"); }
        foreach (var ou in new[] { m.Actor, m.Target, m.Member }.Where(s => s is not null).SelectMany(s => s!.InOus))
            if (!Regex.IsMatch(ou, @"^(?:(?:OU|CN|DC)=[^,]+,)*DC=[^,]+$", RegexOptions.IgnoreCase)) return new($"To nie jest DN: {ou}. Przykład: OU=Grupy,DC=firma,DC=pl", $"Not a DN: {ou}. Example: OU=Groups,DC=company,DC=com");
        if (r.Threshold is { } t && (t.Count is < 1 or > MaxThreshold || t.Minutes is < 1 or > 1440 || !GroupBys.Contains(t.GroupBy) || t.Distinct is not null && !GroupBys.Contains(t.Distinct)))
            return new("Próg 1-20000, okno 1-1440 minut.", "Threshold 1-20000, window 1-1440 minutes.");
        return null;
    }

    /// <summary>Czy reguła potrzebuje danych z katalogu AD (grupy, OU obiektów spoza eventu).</summary>
    public static bool NeedsDirectory(CustomRule r) => new[] { r.Match.Actor, r.Match.Target, r.Match.Member }.Any(s => s is not null && (s.InGroups.Length > 0 || s.InOus.Length > 0 || s.Is.Concat(s.IsNot).Any(x => x.Contains('='))));
    /// <summary>Pełne SID-y wpisane w warunkach; panel pokazuje zamiast nich nazwy.</summary>
    public static IEnumerable<string> Sids(CustomRule r) => new[] { r.Match.Actor, r.Match.Target, r.Match.Member }.OfType<SubjectFilter>().SelectMany(s => s.Is.Concat(s.IsNot).Concat(s.InGroups.Select(g => g.Sid))).Where(IsSid);
    /// <summary>Jedyny dozwolony wykonawca, gdy podano go pełnym SID: podgląd może wtedy zawęzić zapytanie do bazy.</summary>
    public static string? OnlyActorSid(CustomRule r) => r.Match.Actor is { Is: [var one] } && IsSid(one) ? one : null;
    private static bool IsSid(string v) => v.StartsWith("S-1-", StringComparison.Ordinal) && !v.Contains('*');
    public static bool UsesData(CustomRule r) => r.Match.Fields.Any(f => f.Field.StartsWith("data"));
}

/// <summary>Dane z katalogu dla jednego przebiegu reguł: obiekty po SID i pełne (zagnieżdżone) składy grup.</summary>
public sealed class RuleContext
{
    public ISet<string> DomainControllers { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, DirectoryRow> BySid { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, HashSet<string>> GroupMembers { get; } = new(StringComparer.OrdinalIgnoreCase);

    public static async Task<RuleContext> BuildAsync(IPanelStore store, IReadOnlyCollection<CustomRule> rules, IEnumerable<EventRow> events, ISet<string> dcs, CancellationToken ct)
    {
        var c = new RuleContext { DomainControllers = dcs };
        var need = rules.Where(CustomRules.NeedsDirectory).ToList();
        if (need.Count == 0 && !rules.Any(r => r.Threshold is { } t && (t.GroupBy == "target" || t.Distinct == "target"))) return c;
        foreach (var chunk in events.SelectMany(e => new[] { e.ActorSid, e.TargetSid, e.MemberSid }).OfType<string>().Where(s => s.StartsWith("S-1-5-21-")).Distinct().Chunk(500))
            foreach (var d in await store.DirectoryBySidAsync(chunk, ct)) if (d.Sid is not null && d.DeletedAt is null) c.BySid[d.Sid] = d;
        foreach (var g in need.SelectMany(r => new[] { r.Match.Actor, r.Match.Target, r.Match.Member }).OfType<SubjectFilter>().SelectMany(s => s.InGroups).Select(g => g.Sid).Distinct())
            c.GroupMembers[g] = await NestedAsync(store, g, ct);
        return c;
    }

    /// <summary>SID grupy i wszystkich jej członków, także przez grupy zagnieżdżone.</summary>
    private static async Task<HashSet<string>> NestedAsync(IPanelStore store, string groupSid, CancellationToken ct)
    {
        var sids = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { groupSid };
        var start = (await store.DirectoryBySidAsync([groupSid], ct)).FirstOrDefault(d => d.DeletedAt is null);
        if (start is null) return sids;
        var seen = new HashSet<string> { start.Guid }; var queue = new List<string> { start.Guid };
        while (queue.Count > 0 && seen.Count < 50_000)
        {
            var next = new List<string>();
            foreach (var m in await store.MembersAsync(queue, ct))
            {
                if (m.Sid is not null) sids.Add(m.Sid);
                if (m.Type == DirectoryTypes.Group && seen.Add(m.Guid)) next.Add(m.Guid);
            }
            queue = next;
        }
        return sids;
    }
}

public static class RuleMatcher
{
    private static readonly string[] MachineSids = ["S-1-5-18", "S-1-5-19", "S-1-5-20"];

    public static bool Matches(CustomRule r, EventRow e, string data, RuleContext c)
    {
        var m = r.Match;
        if (r.Domains.Length > 0 && !r.Domains.Contains(e.Domain, StringComparer.OrdinalIgnoreCase)) return false;
        if (m.EventIds.Length > 0 && !m.EventIds.Contains(e.EventId)) return false;
        if (m.Categories.Length > 0 && !m.Categories.Contains(e.Category)) return false;
        if (m.Actions.Length > 0 && !m.Actions.Contains(e.Action)) return false;
        if (m.Success is { } s && e.Success != s) return false;
        if (m.Computers.Length > 0 && !m.Computers.Any(p => Like(e.Computer, p) || Like(e.Computer.Split('.')[0], p))) return false;
        if (m.OnDomainControllers && !c.DomainControllers.Contains(e.Computer)) return false;
        if (m.Attributes.Length > 0 && !m.Attributes.Contains(e.Attribute ?? "", StringComparer.OrdinalIgnoreCase)) return false;
        if (m.Actor is { Empty: false } a && !Subject(a, e.ActorSid, e.ActorName, e.ActorDomain, null, c)) return false;
        if (m.Target is { Empty: false } t && !Subject(t, e.TargetSid, e.TargetName ?? Rdn(e.ObjectDn), e.TargetDomain, e.ObjectDn, c)) return false;
        if (m.Member is { Empty: false } mm && !Subject(mm, e.MemberSid, Rdn(e.MemberName), null, e.MemberName?.Contains('=') == true ? e.MemberName : null, c)) return false;
        foreach (var f in m.Fields) if (!Field(f, Value(e, data, f.Field))) return false;
        return true;
    }

    private static bool Subject(SubjectFilter f, string? sid, string? name, string? domain, string? dn, RuleContext c)
    {
        var where = dn ?? (sid is not null && c.BySid.TryGetValue(sid, out var d) ? d.Dn : null);
        var ids = new[] { sid, name, domain is { Length: > 0 } && name is not null ? $"{domain}\\{name}" : null, where }.OfType<string>().ToList();
        if (f.ExcludeMachines && (name?.EndsWith('$') == true || sid is not null && MachineSids.Contains(sid))) return false;
        if (f.Is.Length > 0 && !f.Is.Any(p => ids.Any(i => Like(i, p)))) return false;
        if (f.IsNot.Any(p => ids.Any(i => Like(i, p)))) return false;
        if (f.InGroups.Length > 0 && (sid is null || !f.InGroups.Any(g => c.GroupMembers.TryGetValue(g.Sid, out var set) && set.Contains(sid)))) return false;
        if (f.InOus.Length > 0 && (where is null || !f.InOus.Any(ou => where.EndsWith("," + ou, StringComparison.OrdinalIgnoreCase)))) return false;
        return true;
    }

    private static string? Value(EventRow e, string data, string field)
    {
        if (field == "data") return data;
        if (field.StartsWith("data."))
        {
            try { using var d = JsonDocument.Parse(data); return d.RootElement.TryGetProperty(field[5..], out var v) ? v.ValueKind == JsonValueKind.String ? v.GetString() : v.ToString() : null; }
            catch (JsonException) { return null; }
        }
        return field switch
        {
            "computer" => e.Computer, "channel" => e.Channel, "actorName" => e.ActorName, "actorDomain" => e.ActorDomain, "targetName" => e.TargetName, "targetDomain" => e.TargetDomain,
            "memberName" => e.MemberName, "objectDn" => e.ObjectDn, "objectClass" => e.ObjectClass, "attribute" => e.Attribute, "attributeValue" => e.AttributeValue,
            "valueChange" => e.ValueChange, "sourceIp" => e.SourceIp, "sourceHost" => e.SourceHost, "logonType" => e.LogonType?.ToString(), "status" => e.Status, _ => null,
        };
    }

    private static bool Field(FieldTest f, string? v)
    {
        v = v?.Trim() ?? "";
        return f.Op switch
        {
            "eq" => v.Equals(f.Value, StringComparison.OrdinalIgnoreCase),
            "ne" => !v.Equals(f.Value, StringComparison.OrdinalIgnoreCase),
            "like" => Like(v, f.Value),
            "notlike" => !Like(v, f.Value),
            "contains" => v.Contains(f.Value, StringComparison.OrdinalIgnoreCase),
            "notcontains" => !v.Contains(f.Value, StringComparison.OrdinalIgnoreCase),
            "regex" => SafeRegex(v, f.Value),
            _ => false,
        };
    }

    private static bool SafeRegex(string v, string p) { try { return Regex.IsMatch(v, p, RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(50)); } catch (Exception ex) when (ex is ArgumentException or RegexMatchTimeoutException) { return false; } }
    /// <summary>Porównanie bez wielkości liter, * zastępuje dowolny ciąg.</summary>
    public static bool Like(string v, string pattern)
    {
        // bez wyrażeń regularnych: wzorzec z kilkoma gwiazdkami na długiej wartości potrafił liczyć się godzinami
        const StringComparison ci = StringComparison.OrdinalIgnoreCase; var parts = pattern.Split('*');
        if (parts.Length == 1) return v.Equals(pattern, ci);
        if (v.Length < parts[0].Length + parts[^1].Length || !v.StartsWith(parts[0], ci) || !v.EndsWith(parts[^1], ci)) return false;
        var at = parts[0].Length; var end = v.Length - parts[^1].Length;
        foreach (var p in parts[1..^1])
        {
            var i = v.IndexOf(p, at, end - at, ci); if (i < 0) return false;
            at = i + p.Length;
        }
        return true;
    }
    public static string? Rdn(string? dn) => dn is null ? null : dn.Split(',')[0] is var r && r.IndexOf('=') is > 0 and var i ? r[(i + 1)..] : dn;

    /// <summary>Klucz grupowania progu. Cel z eventu 47xx (SID) i ten sam obiekt z 5136 (DN) dają jeden klucz, gdy katalog zna DN.</summary>
    public static string Key(EventRow e, string by, RuleContext? c = null) => by switch
    {
        "actor" => e.ActorSid ?? e.ActorName ?? "?",
        "target" => (e.ObjectDn ?? (e.TargetSid is { } s && c?.BySid.TryGetValue(s, out var d) == true ? d.Dn : null))?.ToUpperInvariant() ?? e.TargetSid ?? e.TargetName ?? "?", "member" => e.MemberSid ?? e.MemberName ?? "?",
        "source" => Source(e), "computer" => e.Computer, "object" => e.ObjectGuid ?? e.ObjectDn ?? e.TargetSid ?? "?", _ => e.Domain,
    };
    public static string Label(EventRow e, string by) => by switch
    {
        "actor" => e.ActorName is null ? e.ActorSid ?? "?" : string.IsNullOrEmpty(e.ActorDomain) ? e.ActorName : $"{e.ActorDomain}\\{e.ActorName}",
        "target" => e.TargetName ?? Rdn(e.ObjectDn) ?? e.TargetSid ?? "?", "member" => Rdn(e.MemberName) ?? e.MemberSid ?? "?",
        "source" => Source(e), "computer" => e.Computer, "object" => Rdn(e.ObjectDn) ?? e.TargetName ?? "?", _ => e.Domain,
    };
    public static string Source(EventRow e) => e.SourceIp is { } ip and not "::1" and not "127.0.0.1" and not "-" ? ip : e.SourceHost ?? e.Computer;
}

/// <summary>Z czego składają się reguły wbudowane: ich odpowiednik w postaci reguły własnej (do skopiowania) i to, czego tak zapisać się nie da.</summary>
public static class BuiltinRules
{
    private static readonly int[] FailIds = [4625, 4771, 4776, 4768];
    private static readonly string[] Privileged = ["S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551", "*-512", "*-517", "*-518", "*-519", "*-520", "*-526", "*-527", "DnsAdmins", "Exchange Windows Permissions", "Organization Management"];
    private static readonly SubjectFilter NoMachines = new() { ExcludeMachines = true };

    public static (RuleMatch? Match, ThresholdSpec? Threshold, Txt[] Notes) Describe(string id, RuleConfig c) => id switch
    {
        "privileged_member_added" => (new() { Actions = ["member_added"], Target = new() { Is = Privileged } }, null, []),
        "log_cleared" => (new() { Actions = ["security_log_cleared", "log_cleared"] }, null, []),
        "sid_history" => (new() { Actions = ["sid_history_added", "sid_history_failed"] }, null, []),
        "dsrm_password" => (new() { Actions = ["dsrm_password_set"] }, null, []),
        "trust_changed" => (new() { Actions = ["trust_created", "trust_removed", "trust_changed"] }, null, []),
        "policy_changed" => (new() { Actions = ["audit_policy_changed", "domain_policy_changed", "kerberos_policy_changed", "user_right_assigned"], Actor = NoMachines }, null, []),
        "service_on_dc" => (new() { Actions = ["service_installed"], OnDomainControllers = true, Fields = [new("channel", "eq", "Security")] }, null, []),
        "task_on_dc" => (new() { Actions = ["task_created"], OnDomainControllers = true, Actor = NoMachines }, null, []),
        "preauth_disabled" => (new() { Actions = ["user_changed"], Fields = [new("data", "contains", "%%2096")] }, null, [new("%%2096 w danych eventu 4738 to „Don't Require Preauth - Enabled”.", "%%2096 in 4738 event data means \"Don't Require Preauth - Enabled\".")]),
        "spn_added" => (new() { EventIds = [5136], Attributes = ["servicePrincipalName"], Fields = [new("valueChange", "eq", "added"), new("objectClass", "eq", "user")] }, null, []),
        "gpo_changed" => (new() { Categories = [Categories.Gpo], Actor = NoMachines }, new(1, 60, "object", null),
            [new("Oryginał łączy w jeden alert zmiany jednego GPO przez jednego wykonawcę w ciągu godziny i pomija zmiany spoza obiektu GPO i jego linków.", "The original merges changes of one GPO by one actor within an hour into one alert and skips changes outside the GPO object and its links.")]),
        "gpo_sensitive" or "gpo_bypass" => (null, null,
            [new("Event 9101 z treścią GPO, zapisywany na kontrolerze przez gpo-tresc.ps1. Reguła porównuje ustawienia z poprzednią wersją.", "Event 9101 with GPO content, written on a domain controller by gpo-tresc.ps1. The rule compares the settings with the previous version."),
             new("Porównania treści nie da się zapisać jako reguły własnej.", "Comparing content cannot be written as a custom rule.")]),
        "ca_config_changed" => (new() { Actions = ["ca_permissions_changed", "ca_audit_changed", "ca_manager_settings_changed", "ca_config_changed", "ca_rows_deleted", "ca_key_retrieved"] }, null,
            [new("Oryginał podnosi wagę do krytycznej, gdy nowa wartość EditFlags albo InterfaceFlags otwiera urząd na ataki (ESC6, ESC11).", "The original raises the severity to critical when the new EditFlags or InterfaceFlags value opens the CA to attacks (ESC6, ESC11).")]),
        "pki_object_changed" => (new() { Categories = [Categories.Certificate], EventIds = [5136, 5137, 5139, 5141], Actor = NoMachines }, new(1, 60, "object", null), []),
        "pki_trust_changed" => (new() { EventIds = [5136], Attributes = ["cACertificate"], Fields = [new("objectDn", "like", "CN=NTAuthCertificates,*"), new("valueChange", "eq", "added")] }, null, []),
        "cert_impersonation" or "cert_powerful" => (null, null,
            [new("Event 4887 z urzędu certyfikacji. Reguła porównuje nazwy z certyfikatu z kontem wnioskodawcy i sprawdza w katalogu, czy szablon pozwala na logowanie.", "Event 4887 from the CA. The rule compares the names in the certificate with the requester's account and checks in the directory whether the template allows logon."),
             new("Takiego porównania nie da się zapisać jako reguły własnej.", "Such a comparison cannot be written as a custom rule.")]),
        _ when id.StartsWith("files_", StringComparison.Ordinal) => (null, null, [new("Reguła czyta osobną bazę operacji na plikach. Reguły własne działają na zdarzeniach AD, więc nie da się jej skopiować.", "The rule reads the separate file operations database. Custom rules work on AD events, so it cannot be copied.")]),
        "cert_template_risk" => (null, null, [new("Reguła ocenia ustawienia i uprawnienia szablonów z synchronizacji katalogu, nie eventy.", "The rule evaluates template settings and permissions from the directory synchronization, not events.")]),
        "password_spray" => (new() { EventIds = FailIds, Success = false }, new(c.Threshold, c.Minutes, "source", "actor"),
            [new("Oryginał liczy jedną próbę na konto i sekundę, bo jedno błędne hasło zapisuje kilka eventów (4625 i 4771/4776).", "The original counts one attempt per account and second, because one wrong password writes several events (4625 and 4771/4776).")]),
        "brute_force" => (new() { EventIds = FailIds, Success = false }, new(c.Threshold, c.Minutes, "actor", null),
            [new("Oryginał liczy jedną próbę na sekundę (jedno błędne hasło to kilka eventów).", "The original counts one attempt per second (one wrong password is several events).")]),
        "kerberoasting" => (new() { EventIds = [4769], Success = true, Fields = [new("data.TicketEncryptionType", "eq", "0x17"), new("targetName", "notlike", "*$"), new("targetName", "ne", "krbtgt")] }, new(c.Threshold, c.Minutes, "actor", "target"),
            [new("0x17 to szyfrowanie RC4, które da się łamać offline.", "0x17 is RC4 encryption, which can be cracked offline.")]),
        "mass_lockout" => (new() { Actions = ["user_locked"] }, new(c.Threshold, c.Minutes, "domain", "target"), []),
        "dangerous_acl" => (null, null,
            [new("Event 5136 ze zmianą nTSecurityDescriptor. Reguła porównuje starą i nową listę uprawnień (SDDL) z tej samej operacji.", "Event 5136 changing nTSecurityDescriptor. The rule compares the old and new permission list (SDDL) of the same operation."),
             new("Alarm, gdy nowy, nieodziedziczony wpis daje pełną kontrolę, zmianę uprawnień lub właściciela, reset hasła albo replikację katalogu (DCSync) komuś innemu niż Domain Admins, Enterprise Admins, SYSTEM i Administrators.", "Fires when a new, non-inherited entry grants full control, permission or owner change, password reset or directory replication (DCSync) to anyone other than Domain Admins, Enterprise Admins, SYSTEM and Administrators."),
             new("Porównania list uprawnień nie da się zapisać jako reguły własnej.", "Comparing permission lists cannot be written as a custom rule.")]),
        "success_after_failures" => (null, null,
            [new($"Udane logowanie (4624) konta, przed którym w ciągu {c.Minutes} min było co najmniej {c.Threshold} błędów (4625, 4771, 4776, 4768) tego samego konta.", $"A successful logon (4624) of an account preceded within {c.Minutes} min by at least {c.Threshold} failures (4625, 4771, 4776, 4768) of the same account."),
             new("Reguła łączy dwa różne zdarzenia w kolejności, czego reguła własna nie potrafi.", "The rule links two different events in order, which a custom rule cannot do.")]),
        "password_age_reset" => (null, null,
            [new("Event 4738 z nową datą PasswordLastSet, bez zmiany (4723), resetu (4724) ani utworzenia (4720) tego konta w ciągu 2 minut. Konta komputerów są pomijane.", "Event 4738 with a new PasswordLastSet date and no change (4723), reset (4724) or creation (4720) of that account within 2 minutes. Computer accounts are skipped."),
             new("Reguła sprawdza brak innych zdarzeń, czego reguła własna nie potrafi.", "The rule checks for the absence of other events, which a custom rule cannot do.")]),
        "short_lived_account" => (null, null,
            [new($"Usunięcie konta (4726), które utworzono (4720) najwyżej {c.Threshold} h wcześniej.", $"Deletion of an account (4726) created (4720) at most {c.Threshold} h earlier."),
             new("Reguła łączy dwa różne zdarzenia, czego reguła własna nie potrafi.", "The rule links two different events, which a custom rule cannot do.")]),
        "source_silent" => (null, null, [new($"Kontroler domeny nie przysłał żadnego eventu od {c.Threshold} minut, choć agent działa. Reguła patrzy na stan źródeł, nie na eventy.", $"A domain controller has sent no event for {c.Threshold} minutes while the agent works. The rule looks at source status, not events.")]),
        "notify_failed" => (null, null, [new("Trzy kolejne nieudane próby wysłania na ten sam kanał. Najwyżej jeden alert dziennie na kanał; próby trwają dalej przez 24 godziny.", "Three consecutive failed attempts on the same channel. At most one alert per channel per day; retries continue for 24 hours.")]),
        "agent_problem" => (null, null, [new("Agent nie zgłasza się od 10 minut, zgubił eventy (nie było ich już na WEC) albo jego certyfikat wygasa w ciągu 30 dni. Reguła patrzy na stan agenta, nie na eventy.", "The agent has not reported for 10 minutes, lost events (they were no longer on WEC) or its certificate expires within 30 days. The rule looks at agent status, not events.")]),
        _ => (null, null, []),
    };
}
