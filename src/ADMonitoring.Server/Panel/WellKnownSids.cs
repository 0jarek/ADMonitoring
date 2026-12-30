using ADMonitoring.Core;

namespace ADMonitoring.Server;

public static class WellKnownSids
{
    private static readonly Dictionary<string, string> Names = new()
    {
        ["S-1-1-0"] = "Wszyscy", ["S-1-3-0"] = "Twórca-właściciel", ["S-1-5-7"] = "Logowanie anonimowe", ["S-1-5-9"] = "Kontrolery domeny przedsiębiorstwa", ["S-1-5-10"] = "SELF", ["S-1-5-11"] = "Użytkownicy uwierzytelnieni", ["S-1-5-18"] = "SYSTEM", ["S-1-5-19"] = "LOCAL SERVICE", ["S-1-5-20"] = "NETWORK SERVICE",
        ["S-1-5-32-544"] = "Administrators", ["S-1-5-32-545"] = "Users", ["S-1-5-32-546"] = "Guests", ["S-1-5-32-548"] = "Account Operators", ["S-1-5-32-549"] = "Server Operators", ["S-1-5-32-550"] = "Print Operators", ["S-1-5-32-551"] = "Backup Operators", ["S-1-5-32-552"] = "Replicator",
        ["S-1-5-32-554"] = "Pre-Windows 2000 Compatible Access", ["S-1-5-32-555"] = "Remote Desktop Users", ["S-1-5-32-557"] = "Incoming Forest Trust Builders", ["S-1-5-32-573"] = "Event Log Readers", ["S-1-5-32-578"] = "Hyper-V Administrators", ["S-1-5-32-580"] = "Remote Management Users",
    };
    private static readonly Dictionary<string, string> English = new()
    {
        ["S-1-1-0"] = "Everyone", ["S-1-3-0"] = "Creator Owner", ["S-1-5-7"] = "Anonymous Logon", ["S-1-5-9"] = "Enterprise Domain Controllers", ["S-1-5-11"] = "Authenticated Users",
    };
    public static string? Name(string sid, bool en = false) => en && English.TryGetValue(sid, out var e) ? e : Names.GetValueOrDefault(sid);

    private static readonly HashSet<string> BuiltinPrivileged = ["S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"];
    private static readonly HashSet<string> DomainRids = ["512", "516", "517", "518", "519", "520", "526", "527"];
    private static readonly HashSet<string> PrivilegedNames = new(StringComparer.OrdinalIgnoreCase) { "DnsAdmins", "Exchange Windows Permissions", "Organization Management", "ADMonitoring-Admins", "ADMonitoring-Czyszczenie" };
    /// <summary>Grupy ADMonitoring o innych nazwach niż domyślne: kto do nich wejdzie, może wyłączyć alerty albo usunąć dowody.</summary>
    public static void AddOwnGroups(AccessOptions o) { foreach (var g in new[] { o.AdminGroup, o.PurgeGroup }) if (g.Length > 0) PrivilegedNames.Add(g[(g.LastIndexOf('\\') + 1)..]); }
    /// <summary>Grupy dające kontrolę nad domeną, jej kontrolerami albo nad ADMonitoring.</summary>
    public static bool IsPrivilegedGroup(string? sid, string? name) =>
        sid is not null && (BuiltinPrivileged.Contains(sid) || sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && DomainRids.Contains(sid[(sid.LastIndexOf('-') + 1)..])) || name is not null && PrivilegedNames.Contains(name);
    /// <summary>Wszystkie takie grupy z katalogu, bez względu na jego wielkość.</summary>
    public static async Task<List<DirectoryRow>> PrivilegedGroupsAsync(IPanelStore store, IReadOnlyCollection<string> domains, bool includeDeleted, CancellationToken ct) =>
        [.. (await store.DirectoryAsync(new() { Domains = domains, Types = [DirectoryTypes.Group], Groups = new(BuiltinPrivileged, DomainRids, PrivilegedNames), IncludeDeleted = includeDeleted, Limit = int.MaxValue }, ct)).Where(g => IsPrivilegedGroup(g.Sid, g.SamName))];
    /// <summary>SID-y do zapytania o zmiany: także grup usuniętych i wbudowanych, których nie ma w katalogu.</summary>
    public static async Task<string[]> PrivilegedSidsAsync(IPanelStore store, IReadOnlyCollection<string> domains, CancellationToken ct) =>
        [.. (await PrivilegedGroupsAsync(store, domains, true, ct)).Select(g => g.Sid).OfType<string>().Concat(BuiltinPrivileged).Distinct()];
}
