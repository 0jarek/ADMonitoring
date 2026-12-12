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
    private static readonly HashSet<string> PrivilegedNames = new(StringComparer.OrdinalIgnoreCase) { "DnsAdmins", "Exchange Windows Permissions", "Organization Management" };
    /// <summary>Grupy dające kontrolę nad domeną lub jej kontrolerami.</summary>
    public static bool IsPrivilegedGroup(string? sid, string? name) =>
        sid is not null && (BuiltinPrivileged.Contains(sid) || sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && DomainRids.Contains(sid[(sid.LastIndexOf('-') + 1)..])) || name is not null && PrivilegedNames.Contains(name);
}
