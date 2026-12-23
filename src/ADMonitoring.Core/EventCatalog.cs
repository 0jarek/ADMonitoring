namespace ADMonitoring.Core;

public static class Categories
{
    public const string Logon = "logon", Account = "account", Group = "group", Computer = "computer", Gpo = "gpo",
        Directory = "directory", Permission = "permission", Policy = "policy", System = "system";
}

public sealed record CatalogEntry(string Category, string Action);

/// <summary>Które eventy są audytowe i co oznaczają. Pozostałe zostają tylko na WEC.</summary>
public static class EventCatalog
{
    private static readonly Dictionary<(string, int), CatalogEntry> Map = Build();

    public static CatalogEntry? Find(string channel, int id) => Map.GetValueOrDefault((channel, id));
    public static IEnumerable<(string Channel, int Id, CatalogEntry Entry)> All => Map.Select(x => (x.Key.Item1, x.Key.Item2, x.Value));

    private static Dictionary<(string, int), CatalogEntry> Build()
    {
        var m = new Dictionary<(string, int), CatalogEntry>();
        void S(string cat, params (int Id, string Action)[] e) { foreach (var (id, a) in e) m.Add(("Security", id), new(cat, a)); }

        S(Categories.Logon, (4624, "logon"), (4625, "logon_failed"), (4648, "logon_explicit_credentials"), (4768, "kerberos_tgt"),
            (4769, "kerberos_service_ticket"), (4771, "kerberos_preauth_failed"), (4776, "ntlm_validation"),
            (4778, "session_reconnected"), (4779, "session_disconnected"));
        S(Categories.Account, (4720, "user_created"), (4722, "user_enabled"), (4723, "password_changed"), (4724, "password_reset"),
            (4725, "user_disabled"), (4726, "user_deleted"), (4738, "user_changed"), (4740, "user_locked"), (4767, "user_unlocked"),
            (4765, "sid_history_added"), (4766, "sid_history_failed"), (4780, "admin_acl_set"), (4781, "account_renamed"), (4794, "dsrm_password_set"));
        S(Categories.Group, (4727, "group_created"), (4731, "group_created"), (4754, "group_created"), (4744, "group_created"), (4749, "group_created"), (4759, "group_created"),
            (4728, "member_added"), (4732, "member_added"), (4756, "member_added"), (4746, "member_added"), (4751, "member_added"), (4761, "member_added"),
            (4729, "member_removed"), (4733, "member_removed"), (4757, "member_removed"), (4747, "member_removed"), (4752, "member_removed"), (4762, "member_removed"),
            (4730, "group_deleted"), (4734, "group_deleted"), (4758, "group_deleted"), (4748, "group_deleted"), (4753, "group_deleted"), (4763, "group_deleted"),
            (4735, "group_changed"), (4737, "group_changed"), (4755, "group_changed"), (4745, "group_changed"), (4750, "group_changed"), (4760, "group_changed"),
            (4764, "group_type_changed"));
        S(Categories.Computer, (4741, "computer_created"), (4742, "computer_changed"), (4743, "computer_deleted"));
        S(Categories.Directory, (5136, "object_modified"), (5137, "object_created"), (5138, "object_undeleted"), (5139, "object_moved"), (5141, "object_deleted"));
        S(Categories.Policy, (4706, "trust_created"), (4707, "trust_removed"), (4716, "trust_changed"), (4713, "kerberos_policy_changed"),
            (4739, "domain_policy_changed"), (4719, "audit_policy_changed"), (4704, "user_right_assigned"), (4705, "user_right_removed"),
            (4717, "system_access_granted"), (4718, "system_access_removed"));
        S(Categories.System, (1102, "security_log_cleared"), (4697, "service_installed"), (4698, "task_created"), (4699, "task_deleted"),
            (4700, "task_enabled"), (4701, "task_disabled"), (4702, "task_changed"));
        m.Add(("System", 104), new(Categories.System, "log_cleared"));
        m.Add(("System", 7045), new(Categories.System, "service_installed"));
        m.Add(("ADMonitoring-GPO", 9101), new(Categories.Gpo, "gpo_content"));       // deploy/gpo-tresc.ps1
        return m;
    }
}
