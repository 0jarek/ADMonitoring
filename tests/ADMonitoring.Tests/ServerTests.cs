using ADMonitoring.Core;
using ADMonitoring.Server;

namespace ADMonitoring.Tests;

public class ServerTests
{
    private static readonly string[] Domains = ["contoso.test", "fabrikam.test"];
    private static RoleAssignment A(string group, string role, string domains) => new() { GroupSid = group, Role = role, Domains = domains };
    private static UserAccess? Access(bool active, string[] groups, params RoleAssignment[] a) => UserAccess.Create(new("S-U", "u", "U", active, [.. groups]), "S-USER", "S-ADMIN", a, Domains);

    [Fact]
    public void Roles_are_counted_per_domain()
    {
        var a = Access(true, ["S-USER", "S-HD"], A("S-HD", "operator", "contoso.test"), A("S-HD", "auditor", "fabrikam.test"), A("S-USER", "viewer", "*"), A("S-INNA", "admin", "*"))!;
        Assert.True(a.Can("contoso.test", 3)); Assert.True(a.Can("fabrikam.test", 2)); Assert.False(a.Can("fabrikam.test", 3)); Assert.False(a.IsAdmin); Assert.False(a.Can("tailspin.test", 1));
        Assert.Equal(["fabrikam.test"], new EventFilter { Domain = ["fabrikam.test", "tailspin.test"] }.ToQuery(a).Domains); Assert.Empty(new EventFilter { Domain = ["tailspin.test"] }.ToQuery(a).Domains);
    }

    [Fact]
    public void Entry_requires_the_access_group_and_an_active_account()
    {
        Assert.Null(Access(true, ["S-HD"], A("S-HD", "operator", "*"))); Assert.Null(Access(false, ["S-ADMIN"]));
        var none = Access(true, ["S-USER"])!; Assert.Empty(none.Domains(1)); Assert.False(none.IsAdmin);
        Assert.True(Access(true, ["S-ADMIN"])!.IsRootAdmin); var panelAdmin = Access(true, ["S-USER"], A("S-USER", "admin", "*"))!; Assert.True(panelAdmin.IsAdmin); Assert.False(panelAdmin.IsRootAdmin);
    }

    [Fact]
    public void Sddl_diff_names_rights_and_flags_danger()
    {
        const string before = "O:DAG:DAD:AI(A;;LCRPLORC;;;AU)(A;ID;GA;;;SY)";
        var d = Sddl.Diff(before, before + "(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1-1105)(A;;LCRPLORC;;;BU)S:(AU;SA;WP;;;WD)", "S-1-5-21-1");
        Assert.Equal(2, d.Count); Assert.True(d[0].Critical); Assert.Contains("DCSync", d[0].Rights); Assert.Equal("S-1-5-32-545", d[1].Trustee); Assert.False(d[1].Critical);
        Assert.Equal("S-1-5-21-1-512", Sddl.Diff("D:", "D:(A;;GA;;;DA)", "S-1-5-21-1")[0].Trustee); Assert.False(Sddl.Diff("D:(A;;GA;;;WD)", "D:", null)[0].Added);
        // ta sama różnica po angielsku: inne słowa, ta sama ocena zagrożenia
        var en = Sddl.Diff(before, before + "(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-1-1105)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BU)", "S-1-5-21-1", en: true);
        Assert.Equal("directory replication with secrets (DCSync)", en.First(x => x.Trustee.EndsWith("-1105")).Rights); Assert.Equal("full control", en.First(x => x.Trustee == "S-1-5-32-545").Rights); Assert.All(en, x => Assert.True(x.Critical));
        Assert.Equal("Everyone", WellKnownSids.Name("S-1-1-0", en: true)); Assert.Equal("Wszyscy", WellKnownSids.Name("S-1-1-0"));
    }

    [Fact]
    public void Csv_neutralizes_formulas() { Assert.Equal("'=cmd", EventsApi.Csv("=cmd")); Assert.Equal("\"a;\"\"b\"", EventsApi.Csv("a;\"b")); Assert.Equal("-5", EventsApi.Csv(-5)); }

    [Fact]
    public void Login_is_throttled_per_account_regardless_of_spelling()
    {
        var t = new LoginThrottle(); foreach (var u in new[] { "jan", "JAN", "TAILSPIN\\jan", "jan@tailspin.test", "jan" }) Assert.True(t.TryBegin(u, "1.1.1.1"));
        Assert.False(t.TryBegin("jan", "2.2.2.2")); for (var i = 0; i < 15; i++) Assert.True(t.TryBegin("x" + i, "1.1.1.1")); Assert.False(t.TryBegin("ewa", "1.1.1.1"));
        var ok = new LoginThrottle(); for (var i = 0; i < 30; i++) { Assert.True(ok.TryBegin("ewa", "3.3.3.3")); ok.Succeeded("ewa", "3.3.3.3"); }
        var race = new LoginThrottle(); var passed = 0; Parallel.For(0, 200, _ => { if (race.TryBegin("jan", "4.4.4.4")) Interlocked.Increment(ref passed); }); Assert.Equal(5, passed);
    }

    [Theory]
    [InlineData(2025, 11, true)]
    [InlineData(2025, 12, false)]
    public void Month_is_old_only_when_it_ended_long_enough_ago(int y, int m, bool old) => Assert.Equal(old, MaintenanceRunner.IsOlder(new(y, m, 1), 12, new(2026, 12, 11)));

    [Fact]
    public void Retention_values_are_checked() { Assert.Throws<InvalidOperationException>(() => MaintenanceRunner.Validate(new(0, 5))); Assert.Throws<InvalidOperationException>(() => MaintenanceRunner.Validate(new(24, 12))); MaintenanceRunner.Validate(new(null, null)); }

    [Theory]
    [InlineData("Linki GPO: Test", "GPO links: Test")]
    [InlineData("Usługa TestSvc859 na DC01.x.test", "Service TestSvc859 on DC01.x.test")]
    [InlineData("Zadanie \\Test-Task-167 na DC01.x.test", "Task \\Test-Task-167 on DC01.x.test")]
    [InlineData("Norbert Nowicki (test.nn) dodany do Server Operators", "Norbert Nowicki (test.nn) added to Server Operators")]
    [InlineData("Błędne hasła dla 14 kont ze źródła DC01", "Wrong passwords for 14 accounts from DC01")]
    [InlineData("Konto test.g istniało 461 min", "Account test.g existed 461 min")]
    [InlineData("GPO TEST-GPO-967", "GPO TEST-GPO-967")]
    public void Old_alert_titles_are_translated(string pl, string en) => Assert.Equal(en, LegacyAlerts.Title(pl));

    [Theory]
    [InlineData("login_failed", "formularz: błędna nazwa lub hasło", "form: wrong user name or password")]
    [InlineData("login", "formularz", "form")]
    [InlineData("login_denied", "sso: brak dostępu (grupa lub konto wyłączone)", "sso: no access (group or disabled account)")]
    [InlineData("alert_update", "konto1 dodany do Domain Admins: closed", "konto1 added to Domain Admins: closed")]
    [InlineData("rule_change", "Zgadywanie hasła: WYŁĄCZONA, próg 10, okno 10", "Password guessing: DISABLED, threshold 10, window 10")]
    [InlineData("assignment_add", "Helpdesk: operator na d1.example", "Helpdesk: operator on d1.example")]
    [InlineData("directory_config", "włączona, co 60 min; d1.example: dc1, ldaps, password D1\\u; nowe hasło: d1.example", "enabled, every 60 min; d1.example: dc1, ldaps, password D1\\u; new password: d1.example")]
    [InlineData("export", "?q=na", "?q=na")]
    public void Panel_log_is_translated(string action, string pl, string en) => Assert.Equal(en, AuditText.En(action, pl));

    [Fact]
    public void Old_alert_details_are_translated()
    {
        Assert.Equal("By X\\test.admin on DC01.x.test.", LegacyAlerts.Details("Wykonał: X\\test.admin na DC01.x.test."));
        Assert.Equal("HTTP/a.x.test. By X\\test.admin.", LegacyAlerts.Details("HTTP/a.x.test. Wykonał: X\\test.admin."));
        Assert.Equal("Created by a, deleted by b.", LegacyAlerts.Details("Utworzył: a, usunął: b."));
        Assert.Equal("CN=x. PKI-SRV$: create child, list object, list; Y: full control. By X\\a.", LegacyAlerts.Details("CN=x. PKI-SRV$: tworzenie obiektów, lista obiektu, lista; Y: pełna kontrola. Wykonał: X\\a."));
    }
}
