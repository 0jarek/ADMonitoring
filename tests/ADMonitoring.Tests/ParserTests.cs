using ADMonitoring.Core;

namespace ADMonitoring.Tests;

public class ParserTests
{
    internal static string Xml(int id) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", $"{id}.xml"));
    private static AuditEvent P(int id, bool machines = true) => EventParser.Parse(Xml(id), new() { SkipMachineLogons = !machines })!;

    [Fact]
    public void Group_member_added()
    {
        var e = P(4728);
        Assert.Equal((Categories.Group, "member_added", true), (e.Category, e.Action, e.Success));
        Assert.Equal("contoso.test", e.Domain);
        Assert.Equal(("Domain Admins", "CONTOSO", "Administrator"), (e.TargetName, e.TargetDomain, e.ActorName));
        Assert.StartsWith("CN=test.admin,", e.MemberName);
        Assert.Equal(DateTimeKind.Utc, e.Time.Kind);
    }

    [Fact]
    public void Failed_logon_actor_is_the_account_that_logs_on()
    {
        var e = P(4625);
        Assert.False(e.Success);
        Assert.StartsWith("test.", e.ActorName);
        Assert.NotEqual("test.admin", e.ActorName);
        Assert.Null(e.ActorSid);
        Assert.Equal((3, "0xc000006a"), (e.LogonType, e.Status));
    }

    [Fact]
    public void Lockout_target_domain_is_the_source_host()
    {
        var e = P(4740);
        Assert.Equal("user_locked", e.Action);
        Assert.NotNull(e.SourceHost);
        Assert.Null(e.TargetDomain);
    }

    [Fact]
    public void Gplink_change_is_gpo()
    {
        var e = EventParser.Parse(Xml(5136).Replace(">nTSecurityDescriptor<", ">gPLink<"), new())!;
        Assert.NotNull(e.ObjectDn); Assert.NotNull(e.CorrelationId); Assert.Contains(e.ValueChange, new[] { "added", "deleted" });
        var gp = EventParser.Parse(System.Text.RegularExpressions.Regex.Replace(Xml(5136), "(LDAPDisplayName'>)[^<]*", "$1gPLink"), new())!;
        Assert.Equal(Categories.Gpo, gp.Category);
    }

    [Fact]
    public void Machine_logons_are_skipped_only_when_configured()
    {
        Assert.NotNull(P(4769));
        Assert.Null(P(4769, machines: false));
    }

    [Fact]
    public void Computers_outside_monitored_domains_are_skipped()
    {
        Assert.Null(EventParser.Parse(Xml(1102), new() { Domains = ["contoso.test"] }));
        Assert.Equal("security_log_cleared", P(1102).Action);
    }

    [Fact]
    public void All_fixtures_parse()
    {
        foreach (var f in Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "Fixtures")))
            Assert.NotNull(EventParser.Parse(File.ReadAllText(f), new() { SkipMachineLogons = false }));
    }
}
