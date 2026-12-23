using ADMonitoring.Core;
using ADMonitoring.Server;

namespace ADMonitoring.Tests;

public class CustomRuleTests
{
    private static readonly RuleContext None = new();
    private static EventRow Ev(string action = "member_added", string? actor = "jan", string? target = "Finanse", string? objectDn = null) =>
        new() { EventId = 4728, Action = action, Category = Categories.Group, Domain = "contoso.test", Computer = "DC01.contoso.test", ActorName = actor, ActorDomain = "CONTOSO", ActorSid = "S-1-5-21-9-1", TargetName = target, TargetSid = "S-1-5-21-9-512", ObjectDn = objectDn };

    [Fact]
    public void Subject_patterns_names_and_machines()
    {
        var r = new CustomRule { Name = "x", Match = new() { Actions = ["member_added"], Actor = new() { Is = ["CONTOSO\\j*"], IsNot = ["*$"] }, Target = new() { Is = ["*-512"] } } };
        Assert.True(RuleMatcher.Matches(r, Ev(), "{}", None));
        Assert.False(RuleMatcher.Matches(r, Ev(actor: "anna"), "{}", None));
        Assert.False(RuleMatcher.Matches(r, Ev(actor: "jserwer$"), "{}", None));
        Assert.False(RuleMatcher.Matches(r with { Match = r.Match with { Actor = new() { ExcludeMachines = true } } }, Ev(actor: "DC01$"), "{}", None));
        Assert.False(RuleMatcher.Matches(r, Ev(action: "member_removed"), "{}", None));
    }

    [Fact]
    public void Ou_from_the_event_dn_and_fields_from_event_data()
    {
        var r = new CustomRule { Name = "x", Match = new() { EventIds = [4728], Target = new() { InOus = ["OU=Grupy,DC=contoso,DC=test"] }, Fields = [new("data.TicketEncryptionType", "eq", "0x17"), new("computer", "like", "dc*")] } };
        Assert.True(RuleMatcher.Matches(r, Ev(objectDn: "CN=Finanse,OU=Sub,OU=Grupy,DC=contoso,DC=test"), "{\"TicketEncryptionType\":\"0x17\"}", None));
        Assert.False(RuleMatcher.Matches(r, Ev(objectDn: "CN=Finanse,OU=Grupy,DC=fabrikam,DC=test"), "{\"TicketEncryptionType\":\"0x17\"}", None));
        Assert.False(RuleMatcher.Matches(r, Ev(objectDn: "CN=Finanse,OU=Sub,OU=Grupy,DC=contoso,DC=test"), "{\"TicketEncryptionType\":\"0x12\"}", None));
        Assert.False(RuleMatcher.Matches(r, Ev(), "{\"TicketEncryptionType\":\"0x17\"}", None));     // bez DN i bez katalogu nie wiadomo, gdzie leży
    }

    [Fact]
    public void Object_can_be_named_by_its_dn()
    {
        var r = new CustomRule { Name = "x", Match = new() { Categories = [Categories.Group, Categories.Directory], Target = new() { Is = ["S-1-5-21-9-1001", "CN=Finanse,OU=Grupy,DC=contoso,DC=test"] } } };
        Assert.True(RuleMatcher.Matches(r, Ev() with { TargetSid = "S-1-5-21-9-1001" }, "{}", None));
        Assert.True(RuleMatcher.Matches(r, Ev() with { EventId = 5136, Category = Categories.Directory, TargetSid = null, TargetName = null, ObjectDn = "CN=Finanse,OU=Grupy,DC=contoso,DC=test" }, "{}", None));
        Assert.False(RuleMatcher.Matches(r, Ev() with { EventId = 5136, Category = Categories.Directory, TargetSid = null, TargetName = null, ObjectDn = "CN=Inne,OU=Grupy,DC=contoso,DC=test" }, "{}", None));
        Assert.True(CustomRules.NeedsDirectory(r));
        var ctx = new RuleContext(); ctx.BySid["S-1-5-21-9-1001"] = new DirectoryRow { Sid = "S-1-5-21-9-1001", Dn = "CN=Finanse,OU=Grupy,DC=contoso,DC=test" };
        Assert.Equal(RuleMatcher.Key(Ev() with { TargetSid = "S-1-5-21-9-1001" }, "target", ctx), RuleMatcher.Key(Ev() with { TargetSid = null, ObjectDn = "cn=finanse,OU=Grupy,DC=contoso,DC=test" }, "target", ctx));
    }

    [Fact]
    public void Validation_refuses_rules_that_would_match_everything_or_are_broken()
    {
        Assert.NotNull(CustomRules.Validate(new() { Name = "x" }));
        Assert.NotNull(CustomRules.Validate(new() { Name = "x", Match = new() { Actions = ["a"], Fields = [new("data.X", "regex", "(")] } }));
        Assert.NotNull(CustomRules.Validate(new() { Name = "x", Match = new() { Actions = ["a"], Target = new() { InOus = ["Grupy"] } } }));
        Assert.NotNull(CustomRules.Validate(new() { Name = "x", Match = new() { Actions = ["a"] }, Threshold = new(0, 10, "actor", null) }));
        Assert.Null(CustomRules.Validate(new() { Name = "x", Match = new() { Actions = ["a"] }, Threshold = new(3, 10, "source", "actor") }));
    }

    [Fact]
    public void Every_builtin_rule_is_described_and_copies_are_valid()
    {
        foreach (var r in AlertRules.All)
        {
            var (m, t, notes) = BuiltinRules.Describe(r.Id, new(true, Math.Max(1, r.DefaultThreshold), Math.Max(1, r.DefaultMinutes)));
            Assert.True(m is not null || notes.Length > 0, r.Id);
            if (m is not null) Assert.Null(CustomRules.Validate(new() { Name = r.Title.Pl, Severity = r.Severity, Match = m, Threshold = t }));
        }
    }

    [Fact]
    public void Preview_narrows_to_actor_only_for_one_exact_sid()
    {
        static CustomRule R(params string[] actors) => new() { Name = "x", Match = new() { Actions = ["logon"], Actor = new() { Is = actors }, Target = new() { IsNot = ["S-1-5-21-1-2-3-5"] } } };
        Assert.Equal("S-1-5-21-1-2-3-4", CustomRules.OnlyActorSid(R("S-1-5-21-1-2-3-4")));
        Assert.Null(CustomRules.OnlyActorSid(R("S-1-5-21-*"))); Assert.Null(CustomRules.OnlyActorSid(R("jan"))); Assert.Null(CustomRules.OnlyActorSid(R("S-1-5-21-1-2-3-4", "jan"))); Assert.Null(CustomRules.OnlyActorSid(R()));
        Assert.Equal(["S-1-5-21-1-2-3-4", "S-1-5-21-1-2-3-5"], CustomRules.Sids(R("S-1-5-21-1-2-3-4", "adm-*", "*-512")));
    }
}
