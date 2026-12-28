using System.Text;
using System.Text.Json;
using ADMonitoring.Core;
using ADMonitoring.Server;

namespace ADMonitoring.Tests;

public class RuleFileTests
{
    private static readonly string[] Doms = ["contoso.test"];
    private static CustomRule Full(string id = "c-0123456789", string name = "Płace ąę") => new()
    {
        Id = id, Name = name, Description = "opis", Severity = "high", Enabled = false, BasedOn = "brute_force", Domains = ["contoso.test"], UpdatedBy = "jan", UpdatedAt = DateTime.UtcNow,
        Match = new() { EventIds = [4728], Categories = ["group"], Actions = ["member_added"], Success = true, Computers = ["DC*"], OnDomainControllers = true, Attributes = ["member"], Fields = [new("data.X", "eq", "0x17")],
            Actor = new() { IsNot = ["*$"], ExcludeMachines = true }, Target = new() { InGroups = [new("S-1-5-21-1-2-3-512", "Admins")], InOus = ["OU=Grupy,DC=contoso,DC=test"] }, Member = new() { Is = ["a*"] } },
        Threshold = new(5, 10, "actor", "target"),
    };
    private static string File(params CustomRule[] r) => Encoding.UTF8.GetString(RuleFile.Write(r, DateTime.UtcNow, "1.12.0"));
    private static List<ImportItem> Plan(string f, CustomRule[]? have = null, string mode = "skip", bool off = false) { var (e, i) = RuleFile.Plan(f, have ?? [], mode, off, Doms, false); Assert.Null(e); return i; }

    [Fact]
    public void Exported_rule_comes_back_unchanged_and_without_the_author()
    {
        var r = Full(); var f = File(r); Assert.DoesNotContain("jan", f); Assert.DoesNotContain("\"empty\"", f); Assert.Contains("Płace ąę", f);
        var i = Assert.Single(Plan(f)); Assert.Equal(("new", "add"), (i.State, i.Action)); Assert.Empty(i.Warnings);
        Assert.Equal(JsonSerializer.Serialize(r with { UpdatedBy = null, UpdatedAt = null }, Json.Options), JsonSerializer.Serialize(i.Rule, Json.Options));
        Assert.Equal(("same", "skip"), (Plan(f, [r])[0].State, Plan(f, [r], "replace")[0].Action));
    }

    [Fact]
    public void Existing_rule_is_skipped_replaced_or_copied()
    {
        var old = Full() with { Severity = "low" }; var f = File(Full() with { Enabled = true });
        Assert.Equal("skip", Plan(f, [old])[0].Action);
        var rep = Plan(f, [old], "replace", off: true)[0]; Assert.Equal(("replace", old.Id, false), (rep.Action, rep.Rule!.Id, rep.Rule.Enabled));
        var copy = Plan(f, [old], "copy")[0]; Assert.NotEqual(old.Id, copy.Rule!.Id); Assert.Equal("Płace ąę (2)", copy.Rule.Name);
        // ta sama nazwa z innym id: ta sama reguła z innej instalacji
        Assert.Equal("c-aaaaaaaaaa", Plan(File(Full()), [old with { Id = "c-aaaaaaaaaa" }], "replace")[0].Rule!.Id);
    }

    [Fact]
    public void Two_rules_never_overwrite_the_same_existing_one()
    {
        var old = Full("c-aaaaaaaaaa"); var f = File(Full("c-bbbbbbbbbb") with { Severity = "low" }, Full("c-aaaaaaaaaa") with { Severity = "medium" });
        var l = Plan(f, [old], "replace"); Assert.Equal(["replace", "add"], l.Select(x => x.Action)); Assert.Equal(2, l.Select(x => x.Rule!.Id).Distinct().Count());
        Assert.Equal(["new", "error"], Plan(File(Full(), Full() with { Name = "inna" })).Select(x => x.State));
    }

    [Theory]
    [InlineData("""{"name":"x","match":{"eventIds":[1]},"treshold":{"count":5}}""")]                    // literówka
    [InlineData("""{"name":"x","match":{"eventIds":[1],"actor":{"iss":["a"]}}}""")]
    [InlineData("""{"name":"x","name":"y","match":{"eventIds":[1]}}""")]
    [InlineData("""{"id":"../x","name":"x","match":{"eventIds":[1]}}""")]
    [InlineData("""{"name":"x","match":{"eventIds":["a"]}}""")]
    [InlineData("""{"name":"x","match":{}}""")]
    [InlineData("""{"name":"x","match":null}""")]
    [InlineData("""{"name":null,"description":null,"match":{"eventIds":[1]}}""")]
    [InlineData("""{"name":"x","severity":"pilne","match":{"eventIds":[1]}}""")]
    [InlineData("null")]
    [InlineData("5")]
    public void Broken_rule_is_reported_and_the_rest_still_loads(string bad)
    {
        var l = Plan($$$"""{"format":"admonitoring-rules","version":1,"rules":[{{{bad}}},{"name":"dobra","match":{"eventIds":[1]}}]}""");
        Assert.Equal(["error", "new"], l.Select(x => x.State)); Assert.NotNull(l[0].Error); Assert.DoesNotContain("ADMonitoring.Server", l[0].Error); Assert.Matches("^c-[0-9a-f]{10}$", l[1].Rule!.Id);
    }

    [Theory]
    [InlineData("nie json")] [InlineData("[]")] [InlineData("{}")] [InlineData("""{"format":"inny","version":1,"rules":[]}""")]
    [InlineData("""{"format":"admonitoring-rules","version":2,"rules":[{"name":"x"}]}""")] [InlineData("""{"format":"admonitoring-rules","version":1,"rules":[]}""")] [InlineData("""{"format":"admonitoring-rules","rules":[{}]}""")]
    public void Wrong_file_is_refused(string f) => Assert.NotNull(RuleFile.Plan(f, [], "skip", false, Doms, true).Error);

    [Fact]
    public void Unknown_domain_gives_a_warning()
    {
        var r = Full() with { Domains = ["obca.test"] }; r = r with { Match = r.Match with { Target = new() { InOus = ["OU=X,DC=inna,DC=test"] } } };
        Assert.Equal(2, Plan(File(r))[0].Warnings.Count);
    }
}

public abstract partial class StoreContract
{
    private static UserAccess User(params (string, int)[] l) => new() { Sid = "S-1", Name = "op", DisplayName = "op", IsRootAdmin = false, Levels = l.ToDictionary(x => x.Item1, x => x.Item2) };
    private static Alert Al(string id, string domain, DateTime last) => new() { Id = id, DedupeKey = id, Rule = "brute_force", Severity = "high", Domain = domain, Title = id, Details = "d", FirstEvent = last, LastEvent = last, EventCount = 1, Query = "{}", Status = "open", CreatedAt = last, UpdatedAt = last };

    [SkippableFact]
    public async Task Bulk_close_skips_changed_and_foreign_alerts()
    {
        var s = await Create(); var t = Now().AddMinutes(-5).AddTicks(1234560); // mikrosekundy muszą przejść w obie strony
        foreach (var a in new[] { Al("a1", "contoso.test", t), Al("a2", "contoso.test", t), Al("a3", "contoso.test", t), Al("a4", "obca.test", t) }) await s.Panel.RaiseAlertAsync(a, default);
        await s.Panel.UpdateAlertAsync("a2", "in_progress", "ktos", new() { Id = "n", AlertId = "a2", Author = "ktos", Status = "in_progress", Note = "", CreatedAt = t }, default);
        // lista widziana przez użytkownika; potem do a3 dochodzi nowe zdarzenie
        var seen = JsonSerializer.Deserialize<SeenAlert[]>(JsonSerializer.Serialize((await s.Panel.AlertsByIdAsync(["a1", "a2", "a3", "a4"], default)).Select(a => new SeenAlert(a.Id, a.Status, a.LastEvent)), Json.Options), Json.Options)!;
        await s.Panel.RaiseAlertAsync(Al("a3", "contoso.test", t.AddMinutes(1)) with { EventCount = 2 }, default);
        Assert.Equal(2, await AdminApi.BulkAsync(new([.. seen, seen[0], new("brak", "open", t)], "closed", " przegląd "), User(("contoso.test", 3), ("obca.test", 2)), "::1", s.Panel, default));
        var l = (await s.Panel.AlertsByIdAsync(["a1", "a2", "a3", "a4"], default)).ToDictionary(a => a.Id);
        Assert.Equal(["closed", "closed", "open", "open"], new[] { "a1", "a2", "a3", "a4" }.Select(k => l[k].Status)); Assert.Equal(("op", "ktos"), (l["a1"].AssignedTo, l["a2"].AssignedTo));
        Assert.Equal("przegląd", (await s.Panel.AlertNotesAsync("a1", default)).Single().Note); Assert.Empty(await s.Panel.AlertNotesAsync("a3", default));
        var log = Assert.Single(await s.Panel.PanelAuditAsync(null, 10, default)); Assert.Equal(("alert_bulk", "closed: 2 (brute_force 2)"), (log.Action, log.Details));
        // drugi raz ze starą listą: nic do zrobienia i bez wpisu
        Assert.Equal(0, await AdminApi.BulkAsync(new(seen, "closed", null), User(("contoso.test", 3)), null, s.Panel, default)); Assert.Single(await s.Panel.PanelAuditAsync(null, 10, default));
    }

    [SkippableFact]
    public async Task Alert_changed_between_read_and_write_is_left_alone()
    {
        var s = await Create(); var t = Now(); await s.Panel.RaiseAlertAsync(Al("a1", "contoso.test", t), default); var old = await s.Panel.AlertsByIdAsync(["a1"], default);
        await s.Panel.RaiseAlertAsync(Al("a1", "contoso.test", t.AddSeconds(1)) with { EventCount = 2 }, default);
        Assert.Empty(await s.Panel.UpdateAlertsAsync(old, [], "closed", "op", "", t, _ => throw new InvalidOperationException(), default)); Assert.Equal("open", (await s.Panel.AlertAsync("a1", default))!.Status);
    }

    [SkippableFact]
    public async Task State_alert_can_be_closed_in_bulk_although_its_time_moves()
    {
        var s = await Create(); var t = Now(); var a = Al("a1", "contoso.test", t) with { Rule = "agent_problem" }; await s.Panel.RaiseAlertAsync(a, default, false);
        await s.Panel.RaiseAlertAsync(a with { LastEvent = t.AddMinutes(1) }, default, false);
        Assert.Equal(1, await AdminApi.BulkAsync(new([new("a1", "open", t)], "closed", null), User(("contoso.test", 3)), null, s.Panel, default));
        await s.Panel.RaiseAlertAsync(a with { LastEvent = t.AddMinutes(2) }, default, false); Assert.Equal("closed", (await s.Panel.AlertAsync("a1", default))!.Status);
    }

    [SkippableFact]
    public async Task Imported_rules_and_their_log_are_saved_together()
    {
        var s = await Create(); AuditEntry ok = new("S-1", "op", null, "rule_import", "x");
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => s.Panel.SetSettingsAsync([new("custom_rule.c-1", "{}", "op", Now())], [ok, ok with { UserName = null! }], default));
        Assert.Empty(await s.Panel.SettingsAsync(default)); Assert.Empty(await s.Panel.PanelAuditAsync(null, 10, default));
        await s.Panel.SetSettingsAsync([new("custom_rule.c-1", "{}", "op", Now())], [ok], default); await s.Panel.SetSettingsAsync([new("custom_rule.c-1", "null", "op", Now())], [ok], default);
        Assert.Equal("null", Assert.Single(await s.Panel.SettingsAsync(default)).Value); Assert.Equal(2, (await s.Panel.PanelAuditAsync(null, 10, default)).Count);
    }
}
