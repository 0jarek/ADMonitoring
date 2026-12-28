using System.IO.Compression;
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
    private static List<ImportItem> Plan(string f, CustomRule[]? have = null, string mode = "skip", bool off = false) { var (e, i) = RuleFile.Plan([new("f.json", f)], have ?? [], mode, off, Doms, false); Assert.Null(e); return i; }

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
    public void Wrong_file_is_refused(string f) => Assert.NotNull(RuleFile.Plan([new("f.json", f)], [], "skip", false, Doms, true).Error);

    private static byte[] Zip(params (string Name, string Text)[] f) { using var ms = new MemoryStream(); using (var z = new ZipArchive(ms, ZipArchiveMode.Create, true)) foreach (var (n, t) in f) { using var w = new StreamWriter(z.CreateEntry(n).Open()); w.Write(t); } return ms.ToArray(); }

    [Fact]
    public void Zip_export_has_one_file_per_rule_and_loads_back()
    {
        CustomRule[] all = [Full("c-0000000001", "Płace: zmiana / \"ŁÓDŹ\" ../x"), Full("c-0000000002", "Płace: zmiana / \"ŁÓDŹ\" ../x"), Full("c-0000000003", "日本")];
        var zip = RuleFile.WriteZip(all, DateTime.UtcNow, "1"); using (var z = new ZipArchive(new MemoryStream(zip))) Assert.Equal(["place-zmiana-lodz-x-c-0000000001.json", "place-zmiana-lodz-x-c-0000000002.json", "c-0000000003.json"], z.Entries.Select(e => e.FullName));
        var (err, files) = RuleFile.Open([new("r.zip", zip)]); Assert.Null(err); Assert.Equal(3, files.Count); Assert.All(files, f => Assert.Equal("new", Assert.Single(Plan(f.Text)).State));
        var (e2, items) = RuleFile.Plan(files, all, "skip", false, Doms, false); Assert.Null(e2); Assert.All(items, x => Assert.Equal("same", x.State));
    }

    [Fact]
    public void Largest_allowed_set_loads_back_and_a_larger_one_is_refused()
    {
        CustomRule Big(int i, int len) => Full($"c-{i:x10}", $"R {i}") with { Description = new string('ą', len) };
        Assert.Null(RuleFile.TooLarge(Big(1, 30_000))); Assert.NotNull(RuleFile.TooLarge(Big(1, 33_000))); Assert.Equal("error", Plan(File(Big(1, 33_000)))[0].State);
        var all = Enumerable.Range(1, RuleFile.MaxRules).Select(i => Big(i, 2000)).ToArray(); Assert.Null(RuleFile.TooMany(all)); Assert.NotNull(RuleFile.TooMany([.. all, Big(9999, 1)])); Assert.NotNull(RuleFile.TooMany([.. all.Take(600).Select((_, i) => Big(i, 30_000))]));
        var (err, files) = RuleFile.Open([new("r.zip", RuleFile.WriteZip(all, DateTime.UtcNow, "1"))]); Assert.Null(err);
        var (e2, items) = RuleFile.Plan(files, [], "skip", false, Doms, false); Assert.Null(e2); Assert.Equal(all.Select(r => r.Id), items.Select(x => x.Rule!.Id)); Assert.All(items, x => Assert.Equal("add", x.Action));
    }

    [Fact]
    public void Several_files_and_archives_are_one_import()
    {
        var (err, files) = RuleFile.Open([new("a.json", Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(File(Full("c-0000000001", "A")))).ToArray()), new("b.zip", Zip(("czytaj.txt", "x"), ("__MACOSX/._b.json", "x"), ("pod/b.json", File(Full("c-0000000002", "B"), Full("c-0000000003", "C"))), ("zly.json", "{"), ("dubel.json", File(Full("c-0000000001", "D")))))]);
        Assert.Null(err); var (e2, l) = RuleFile.Plan(files, [], "skip", false, Doms, false); Assert.Null(e2);
        Assert.Equal([("a.json", "A", "new"), ("pod/b.json", "B", "new"), ("pod/b.json", "C", "new"), ("zly.json", "zly.json", "error"), ("dubel.json", "D", "error")], l.Select(x => (x.File, x.Name, x.State)));
    }

    [Fact]
    public void Hostile_or_damaged_archives_are_refused()
    {
        Txt? E(params UploadedFile[] f) => RuleFile.Open(f).Error; var ok = Zip(("a.json", File(Full())));
        Assert.Null(E(new UploadedFile("a.zip", ok))); Assert.NotNull(E()); Assert.NotNull(E(new UploadedFile("a.zip", ok[..(ok.Length / 2)]))); Assert.NotNull(E(new UploadedFile("a.zip", "PK\u0003\u0004"u8.ToArray()))); Assert.NotNull(E(new UploadedFile("a.zip", Zip(("a.txt", "x")))));
        // bomba: 60 MB zer w kilkudziesięciu KB, także rozłożona na kilka plików
        var bomb = Zip(("a.json", new string('0', 60_000_000))); Assert.True(bomb.Length < 200_000); Assert.NotNull(E(new UploadedFile("a.zip", bomb))); var part = Zip(("a.json", new string('0', 30_000_000))); Assert.NotNull(E(new("a.zip", part), new("b.zip", part)));
        Assert.NotNull(E(new UploadedFile("a.zip", Zip([.. Enumerable.Range(0, RuleFile.MaxRules + 1).Select(i => ($"{i}.json", "{}"))]))));
    }

    [Fact]
    public void Preview_token_changes_with_the_rules_file_and_options()
    {
        var a = new Setting(CustomRules.Prefix + "c-1", "{}", "x", DateTime.UnixEpoch); string T(Setting[] l, string f = "f", string m = "skip", bool d = false) => RuleFile.Token(l, [new("a", f)], m, d);
        var t = T([a]); Assert.Equal(t, T([new("rule.x", "1", "x", DateTime.UtcNow), a]));
        Assert.Equal(6, new[] { t, T([]), T([a with { UpdatedAt = DateTime.UtcNow }]), T([a], "g"), T([a], m: "copy"), T([a], d: true) }.Distinct().Count());
    }

    [Fact]
    public void Unknown_domain_gives_a_warning()
    {
        var r = Full() with { Domains = ["obca.test"] }; r = r with { Match = r.Match with { Target = new() { InOus = ["OU=X,DC=inna,DC=test"] } } };
        Assert.Equal(2, Plan(File(r))[0].Warnings.Count);
    }
}

internal static class AlertTestExtensions
{
    /// <summary>Skrót dla testów: zmienia alert w jego obecnym stanie.</summary>
    public static async Task UpdateAlertAsync(this IPanelStore s, string id, string status, string who, AlertNote n, CancellationToken ct) =>
        Assert.Single(await s.UpdateAlertsAsync([new((await s.AlertAsync(id, ct))!, true)], status, who, n.Note ?? "", n.CreatedAt, _ => new(null, "test", null, "test", ""), ct));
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
        var seen = JsonSerializer.Deserialize<SeenAlert[]>(JsonSerializer.Serialize((await s.Panel.AlertsByIdAsync(["a1", "a2", "a3", "a4"], default)).Select(a => new SeenAlert(a.Id, a.Status, a.LastEvent, a.EventCount)), Json.Options), Json.Options)!;
        await s.Panel.RaiseAlertAsync(Al("a3", "contoso.test", t.AddMinutes(1)) with { EventCount = 2 }, default);
        Assert.Equal(2, await AdminApi.BulkAsync(new([.. seen, seen[0], new("brak", "open", t, 1)], "closed", " przegląd "), User(("contoso.test", 3), ("obca.test", 2)), "::1", s.Panel, default));
        var l = (await s.Panel.AlertsByIdAsync(["a1", "a2", "a3", "a4"], default)).ToDictionary(a => a.Id);
        Assert.Equal(["closed", "closed", "open", "open"], new[] { "a1", "a2", "a3", "a4" }.Select(k => l[k].Status)); Assert.Equal(("op", "ktos"), (l["a1"].AssignedTo, l["a2"].AssignedTo));
        Assert.Equal("przegląd", (await s.Panel.AlertNotesAsync("a1", default)).Single().Note); Assert.Empty(await s.Panel.AlertNotesAsync("a3", default));
        var log = Assert.Single(await s.Panel.PanelAuditAsync(null, 10, default), x => x.Action == "alert_bulk"); Assert.Equal(("alert_bulk", "closed: 2 (brute_force 2)"), (log.Action, log.Details));
        // drugi raz ze starą listą: nic do zrobienia i bez wpisu
        Assert.Equal(0, await AdminApi.BulkAsync(new(seen, "closed", null), User(("contoso.test", 3)), null, s.Panel, default)); Assert.Single(await s.Panel.PanelAuditAsync(null, 10, default), x => x.Action == "alert_bulk");
    }

    [SkippableFact]
    public async Task Alert_changed_between_read_and_write_is_left_alone()
    {
        var s = await Create(); var t = Now(); await s.Panel.RaiseAlertAsync(Al("a1", "contoso.test", t), default); var old = await s.Panel.AlertsByIdAsync(["a1"], default);
        await s.Panel.RaiseAlertAsync(Al("a1", "contoso.test", t.AddSeconds(1)) with { EventCount = 2 }, default);
        Assert.Empty(await s.Panel.UpdateAlertsAsync([.. old.Select(a => new AlertChange(a, true))], "closed", "op", "", t, _ => throw new InvalidOperationException(), default)); Assert.Equal("open", (await s.Panel.AlertAsync("a1", default))!.Status);
    }

    [SkippableFact]
    public async Task State_alert_can_be_closed_in_bulk_although_its_time_moves()
    {
        var s = await Create(); var t = Now(); var a = Al("a1", "contoso.test", t) with { Rule = "agent_problem" }; await s.Panel.RaiseAlertAsync(a, default, false);
        await s.Panel.RaiseAlertAsync(a with { LastEvent = t.AddMinutes(1) }, default, false);
        Assert.Equal(1, await AdminApi.BulkAsync(new([new("a1", "open", t, 1)], "closed", null), User(("contoso.test", 3)), null, s.Panel, default));
        await s.Panel.RaiseAlertAsync(a with { LastEvent = t.AddMinutes(2) }, default, false); Assert.Equal("closed", (await s.Panel.AlertAsync("a1", default))!.Status);
    }

    [SkippableFact]
    public async Task Imported_rules_and_their_log_are_saved_together()
    {
        var s = await Create(); var first = new Setting("custom_rule.c-1", "{}", "op", Now().AddTicks(1234560)); AuditEntry ok = new("S-1", "op", null, "rule_import", "x");
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => s.Panel.SetSettingsAsync([new(first, null)], [ok, ok with { UserName = null! }], default));
        Assert.Empty(await s.Panel.SettingsAsync(default)); Assert.Empty(await s.Panel.PanelAuditAsync(null, 10, default));
        Assert.True(await s.Panel.SetSettingsAsync([new(first, null)], [ok], default)); var read = Assert.Single(await s.Panel.SettingsAsync(default)); Assert.True(await s.Panel.SetSettingsAsync([new(first with { Value = "null", UpdatedAt = first.UpdatedAt.AddTicks(10) }, read)], [ok], default));
        // ktoś zdążył zmienić albo dodać: żadna z reguł się nie zapisuje
        Assert.False(await s.Panel.SetSettingsAsync([new(new("custom_rule.c-0", "{}", "op", Now()), null), new(first, read)], [ok], default)); Assert.False(await s.Panel.SetSettingsAsync([new(first, null)], [ok], default));
        Assert.Equal("null", Assert.Single(await s.Panel.SettingsAsync(default)).Value); Assert.Equal(2, (await s.Panel.PanelAuditAsync(null, 10, default)).Count);
    }

    [SkippableFact]
    public async Task Late_event_that_only_raises_the_count_is_not_missed()
    {
        var s = await Create(); var t = Now(); var a = Al("a1", "contoso.test", t); await s.Panel.RaiseAlertAsync(a, default); var seen = new SeenAlert("a1", "open", t, 1);
        await s.Panel.RaiseAlertAsync(a with { EventCount = 5 }, default); var now = (await s.Panel.AlertAsync("a1", default))!;
        Assert.False(AdminApi.Unchanged(now, seen, "closed")); Assert.True(AdminApi.Unchanged(now, seen, "in_progress"));       // wzięcie alertu niczego nie ukrywa
        Assert.Equal(0, await AdminApi.BulkAsync(new([seen], "closed", null), User(("contoso.test", 3)), null, s.Panel, default));
        Assert.Equal(1, await AdminApi.BulkAsync(new([seen with { EventCount = 5 }], "closed", null), User(("contoso.test", 3)), null, s.Panel, default));
        await s.Panel.RaiseAlertAsync(a with { EventCount = 5 }, default); Assert.Equal("closed", (await s.Panel.AlertAsync("a1", default))!.Status);
        await s.Panel.RaiseAlertAsync(a with { EventCount = 6 }, default); Assert.Equal("open", (await s.Panel.AlertAsync("a1", default))!.Status);
    }

    [SkippableFact]
    public async Task Two_operators_at_once_change_an_alert_only_once()
    {
        var s = await Create(); var t = Now(); await s.Panel.RaiseAlertAsync(Al("a1", "contoso.test", t), default); var a = (await s.Panel.AlertAsync("a1", default))!;
        Task<IReadOnlyList<Alert>> Do(string who, string status) => s.Panel.UpdateAlertsAsync([new(a, status == "closed")], status, who, "", t, _ => new(null, who, null, "alert_update", ""), default);
        var r = await Task.WhenAll(Do("ala", "closed"), Do("jan", "in_progress")); Assert.Equal(1, r.Sum(x => x.Count));
        Assert.Single(await s.Panel.AlertNotesAsync("a1", default)); Assert.Single(await s.Panel.PanelAuditAsync(null, 10, default));
        // wpis w dzienniku i zmiana to jedna transakcja
        a = (await s.Panel.AlertAsync("a1", default))!; await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => s.Panel.UpdateAlertsAsync([new(a, false)], "false_positive", "ala", "", t, _ => new(null, null!, null, "x", ""), default));
        Assert.Equal(a.Status, (await s.Panel.AlertAsync("a1", default))!.Status);
    }

    [SkippableFact]
    public async Task Alert_filters_reach_beyond_the_page()
    {
        var s = await Create(); var t = Now(); for (var i = 0; i < 12; i++) await s.Panel.RaiseAlertAsync(Al($"n{i:D2}", "contoso.test", t), default);
        await s.Panel.RaiseAlertAsync(Al("stary", "contoso.test", t.AddDays(-9)) with { Rule = "log_cleared", Severity = "critical" }, default); await s.Panel.RaiseAlertAsync(Al("obcy", "obca.test", t), default);
        Assert.DoesNotContain(await s.Panel.AlertsAsync(Contoso, "open", null, 10, default), a => a.Id == "stary");
        Assert.Equal("stary", Assert.Single(await s.Panel.AlertsAsync(Contoso, "open", null, 10, default, rule: "log_cleared")).Id); Assert.Equal("stary", Assert.Single(await s.Panel.AlertsAsync(Contoso, null, null, 10, default, severity: "critical")).Id);
        var ids = new List<string>(); for (var o = 0; o < 15; o += 5) ids.AddRange((await s.Panel.AlertsAsync(Contoso, "open", null, 5, default, offset: o)).Select(a => a.Id)); Assert.Equal(13, ids.Distinct().Count()); Assert.Equal(13, ids.Count);
        Assert.Equal([("brute_force", "high", 12L), ("log_cleared", "critical", 1L)], (await s.Panel.AlertCountsAsync(Contoso, "open", null, default)).OrderBy(c => c.Rule).Select(c => (c.Rule, c.Severity, c.Count))); Assert.Single(await s.Panel.AlertCountsAsync(Contoso, null, t.AddDays(-1), default));
    }

    [SkippableFact]
    public async Task Privileged_groups_are_found_in_a_directory_of_any_size()
    {
        var s = await Create(); var now = Now(); const string d = "S-1-5-21-1-1-1"; var from = now.AddDays(-1);
        DirectoryObject G(string n, string sid) => new() { Guid = "g" + n, Type = "group", Sid = sid, SamName = n, Name = n, Dn = $"CN={n},DC=contoso,DC=test" };
        var user = new DirectoryObject { Guid = "u1", Type = "user", Sid = d + "-1105", SamName = "jan", Name = "jan", Dn = "CN=jan,DC=contoso,DC=test", Enabled = true };
        await Sync(s, "contoso.test", d, [.. Enumerable.Range(0, 20_001).Select(i => G($"a{i:D5}", $"{d}-{10_000 + i}")), user, G("zzz-512", d + "-1512"), G("Zmieniona nazwa", d + "-512") with { Members = ["CN=jan,DC=contoso,DC=test"] }, G("zDNSadmins", d + "-1601"), G("DNSADMINS", d + "-1600"), G("Administratorzy", "S-1-5-32-544")]);
        Assert.Equal([d + "-1600", d + "-512", "S-1-5-32-544"], (await WellKnownSids.PrivilegedGroupsAsync(s.Panel, Contoso, true, default)).Select(g => g.Sid!).Order(StringComparer.Ordinal));
        Assert.Equal("jan", Assert.Single(await DirectoryApi.PrivilegedAsync(s.Panel, Contoso, default)).Member.SamName);
        await s.Ingest.InsertAsync([E(1, now.AddHours(-2)) with { TargetSid = d + "-512", TargetName = "Zmieniona nazwa", ActorName = "sprawca" }], default);
        var f = (await new ReportBuilder(s.Panel, new(s.Panel)).BuildAsync(new() { Name = "R", Pack = "general" }, from, now, Contoso, "ja", false, true, true, now, default)).Files;
        Assert.Contains(CsvLines(f, "privileged_changes"), l => l.Contains("sprawca")); Assert.Contains("sprawca", Html(f)); Assert.Contains("contoso.test\\jan", string.Concat(CsvLines(f, "privileged")));
    }
}
