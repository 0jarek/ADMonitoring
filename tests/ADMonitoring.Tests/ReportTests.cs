using System.IO.Compression;
using System.Text;
using System.Text.Json;
using ADMonitoring.Core;
using ADMonitoring.Server;
using Microsoft.Extensions.Logging.Abstractions;

namespace ADMonitoring.Tests;

public sealed class ReportTests
{
    private static readonly TimeZoneInfo Warsaw = TimeZoneInfo.FindSystemTimeZoneById("Europe/Warsaw");
    private static DateTime U(int y, int m, int d, int h = 0, int min = 0) => new(y, m, d, h, min, 0, DateTimeKind.Utc);

    [Fact]
    public void Periods_follow_local_calendar_and_wait_for_late_events()
    {
        ReportDefinition D(string f, DateTime since) => new() { Frequency = f, Since = since };
        Assert.Empty(D("monthly", U(2026, 11, 10)).Due(U(2026, 12, 1, 4, 59), Warsaw)); Assert.Equal((U(2026, 10, 31, 23), U(2026, 11, 30, 23)), Assert.Single(D("monthly", U(2026, 11, 10)).Due(U(2026, 12, 1, 5), Warsaw)));
        // doba zmiany czasu ma 25 godzin, a okresy stykają się bez dziur
        var days = D("daily", U(2026, 10, 24)).Due(U(2026, 10, 27, 12), Warsaw).ToList(); Assert.Equal(TimeSpan.FromHours(25), days.Single(p => p.From == U(2026, 10, 24, 22)).To - U(2026, 10, 24, 22)); Assert.All(days.Zip(days.Skip(1)), p => Assert.Equal(p.First.To, p.Second.From));
        Assert.Equal(DayOfWeek.Monday, TimeZoneInfo.ConvertTimeFromUtc(Assert.Single(D("weekly", U(2026, 12, 16)).Due(U(2026, 12, 23, 12), Warsaw)).From, Warsaw).DayOfWeek);
        Assert.Equal(U(2026, 9, 30, 22), Assert.Single(D("quarterly", U(2026, 12, 1)).Due(U(2027, 1, 2), Warsaw)).From); Assert.Equal(3, D("monthly", U(2026, 9, 10)).Due(U(2026, 12, 20), Warsaw).Count());
    }

    [Fact]
    public void Packs_use_known_sections()
    {
        var known = typeof(ReportPacks).GetFields().Where(f => f.IsLiteral).Select(f => (string)f.GetRawConstantValue()!).ToHashSet();
        Assert.All(ReportPacks.All, p => { Assert.All(p.Sections, s => Assert.Contains(s.Id, known)); Assert.Equal(p.Sections.Length, p.Sections.DistinctBy(s => s.Id).Count()); if (p.Id != "general") Assert.All(p.Sections, s => Assert.NotEmpty(s.Refs)); });
    }
}

public abstract partial class StoreContract
{
    private static string Html(ReportFiles f) => Encoding.UTF8.GetString(f.Html);
    private static string[] CsvLines(ReportFiles f, string id) { using var z = new ZipArchive(new MemoryStream(f.Csv)); using var r = new StreamReader(z.Entries.Single(e => e.Name.EndsWith($"-{id}.csv")).Open()); return r.ReadToEnd().Split("\r\n", StringSplitOptions.RemoveEmptyEntries).SelectMany(l => l.Split('\n', StringSplitOptions.RemoveEmptyEntries)).ToArray(); }

    [SkippableFact]
    public async Task Report_covers_exactly_its_period_and_domains_in_every_pack()
    {
        var s = await Create(); var now = Now(); var from = now.AddDays(-3); var to = now.AddDays(-1); var b = new ReportBuilder(s.Panel, new(s.Panel));
        await Sync(s, "contoso.test", "S-1-5-21-1-1-1", new DirectoryObject { Guid = "g1", Type = "group", Sid = "S-1-5-21-1-1-1-512", SamName = "Domain Admins", Name = "Domain Admins", Dn = "CN=DA,DC=contoso,DC=test" }, new DirectoryObject { Guid = "u1", Type = "user", Sid = "S-1-5-21-1-1-1-1105", SamName = "jan", Name = "<b>Jan</b>", Dn = "CN=Jan,DC=contoso,DC=test", Enabled = true, PrimaryGroupSid = "S-1-5-21-1-1-1-512" });
        AuditEvent Add(long id, DateTime t, string who, string domain = "contoso.test") => E(id, t) with { Domain = domain, Computer = "DC01." + domain, ActorName = who, ActorDomain = null, TargetSid = "S-1-5-21-1-1-1-512", TargetName = "Domain Admins" };
        await s.Ingest.InsertAsync([Add(1, from, "=poczatek"), Add(2, to.AddSeconds(-1), "<script>koniec"), Add(3, to, "zapozno"), Add(4, from.AddSeconds(-1), "zawczesnie"), Add(5, from.AddHours(1), "obcy", "fabrikam.test"), E(6, from.AddHours(2), 4740), Fail(7, from.AddHours(3), "jan"), .. GpoTests.Events("g1", from.AddHours(1), "baseline", 1, []), .. GpoTests.Events("g2", from.AddHours(2), "changed", 2, [GpoTests.F(@"Machine\Scripts\Startup\a.bat", "x"u8.ToArray(), false)], record: 9)], default);
        await s.Panel.RaiseAlertAsync(Al("1", from.AddHours(1), "critical"), default);
        foreach (var p in ReportPacks.All) foreach (var lang in new[] { "pl", "en" })
        {
            var (run, f) = await b.BuildAsync(new() { Name = "R <i>", Pack = p.Id, Language = lang }, from, to, Contoso, "ja", false, true, true, now, default); var html = Html(f);
            Assert.DoesNotContain("<script", html); Assert.DoesNotContain("<i>", html); Assert.DoesNotContain("obcy", html); Assert.DoesNotContain("zapozno", html); Assert.DoesNotContain("zawczesnie", html); Assert.Equal(p.Sections.Length, JsonDocument.Parse(run.Summary).RootElement.GetArrayLength());
            Assert.Equal(run.Sha256, ReportBuilder.Hash(f.Html, f.Csv)); if (p.Sections.Any(x => x.Id == ReportPacks.Gpo)) Assert.Contains("a.bat", html); var csv = CsvLines(f, "privileged_changes"); Assert.Equal(3, csv.Length); Assert.Contains(csv, l => l.Contains("'=poczatek"));
            Assert.Contains("contoso.test\\jan", string.Concat(CsvLines(f, "privileged")));
            Assert.True(await s.Panel.AddReportAsync(run, f, default));
        }
        // bez synchronizacji katalogu pusta tabela uprawnień musi mówić, że brakuje danych
        var blind = (await b.BuildAsync(new() { Name = "R", Pack = "pci" }, from, to, ["contoso.test", "fabrikam.test"], "ja", false, true, true, now, default)).Files; Assert.Contains("NIEPEŁNE: brak aktualnych danych z katalogu AD dla: fabrikam.test", Html(blind)); Assert.Contains(CsvLines(blind, "completeness"), l => l.Contains("fabrikam.test") && l.Contains("nigdy nie zsynchronizowany"));
        Assert.DoesNotContain("NIEPEŁNE", Html((await b.BuildAsync(new() { Name = "R", Pack = "pci" }, from, to, Contoso, "ja", false, true, true, now, default)).Files));
        // role i dziennik panelu: audytor nic, administrator przy części domen tylko role przycięte do tych domen
        await s.Panel.AddAssignmentAsync(new() { Id = "a1", GroupSid = "S-9", GroupName = "Audytorzy", Role = "auditor", Domains = "contoso.test,tajna.test", CreatedBy = "x", CreatedAt = now }, default); await s.Panel.AuditAsync("S-1", "x", "", "assignment_add", "wpis-dziennika", default);
        async Task<string> Access(bool admin, bool full) => string.Join("\n", CsvLines((await b.BuildAsync(new() { Name = "R", Pack = "general" }, from, now.AddMinutes(5), Contoso, "ja", false, admin, full, now, default)).Files, "panel_access"));
        Assert.DoesNotContain("Audytorzy", await Access(false, false)); var part = await Access(true, false); Assert.Contains("Audytorzy", part); Assert.DoesNotContain("tajna", part); Assert.DoesNotContain("wpis-dziennika", part); Assert.Contains("wpis-dziennika", await Access(true, true));
        var all = await s.Panel.ReportsAsync(100, default); Assert.Equal(12, all.Count); var one = all[0]; var files = (await s.Panel.ReportFilesAsync(one.Id, default))!; Assert.Equal(one.Sha256, ReportBuilder.Hash(files.Html, files.Csv));
        await s.Panel.AddSignoffAsync(new() { Id = "p1", RunId = one.Id, SignedAt = now, UserSid = "S-1", UserName = "ja", Decision = "issues", Note = "n", Sha256 = one.Sha256 }, default); Assert.Equal("issues", Assert.Single(await s.Panel.SignoffsAsync([one.Id], default)).Decision);
    }

    [SkippableFact]
    public async Task Recurring_reports_are_created_once_per_period_and_sent()
    {
        var s = await Create(); var now = new DateTime(2026, 12, 20, 12, 0, 0, DateTimeKind.Utc); await using var srv = new FakeServer("smtp") { Status = 500 }; var ch = NotifyTests.Channels(s.Panel);
        await ch.SaveAsync(new() { Id = "n-m", Name = "m", Type = "email", Host = "127.0.0.1", Port = srv.Port, Transport = "none", From = "a@b.test", To = ["x@y.test"], Enabled = false }, "t", default);
        await s.Panel.SetSettingAsync(new(ReportWorker.Prefix + "d1", JsonSerializer.Serialize(new ReportDefinition { Id = "d1", Name = "Miesięczny", Pack = "sox", Since = new(2026, 9, 10, 0, 0, 0, DateTimeKind.Utc), ChannelId = "n-m", Recipients = ["szef@firma.test"], Attach = true }, Json.Options), "t", now), default);
        var w = new ReportWorker(s.Panel, new(s.Panel, new(s.Panel)), ch, NotifyTests.Sender, null!, null!, NullLogger<ReportWorker>.Instance);
        for (var i = 0; i < 5; i++) await w.RunAsync(now.AddMinutes(i), TimeZoneInfo.Utc, Contoso, default);
        var runs = (await s.Panel.ReportsAsync(100, default)).OrderBy(r => r.PeriodFrom).ToList(); Assert.Equal([9, 10, 11], runs.Select(r => r.PeriodFrom.Month)); string[] ids = [.. runs.Select(r => r.Id)];
        Assert.All(await s.Panel.DeliveriesAsync(ids, default), d => { Assert.Equal("pending", d.Status); Assert.NotNull(d.Error); });
        srv.Status = 200; var before = srv.Got.Count; await w.RunAsync(now.AddMinutes(30), TimeZoneInfo.Utc, Contoso, default); var mail = (await srv.Wait(before + 3))[^1]; Assert.Equal(before + 3, srv.Got.Count);
        Assert.Contains("RCPT TO:<szef@firma.test>", mail); Assert.Contains("application/zip", mail); Assert.DoesNotContain("x@y.test", mail); Assert.All(await s.Panel.DeliveriesAsync(ids, default), d => Assert.Equal("sent", d.Status));
        Assert.False(await s.Panel.AddReportAsync(runs[0] with { Id = "drugi" }, new(), default));
    }

    [SkippableFact]
    public async Task Delivery_is_saved_with_the_report_and_is_never_left_pending()
    {
        var s = await Create(); var now = new DateTime(2026, 12, 20, 12, 0, 0, DateTimeKind.Utc); await using var srv = new FakeServer("smtp"); var ch = NotifyTests.Channels(s.Panel);
        await ch.SaveAsync(new() { Id = "n-m", Name = "m", Type = "email", Host = "127.0.0.1", Port = srv.Port, Transport = "none", From = "a@b.test", To = ["x@y.test"], Enabled = false }, "t", default);
        await s.Panel.SetSettingAsync(new(ReportWorker.Prefix + "d1", JsonSerializer.Serialize(new ReportDefinition { Id = "d1", Name = "M", Pack = "sox", Since = now, ChannelId = "n-m", Recipients = ["szef@firma.test"] }, Json.Options), "t", now), default);
        ReportRun R(string id, DateTime at, string? def) => new() { Id = id, DefinitionId = def, Name = id, Pack = "sox", Domains = "contoso.test", PeriodFrom = at, PeriodTo = at.AddDays(1), CreatedAt = at, CreatedBy = "t", Language = "pl", Summary = "[]", Sha256 = "x" };
        ReportDelivery D(string id) => new() { RunId = id, Status = "pending", UpdatedAt = now.AddHours(-3) };
        // błędne zlecenie cofa także raport, więc następny przebieg utworzy oba
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => s.Panel.AddReportAsync(R("zly", now.AddDays(-3), "d1"), new() { Html = [1], Csv = [1] }, default, D("zly") with { Status = "?" })); Assert.Empty(await s.Panel.ReportsAsync(10, default));
        await s.Panel.AddReportAsync(R("czeka", now.AddDays(-2), "d1"), new() { Html = [1], Csv = [1] }, default, D("czeka")); await s.Panel.AddReportAsync(R("stary", now.AddDays(-8), "d1"), new() { Html = [1], Csv = [1] }, default, D("stary"));
        for (var i = 0; i < 101; i++) await s.Panel.AddReportAsync(R($"r{i}", now.AddMinutes(-200 + i), null), new() { Html = [1], Csv = [1] }, default);
        var w = new ReportWorker(s.Panel, new(s.Panel, new(s.Panel)), ch, NotifyTests.Sender, null!, null!, NullLogger<ReportWorker>.Instance); await w.RunAsync(now, TimeZoneInfo.Utc, Contoso, default);
        var d = (await s.Panel.DeliveriesAsync(["czeka", "stary"], default)).ToDictionary(x => x.RunId); Assert.Equal("sent", d["czeka"].Status); Assert.Equal("failed", d["stary"].Status); Assert.Contains("7 dni", d["stary"].Error); Assert.Single(srv.Got);
    }
}

public abstract partial class StoreContract
{
    // wykresy i liczniki liczą się z sum godzinowych; wynik ma być identyczny jak z samych eventów
    [SkippableFact]
    public async Task Hourly_sums_always_match_events()
    {
        var s = await Create(); var now = Now(); var r = new Random(7); (string C, string A, int Id)[] kinds = [("logon", "logon", 4624), ("logon", "logon_failed", 4625), ("group", "member_added", 4728), ("system", "service_installed", 7045)];
        var all = Enumerable.Range(1, 600).Select(i => { var k = kinds[r.Next(4)]; return E(i, now.AddMinutes(-r.Next(60 * 24 * 9)).AddSeconds(-r.Next(60))) with { Category = k.C, Action = k.A, EventId = k.Id, Success = k.Id != 4625, Domain = r.Next(3) == 0 ? "fabrikam.test" : "contoso.test", ActorName = r.Next(3) switch { 0 => "WS1$", 1 => null, _ => "jan" }, ActorSid = r.Next(5) == 0 ? "S-1-5-18" : null }; }).ToList();
        foreach (var part in all.Chunk(100)) await s.Ingest.InsertAsync(part, default);
        Assert.Equal(0, (await s.Ingest.InsertAsync([.. all.Take(150)], default)).Inserted);       // powtórzona paczka nie liczy się drugi raz
        string[] both = [.. Contoso, "fabrikam.test"];
        foreach (var domains in new[] { both, Contoso }) foreach (var (from, to) in new (DateTime?, DateTime?)[] { (null, null), (now.AddDays(-7), now), (now.AddDays(-7).AddMinutes(-13), now.AddMinutes(-37)), (now.AddMinutes(-90), now.AddMinutes(-10)), (now.AddMinutes(-20), now), (now.AddDays(-2), null) })
            foreach (var q in new EventQuery[] { new() { Domains = domains }, new() { Domains = domains, Success = false }, new() { Domains = domains, ExcludeMachineActors = true }, new() { Domains = domains, Categories = ["logon", "group"], EventIds = [4625, 4728] }, new() { Domains = domains, Actions = ["logon"], ExcludeMachineActors = true, Success = true } })
            {
                var x = q with { From = from, To = to };
                var want = all.Where(e => domains.Contains(e.Domain) && (from is null || e.Time >= from) && (to is null || e.Time < to) && (x.Success is null || e.Success == x.Success) && (x.Categories.Length == 0 || x.Categories.Contains(e.Category)) && (x.Actions.Length == 0 || x.Actions.Contains(e.Action)) && (x.EventIds.Length == 0 || x.EventIds.Contains(e.EventId)) && (!x.ExcludeMachineActors || e.ActorName != "WS1$" && e.ActorSid != "S-1-5-18")).ToList();
                Assert.Equal(want.Count, await s.Panel.CountAsync(x, default));
                foreach (var by in new[] { "category", "action", "domain", "success" }) foreach (var daily in new[] { true, false })
                    Assert.Equal(want.GroupBy(e => (daily ? e.Time.Date : e.Time.Date.AddHours(e.Time.Hour), by switch { "category" => e.Category, "action" => e.Action, "domain" => e.Domain, _ => e.Success ? "success" : "failure" })).ToDictionary(g => g.Key, g => (long)g.Count()).OrderBy(g => g.Key),
                        (await s.Panel.TimelineAsync(x, by, daily, default)).ToDictionary(b => (DateTime.SpecifyKind(b.Time, DateTimeKind.Unspecified), b.Key!), b => b.Count).OrderBy(g => g.Key));
            }
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("panel", "UPDATE event_hourly SET events = 0")); await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("ingest", "DELETE FROM event_hourly"));
    }

    [SkippableFact]
    public async Task Hourly_sums_leave_with_the_month()
    {
        var s = await Create(); var now = Now(); var old = now.AddMonths(-14); var older = now.AddMonths(-30); var q = new EventQuery { Domains = Contoso };
        await s.Ingest.InsertAsync([E(1, now), E(2, old), E(3, old), E(4, older)], default); Assert.Equal(4, await s.Panel.CountAsync(q, default));
        await s.Maintenance.ArchiveMonthAsync(new(old.Year, old.Month, 1), default); Assert.Equal(2, await s.Panel.CountAsync(q, default));
        await s.Purge.DropMonthAsync(new(older.Year, older.Month, 1), false, "porządki", default); Assert.Equal(1, await s.Panel.CountAsync(q, default)); Assert.Single(await s.Panel.TimelineAsync(q, "domain", true, default));
        await s.Ingest.InsertAsync([E(5, old)], default); Assert.Equal(2, await s.Panel.CountAsync(q, default));     // spóźniony event znów się liczy
    }
}
