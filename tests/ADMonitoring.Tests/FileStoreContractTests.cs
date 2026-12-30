using System.Text.Json;
using ADMonitoring.Core;
using ADMonitoring.Server;
using Microsoft.Extensions.Logging.Abstractions;

namespace ADMonitoring.Tests;

public sealed record FileStores(IPanelStore Panel, IFileIngestStore Ingest, IFileStore Files, IPurgeStore Purge);

/// <summary>Baza operacji na plikach: te same wymagania na obu silnikach.</summary>
public abstract partial class StoreContract
{
    protected abstract Task<FileStores> CreateFiles();
    private const string Jan = "S-1-5-21-1-2-3-1101", Obcy = "S-1-5-21-1-2-3-1102";
    private static FileOp F(long id, string action = FileActions.Modified, string path = @"D:\Dane\a.txt", DateTime? t = null, string sid = Jan, string? target = null, string server = "fs01.contoso.test", string? detail = null, int count = 1) => new()
    {
        Time = t ?? T0, LastTime = t ?? T0, Server = server, RecordId = id, Action = action, Success = action != FileActions.Denied, Path = path, Target = target, ActorSid = sid, ActorName = sid == Jan ? "jan" : "obcy", ActorDomain = "CONTOSO", SourceIp = "10.0.0.7", Share = "Dane", Detail = detail, Count = count,
    };
    private static FileQuery Q(string? path = null) => new() { Domains = Contoso, Path = path };

    [SkippableFact]
    public async Task Files_repeated_batch_adds_nothing_and_dictionaries_are_shared()
    {
        var s = await CreateFiles(); Assert.True(await s.Ingest.IsReadyAsync(default)); Assert.True(await s.Files.IsReadyAsync(default));
        FileOp[] b = [F(1), F(2, FileActions.Read), F(3, FileActions.Renamed, target: @"D:\Dane\Stare"), F(4, path: @"d:\dane\A.TXT", detail: "{\"x\":\"żółć\"}", count: 3)];
        Assert.Equal(new IngestResult(4, 4), await s.Ingest.InsertAsync(b, default)); Assert.Equal(new IngestResult(5, 1), await s.Ingest.InsertAsync([.. b, F(5)], default));
        var all = await s.Files.FilesAsync(Q(), null, 100, default); Assert.Equal(5, all.Count);
        Assert.Single(all.Select(r => r.Path).Distinct());       // ścieżka różni się tylko wielkością liter
        var r = all.Single(x => x.RecordId == 4); Assert.Equal((3, "{\"x\":\"żółć\"}", "jan", "CONTOSO", "10.0.0.7", "contoso.test", T0), (r.Count, r.Detail, r.ActorName, r.ActorDomain, r.SourceIp, r.Domain, r.Time)); Assert.Equal(DateTimeKind.Utc, r.Time.Kind);
        Assert.Equal(@"D:\Dane\Stare", all.Single(x => x.RecordId == 3).Target);
        Assert.Equal(r.Id, (await s.Files.FileAsync(r.Id, r.Time, Contoso, default))!.Id); Assert.Null(await s.Files.FileAsync(r.Id, r.Time, ["inna.test"], default));
        Assert.Empty(await s.Files.FilesAsync(Q() with { Domains = ["inna.test"] }, null, 10, default)); Assert.Empty(await s.Files.FilesAsync(Q() with { Domains = [] }, null, 10, default));
    }

    [SkippableFact]
    public async Task Files_concurrent_batches_do_not_duplicate()
    {
        var s = await CreateFiles(); var b = Enumerable.Range(1, 300).Select(i => F(i, path: $@"D:\Dane\{i}.txt")).ToArray();
        Assert.Equal(300, (await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => s.Ingest.InsertAsync(b, default)))).Sum(x => x.Inserted));
        Assert.Equal(300, (await s.Files.CountsAsync(Q(), false, default)).Sum(c => c.Count));
    }

    [SkippableFact]
    public async Task Files_odd_values_do_not_stop_the_batch()
    {
        var s = await CreateFiles(); var longer = @"D:\" + string.Join('\\', Enumerable.Repeat(new string('x', 200), 30));
        Assert.Equal(4, (await s.Ingest.InsertAsync([F(1, path: longer), F(2, t: new(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc)), F(3) with { ActorSid = null, ActorName = null, ActorDomain = null }, F(4, path: "D:\\a\0b"), F(5, "z_nowszej_wersji")], default)).Inserted);
        var all = await s.Files.FilesAsync(Q(), null, 10, default); Assert.Equal(4, all.Count); Assert.All(all, r => Assert.True(r.Time.Year > 2000)); Assert.Null(all.Single(r => r.RecordId == 3).ActorName);
    }

    [SkippableFact]
    public async Task Files_filters()
    {
        var s = await CreateFiles();
        await s.Ingest.InsertAsync([F(1, path: @"D:\Dane\Kadry\place_100%.xlsx"), F(2, FileActions.Read, @"D:\Dane\Kadry\place_100%.xlsx", sid: Obcy), F(3, path: @"D:\Dane\Kadry2\x.txt"), F(4, FileActions.Renamed, @"D:\Dane\y.txt", target: @"D:\Dane\Kadry"),
            F(5, path: @"D:\Dane\Kadry"), F(6, path: @"D:\Dane\placeX100.txt", server: "fs02.contoso.test"), F(7) with { ActorSid = "S-1-5-18", ActorName = "FS01$" }], default);
        async Task<long[]> R(FileQuery q) => [.. (await s.Files.FilesAsync(q, null, 100, default)).Select(r => r.RecordId).Order()];
        async Task Is(long[] want, FileQuery q) => Assert.Equal(want, await R(q));
        await Is([1, 2, 4, 5], Q() with { Folder = @"D:\Dane\Kadry" });
        await Is([1, 2], Q("place_100%")); await Is([1, 2, 6], Q("place*100")); await Is([1, 2], Q("PLACE_")); await Is([4, 5], Q() with { Exact = @"d:\dane\kadry" });
        await Is([2], Q() with { ActorSid = Obcy }); await Is([2], Q() with { Actor = "Obcy" }); await Is([2], Q() with { Actor = @"contoso\ob*" }); await Is([], Q() with { Actor = @"inna\obcy" }); await Is([], Q() with { Actor = "o_cy*" });
        await Is([6], Q() with { Server = "FS02" }); await Is([2, 4], Q() with { Actions = [FileActions.Read, FileActions.Renamed] }); await Is([], Q() with { Actions = ["bzdura"] }); await Is([], Q("nie ma"));
        await Is([1, 2, 3, 4, 5, 6], Q() with { ExcludeMachineActors = true }); await Is([], Q() with { From = T0.AddSeconds(1) }); Assert.Equal(7, (await R(Q() with { From = T0, To = T0.AddSeconds(1) })).Length); await Is([], Q() with { Ip = "10.0.0.8" });
    }

    [SkippableFact]
    public async Task Files_wide_path_filter_beyond_the_id_list()
    {
        var s = await CreateFiles(); await s.Ingest.InsertAsync([.. Enumerable.Range(1, 2600).Select(i => F(i, path: $@"D:\Dane\Duzy\{i}.txt")), F(9000, path: @"D:\Inne\a.txt"), F(9001, FileActions.Renamed, @"D:\Inne\b.txt", target: @"D:\Dane\Duzy")], default);
        foreach (var q in new[] { Q("duzy"), Q() with { Folder = @"D:\Dane\Duzy" } }) Assert.Equal(2601, (await s.Files.CountsAsync(q, true, default)).Sum(c => c.Count));
    }

    [SkippableFact]
    public async Task Files_paging_counts_and_top()
    {
        var s = await CreateFiles();
        await s.Ingest.InsertAsync([.. Enumerable.Range(1, 25).Select(i => F(i, i % 5 == 0 ? FileActions.Read : FileActions.Modified, $@"D:\Dane\{i % 7}.txt", T0.AddMinutes(i / 3), i > 20 ? Obcy : Jan))], default);
        var seen = new List<long>(); Cursor? c = null;
        while (await s.Files.FilesAsync(Q(), c, 4, default) is { Count: > 0 } page) { seen.AddRange(page.Select(r => r.Id)); c = new(page[^1].Time, page[^1].Id); }
        Assert.Equal(25, seen.Distinct().Count()); Assert.Equal(25, seen.Count);
        // sumy godzinowe i liczenie wprost muszą dać to samo
        Assert.Equal(await s.Files.CountsAsync(Q(), false, default), await s.Files.CountsAsync(Q() with { Ip = "10.0.0.7" }, false, default)); Assert.Equal(20, (await s.Files.CountsAsync(Q(), false, default)).Single(x => x.Action == FileActions.Modified).Count);
        var who = await s.Files.TopAsync(Q(), "actor", 10, default); Assert.Equal([(Jan, 20L, 7L), (Obcy, 5L, 5L)], who.Select(x => (x.Key, x.Count, x.Files))); Assert.Equal(@"CONTOSO\jan", who[0].Name);
        Assert.Equal(7, (await s.Files.TopAsync(Q(), "path", 10, default)).Count); Assert.Equal("10.0.0.7", (await s.Files.TopAsync(Q(), "ip", 10, default)).Single().Key);
        Assert.Equal(("fs01.contoso.test", "contoso.test", T0.AddMinutes(8)), (await s.Files.ServersAsync(default)).Select(x => (x.Name, x.Domain, x.LastEventTime)).Single());
        Assert.Equal(10, (await s.Files.NewAsync(seen.Min() + 14, 100, default)).Count);
    }

    [SkippableFact]
    public async Task Files_purge_removes_names_with_the_last_event_and_nothing_else_can()
    {
        var s = await CreateFiles(); var old = DateTime.UtcNow.AddMonths(-3); var now = DateTime.UtcNow.AddMinutes(-5);
        await s.Ingest.InsertAsync([F(1, path: @"D:\stary.txt", t: old, sid: Obcy), F(2, path: @"D:\oba.txt", t: old), F(3, path: @"D:\oba.txt", t: now)], default);
        foreach (var r in new[] { "ingest", "panel", "purge", "owner" }) { await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("files-" + r, "DELETE FROM file_events")); await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("files-" + r, "UPDATE file_events SET success = success")); }
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("files-panel", "DELETE FROM file_paths")); await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("files-ingest", "DELETE FROM file_paths"));
        var o = new StringWriter(); var cmd = new PurgeCommand(s.Purge, o, _ => null, _ => { });
        await Assert.ThrowsAsync<InvalidOperationException>(() => cmd.RunAsync("policy", PurgeCommand.Options(["--files", "--archive", "3", "--keep", "6", "--reason", "powód testu"]), DateTime.UtcNow, default));
        Assert.Equal(0, await cmd.RunAsync("policy", PurgeCommand.Options(["--files", "--keep", "6", "--reason", "powód testu", "--yes"]), DateTime.UtcNow, default)); Assert.Equal(new(null, 6), await s.Files.PolicyAsync(default));
        Assert.Equal(0, await cmd.RunAsync("delete", PurgeCommand.Options(["--files", "--before", $"{DateTime.UtcNow:yyyy-MM}", "--reason", "powód testu", "--yes"]), DateTime.UtcNow, default));
        Assert.Contains("usunięto 2", o.ToString()); Assert.Equal(3, Assert.Single(await s.Files.FilesAsync(Q(), null, 10, default)).RecordId); Assert.Equal(1, (await s.Files.CountsAsync(Q(), false, default)).Sum(x => x.Count));
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("files-owner", "INSERT INTO file_paths (hash, path) SELECT hash, path FROM file_paths"));      // została ścieżka, której używa nowszy wpis
        Assert.Equal(3, (await s.Ingest.InsertAsync([F(4, path: @"D:\stary.txt", t: now), F(5, path: @"D:\oba.txt", t: now), F(6, t: old)], default)).Inserted);
    }

    [SkippableFact]
    public async Task Files_status()
    {
        var s = await CreateFiles(); var a = new AgentStatus { Agent = "wec.contoso.test", Version = "1", SentAt = T0, Position = 5, QueuedBatches = 1, QueuedBytes = 2, CertificateExpires = T0.AddDays(90) };
        await s.Ingest.SaveStatusAsync(a, default); await s.Ingest.SaveStatusAsync(a with { Position = 9, RejectedEvents = 4 }, default);
        var r = Assert.Single(await s.Files.StatusAsync(default)); Assert.Equal((9L, 4L, T0), (r.Position, r.RejectedEvents, r.SentAt));
    }

    private static async Task<List<Alert>> Alerts(FileStores s, DateTime now, FileAlertEngine? engine = null)
    {
        engine ??= new(s.Panel, new(s.Files), null, NullLogger<FileAlertEngine>.Instance);
        while (await engine.RunAsync(now, default)) { }
        return [.. await s.Panel.AlertsAsync(Contoso, null, null, 500, default)];
    }

    [SkippableFact]
    public async Task Files_alerts_for_single_operations()
    {
        var s = await CreateFiles(); var now = T0.AddMinutes(1);
        await s.Panel.SetSettingAsync(new(WatchedFolder.Key, JsonSerializer.Serialize(new[] { new WatchedFolder { Id = "k", Path = @"D:\Dane\Kadry", Actions = [FileActions.Read, FileActions.Denied], Allowed = [new(Jan, "jan")] } }, Json.Options), "t", T0), default);
        await s.Ingest.InsertAsync([
            F(1, FileActions.Read, @"D:\Dane\Kadry\place.xlsx"), F(2, FileActions.Read, @"D:\Dane\Kadry\place.xlsx", sid: Obcy), F(3, FileActions.Read, @"D:\Dane\Kadry2\place.xlsx", sid: Obcy), F(4, FileActions.Modified, @"D:\Dane\Kadry\place.xlsx", sid: Obcy),
            F(10, FileActions.Permissions, @"D:\Dane\p", detail: "{\"oldSd\":\"D:AI(A;ID;FA;;;BA)\",\"newSd\":\"D:ARAI(A;;FR;;;AU)(A;ID;FA;;;BA)\"}"), F(11, FileActions.Permissions, @"D:\Dane\q", detail: "{\"oldSd\":\"D:AI(A;ID;FA;;;WD)\",\"newSd\":\"D:ARAI(A;;FR;;;S-1-5-21-1-2-3-1150)(A;ID;FA;;;WD)\"}"),
            F(12, FileActions.ShareChanged, "Tmp", detail: "{\"oldSd\":\"O:SYG:SYD:(A;;FA;;;BA)\",\"newSd\":\"O:SYG:SYD:(A;;FA;;;BA)(A;;0x1200a9;;;WD)\"}"),
            F(20, FileActions.Audit, @"D:\Dane\mniej", detail: "{\"oldSd\":\"S:AI(AU;OICISAFA;CCDCSD;;;WD)\",\"newSd\":\"S:PAI(AU;OICISA;CCDCSD;;;WD)\"}"), F(21, FileActions.Audit, @"D:\Dane\wiecej", detail: "{\"oldSd\":\"S:AI(AU;OICISAFA;CC;;;WD)(AU;IDSAFA;DC;;;WD)\",\"newSd\":\"S:AI(AU;OICISAFA;CCDC;;;WD)\"}"), F(22, FileActions.LogCleared, "Security")], default);
        for (var run = 0; run < 2; run++)
        {
            var a = await Alerts(s, now); var w = Assert.Single(a, x => x.Rule == "files_watched"); Assert.Equal(Obcy, w.SubjectSid); Assert.Contains("place.xlsx", w.Details); Assert.Contains("\"_page\":\"files\"", w.Query);
            Assert.Equal(["high", "medium"], a.Where(x => x.Rule == "files_broad_access").Select(x => x.Severity).Order()); Assert.Contains("odczyt", a.Single(x => x is { Rule: "files_broad_access", Severity: "high" }).Details);
            Assert.Equal(["critical", "high"], a.Where(x => x.Rule == "files_audit_off").Select(x => x.Severity).Order()); Assert.Contains("mniej", a.Single(x => x is { Rule: "files_audit_off", Severity: "high" }).Details);
            Assert.Single(a, x => x.Rule == "files_share_changed"); Assert.Equal(6, a.Count);
        }
    }

    [SkippableFact]
    public async Task Files_mass_alert_grows_across_runs_and_restart()
    {
        var s = await CreateFiles(); FileOp[] Batch(int from, int n, string sid, string act, double perSec) => [.. Enumerable.Range(from, n).Select(i => F(i, act, $@"D:\Dane\{i}.txt", T0.AddSeconds(i / perSec), sid))];
        var engine = new FileAlertEngine(s.Panel, new(s.Files), null, NullLogger<FileAlertEngine>.Instance);
        await s.Ingest.InsertAsync([.. Batch(1, 150, Jan, FileActions.Deleted, 10), .. Batch(1, 190, Obcy, FileActions.Modified, 0.2)], default); Assert.Empty(await Alerts(s, T0.AddMinutes(20), engine));
        // wielokrotny zapis jednego pliku nie jest masową zmianą
        await s.Ingest.InsertAsync([.. Enumerable.Range(5000, 300).Select(i => F(i, t: T0.AddSeconds(1), sid: "S-1-5-21-1-2-3-1103"))], default); Assert.Empty(await Alerts(s, T0.AddMinutes(20), engine));
        await s.Ingest.InsertAsync(Batch(151, 100, Jan, FileActions.Modified, 10), default); var a = Assert.Single(await Alerts(s, T0.AddMinutes(20))); Assert.Equal(("files_mass_change", "critical", 250), (a.Rule, a.Severity, a.EventCount));   // nowy silnik = po restarcie usługi
        await s.Ingest.InsertAsync(Batch(251, 50, Jan, FileActions.Deleted, 10), default); a = Assert.Single(await Alerts(s, T0.AddMinutes(20), engine)); Assert.Equal(300, a.EventCount); Assert.Contains("300", a.Title);
        Assert.Single(await Alerts(s, T0.AddMinutes(21), engine));
        // druga fala po 9 minutach, tuż po restarcie usługi: osobny alert, a pierwszy bez zmian
        await s.Ingest.InsertAsync([.. Enumerable.Range(6000, 220).Select(i => F(i, FileActions.Deleted, $@"D:\Dane\{i}.txt", T0.AddMinutes(9).AddSeconds((i - 6000) / 10.0), Jan))], default);
        var two = (await Alerts(s, T0.AddMinutes(21))).OrderBy(x => x.FirstEvent).ToList(); Assert.Equal([300L, 220L], two.Select(x => (long)x.EventCount)); Assert.Equal(T0.AddMinutes(9), two[1].FirstEvent);
    }

    [SkippableFact]
    public async Task Files_silent_server_alert_stays_closed_while_the_silence_lasts()
    {
        var s = await CreateFiles(); var now = T0.AddDays(5); await s.Ingest.InsertAsync([F(1)], default);
        async Task<Alert> Silent(int min) { await s.Ingest.SaveStatusAsync(new() { Agent = "wec.contoso.test", Version = "1", SentAt = now.AddMinutes(min), CertificateExpires = T0.AddYears(5) }, default); return Assert.Single((await Alerts(s, now.AddMinutes(min))), a => a.Rule == "files_server_silent"); }
        var a = await Silent(0); await s.Panel.UpdateAlertAsync(a.Id, "closed", "op", new() { Id = "n1", AlertId = a.Id, Author = "op", Status = "closed", Note = "", CreatedAt = now }, default);
        Assert.Equal("closed", (await Silent(2)).Status);
    }

    // ---------- audyt 1.11: wynik alertów masowych nie może zależeć od podziału operacji na strony

    /// <summary>Te same operacje: w jednej stronie, w stronach po 97, i po 97 z restartem usługi przed każdą.</summary>
    private async Task Waves(FileOp[] ops, DateTime now, string rule, params int[] want)
    {
        foreach (var (size, restart) in new[] { (int.MaxValue, false), (97, false), (97, true) })
        {
            var s = await CreateFiles(); FileAlertEngine New() => new(s.Panel, new(s.Files), null, NullLogger<FileAlertEngine>.Instance); var e = New();
            foreach (var part in ops.Chunk(size)) { await s.Ingest.InsertAsync(part, default); if (restart) e = New(); await Alerts(s, now, e); }
            Assert.Equal(want, (await Alerts(s, now, e)).Where(a => a.Rule == rule).OrderBy(a => a.FirstEvent).Select(a => (int)a.EventCount));
        }
    }
    private static FileOp[] Wave(int id, int n, double minute, string act = FileActions.Modified, string server = "fs01.contoso.test") => [.. Enumerable.Range(id, n).Select(i => F(i, act, $@"D:\Dane\{i}.txt", T0.AddMinutes(minute).AddMilliseconds((i - id) * 100), server: server))];

    [SkippableFact] public Task Files_two_waves_are_two_alerts() => Waves([.. Wave(1, 210, 0), .. Wave(301, 210, 9)], T0.AddMinutes(11), "files_mass_change", 210, 210);
    [SkippableFact] public Task Files_wave_is_not_lost_when_a_later_operation_follows() => Waves([.. Wave(1, 210, 0), .. Wave(301, 1, 14)], T0.AddMinutes(15), "files_mass_change", 210);
    [SkippableFact] public Task Files_waves_of_reads_and_denials() => ReadsAndDenials();
    private async Task ReadsAndDenials()
    {
        await Waves([.. Wave(1, 110, 0, FileActions.Read), .. Wave(301, 120, 25, FileActions.Read), .. Wave(601, 1, 60, FileActions.Read)], T0.AddMinutes(61), "files_mass_read", 110, 120);
        await Waves([.. Wave(1, 25, 0, FileActions.Denied), .. Wave(301, 30, 25, FileActions.Denied), .. Wave(601, 1, 60, FileActions.Denied)], T0.AddMinutes(61), "files_denied", 25, 30);
    }
    // drugi serwer nadrabia zaległości: jego fala przychodzi po nowszych operacjach tej samej osoby
    [SkippableFact] public Task Files_late_wave_from_another_server() => Waves([.. Wave(1, 150, 60), .. Wave(301, 210, 0, server: "fs02.contoso.test"), .. Wave(601, 1, 61)], T0.AddMinutes(62), "files_mass_change", 210);

    [SkippableFact]
    public async Task Policy_change_without_a_log_entry_is_rolled_back()
    {
        var s = await CreateFiles(); var m = await Create(); var now = DateTime.UtcNow; string[] args = ["--keep", "6", "--reason", "powód testu", "--yes"];
        foreach (var x in new[] { "files-owner", "owner" }) await Exec(x, this is SqlServerStoreTests ? "ALTER TABLE maintenance_log WITH NOCHECK ADD CONSTRAINT stop CHECK (operation <> 'retention')" : "ALTER TABLE maintenance_log ADD CONSTRAINT stop CHECK (operation <> 'retention') NOT VALID");
        PurgeCommand Cmd(IPurgeStore p) => new(p, new StringWriter(), _ => null, _ => { });
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Cmd(s.Purge).RunAsync("policy", PurgeCommand.Options([.. args, "--files"]), now, default)); Assert.Equal(new(null, 12), await s.Files.PolicyAsync(default));
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Cmd(m.Purge).RunAsync("policy", PurgeCommand.Options([.. args, "--archive", "3"]), now, default)); Assert.Equal(new(12, 24), await m.Panel.PolicyAsync(default));
    }

    [SkippableFact]
    public async Task Files_log_is_kept_by_the_database()
    {
        var s = await CreateFiles(); var o = new StringWriter(); var old = DateTime.UtcNow.AddMonths(-3); await s.Ingest.InsertAsync([F(1, t: old)], default);
        // niedostępny dziennik Windows nie przerywa: ślad jest w bazie
        var cmd = new PurgeCommand(s.Purge, o, _ => null, _ => throw new InvalidOperationException("brak dziennika"));
        Assert.Throws<InvalidOperationException>(() => PurgeCommand.Options(["--operator", "Anna Nowak"]));
        Assert.Equal(0, await cmd.RunAsync("policy", PurgeCommand.Options(["--files", "--keep", "6", "--reason", "powód testu", "--yes"]), DateTime.UtcNow, default)); Assert.Contains("nie w dzienniku Windows", o.ToString());
        Assert.Equal(0, await cmd.RunAsync("delete", PurgeCommand.Options(["--files", "--before", $"{DateTime.UtcNow:yyyy-MM}", "--reason", "powód testu", "--yes"]), DateTime.UtcNow, default));
        var l = await s.Files.MaintenanceLogAsync(default); Assert.True(LogChain.IsIntact(l)); Assert.All(l.Skip(1), x => Assert.Equal(Purger, x.Login)); Assert.Contains("(baza plików): usunięto 1 eventów", l[^1].Details);
        foreach (var sql in new[] { "DELETE FROM file_events", "SELECT count(*) FROM file_events", "SELECT count(*) FROM file_paths", "UPDATE retention_policy SET delete_after_months = 1", "SELECT admon_purge_month('2020-01-01', 'powód')", "EXEC admon_purge_month '2020-01-01', 'powód'", "DROP TABLE file_events" }) Assert.True(await Refused("files-maintenance", sql), sql);
    }
}
