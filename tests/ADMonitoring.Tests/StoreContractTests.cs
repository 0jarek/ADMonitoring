using ADMonitoring.Core;
using ADMonitoring.Server;
using Microsoft.Extensions.Logging.Abstractions;

namespace ADMonitoring.Tests;

/// <summary>Trzy połączenia, każde na swoim koncie, jak w prawdziwej instalacji.</summary>
public sealed record Stores(IIngestStore Ingest, IPanelStore Panel, IMaintenanceStore Maintenance, IPurgeStore Purge, IMaintenanceStore Schema);

/// <summary>Wymagania wobec każdego silnika bazy. Nowy silnik: klasa pochodna z Create, Exec i OwnerScalar.</summary>
public abstract partial class StoreContract
{
    protected abstract Task<Stores> Create();
    /// <summary>Wykonuje SQL na koncie o podanej roli: ingest, panel, owner albo archive (właściciel w bazie archiwum).</summary>
    protected abstract Task Exec(string role, string sql);

    private static readonly DateTime T0 = new(2026, 12, 11, 10, 0, 0, DateTimeKind.Utc);
    private static readonly string[] Contoso = ["contoso.test"];
    private static AuditEvent E(long id, DateTime? t = null, int fixture = 4728) => EventParser.Parse(ParserTests.Xml(fixture), new() { SkipMachineLogons = false })! with { RecordId = id, Time = t ?? T0, Computer = "CONTOSO-DC01.contoso.test", Domain = "contoso.test" };
    private static AuditEvent Fail(long id, DateTime t, string user, string ip = "10.0.0.9", string? sid = null) => E(id, t, 4625) with { ActorName = user, ActorSid = sid, SourceIp = ip };

    private static MaintenanceRunner Runner(Stores s) => new(s.Maintenance, NullLogger<MaintenanceRunner>.Instance);

    // ---------- eventy

    [SkippableFact]
    public async Task Repeated_batch_adds_nothing()
    {
        var s = await Create(); var b = new[] { E(1), E(2), E(3) };
        Assert.Equal(new IngestResult(3, 3), await s.Ingest.InsertAsync(b, default));
        Assert.Equal(new IngestResult(4, 1), await s.Ingest.InsertAsync([.. b, E(4)], default));
        Assert.Equal(new IngestResult(2, 1), await s.Ingest.InsertAsync([E(9), E(9)], default));
        Assert.Equal(5, await s.Panel.CountAsync(new() { Domains = Contoso }, default));
    }

    [SkippableFact]
    public async Task Same_record_number_on_another_computer_or_time_is_a_new_event()
    {
        var s = await Create();
        Assert.Equal(3, (await s.Ingest.InsertAsync([E(1), E(1) with { Computer = "INNY.contoso.test" }, E(1, new(2025, 1, 31, 23, 59, 59, DateTimeKind.Utc))], default)).Inserted);
    }

    [SkippableFact]
    public async Task Concurrent_batches_do_not_duplicate()
    {
        var s = await Create(); var b = Enumerable.Range(1, 200).Select(i => E(i)).ToArray();
        Assert.Equal(200, (await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => s.Ingest.InsertAsync(b, default)))).Sum(x => x.Inserted));
    }

    [SkippableFact]
    public async Task Ingest_can_only_append()
    {
        var s = await Create(); await s.Ingest.InsertAsync([E(1)], default);
        foreach (var sql in new[] { "SELECT count(*) FROM events", "UPDATE events SET computer = 'x'", "DELETE FROM events", "DROP TABLE events", "DELETE FROM directory_objects", "UPDATE retention_policy SET delete_after_months = 1" }) await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("ingest", sql));
        Assert.Equal(1, await s.Panel.CountAsync(new() { Domains = Contoso }, default));
    }

    [SkippableFact]
    public async Task Ingest_sees_only_directory_config_and_keeps_agent_certificate()
    {
        var s = await Create();
        Assert.Null(await s.Ingest.DirectoryConfigAsync(default));
        await s.Panel.SetSettingAsync(new("directory", "{\"enabled\":false}", "x", DateTime.UtcNow), default);
        await s.Panel.SetSettingAsync(new("rule.brute_force", "{}", "x", DateTime.UtcNow), default);
        Assert.Equal("{\"enabled\":false}", await s.Ingest.DirectoryConfigAsync(default));
        foreach (var sql in new[] { "SELECT count(*) FROM panel_settings", "UPDATE panel_settings SET value = 'x'" }) await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("ingest", sql));
        await s.Ingest.SaveStatusAsync(new() { Agent = "a", Version = "1", SentAt = DateTime.UtcNow, Certificate = "QUJD" }, default);
        await s.Ingest.SaveStatusAsync(new() { Agent = "a", Version = "1", SentAt = DateTime.UtcNow }, default);
        Assert.Equal("QUJD", (await s.Panel.AgentsAsync(default)).Single().Certificate);
    }

    [SkippableFact]
    public async Task Panel_cannot_touch_events_or_policy_or_its_audit()
    {
        var s = await Create(); await s.Ingest.InsertAsync([E(1)], default); await s.Panel.AuditAsync("S-1", "a", null, "login", "", default);
        foreach (var sql in new[] { "UPDATE events SET computer = 'x'", "DELETE FROM events", "DROP TABLE events", "UPDATE retention_policy SET delete_after_months = 1", "DELETE FROM panel_audit", "UPDATE maintenance_requests SET status = 'approved'", "SELECT admon_purge_month('2020-01-01', 'powód')", "EXEC admon_purge_month '2020-01-01', 'powód'", "DELETE FROM maintenance_log", "UPDATE install_settings SET value = 'off'", "DELETE FROM agent_status" })
            await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("panel", sql));
    }

    [SkippableFact]
    public async Task Even_the_owner_cannot_edit_events_logs_or_install_settings()
    {
        var s = await Create(); await s.Ingest.InsertAsync([E(1)], default); await s.Panel.AuditAsync("S-1", "a", null, "login", "", default);
        await Exec("owner", "INSERT INTO install_settings (\"key\", value) VALUES ('test', 'on')");
        foreach (var sql in new[] { "UPDATE events SET computer = 'x'", "DELETE FROM events", "DELETE FROM panel_audit", "UPDATE maintenance_log SET details = 'x'", "DELETE FROM maintenance_log", "UPDATE install_settings SET value = 'off'", "DELETE FROM install_settings" })
            await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("owner", sql));
        await s.Schema.InitializeAsync(new(1, 2), default);     // ponowna instalacja z inną konfiguracją
        Assert.Equal(new(12, 24), await s.Maintenance.PolicyAsync(default));
    }

    // ---------- zapytania panelu

    [SkippableFact]
    public async Task Filters_and_scopes()
    {
        var s = await Create(); var other = E(50) with { Domain = "fabrikam.test", Computer = "FABRIKAM-DC01.fabrikam.test" };
        await s.Ingest.InsertAsync([E(1), E(2, T0.AddMinutes(1)), other, Fail(60, T0, "jan", sid: "S-1-5-21-1-2-3-1001"), E(70, T0, 5136), E(71, T0, 4624)], default);
        var q = new EventQuery { Domains = Contoso };
        Assert.Equal(5, await s.Panel.CountAsync(q, default));
        Assert.Equal(0, await s.Panel.CountAsync(q with { Domains = [] }, default));
        var e = E(1);
        (EventQuery, int)[] cases = [(q with { Categories = ["group"] }, 2), (q with { Sid = e.MemberSid }, 2), (q with { Target = "domain admins" }, 2), (q with { Target = "test.admin", Categories = ["group"] }, 2), (q with { Target = "Dom*", Categories = ["group"] }, 2), (q with { Actor = "JAN" }, 1), (q with { Actor = "j*" }, 1), (q with { ActorSid = "S-1-5-21-1-2-3-1001" }, 1),
            (q with { Ip = "10.0.0.9" }, 1), (q with { Success = false }, 1), (q with { EventIds = [4624, 4625] }, 2), (q with { From = T0.AddSeconds(30) }, 1), (q with { To = T0.AddSeconds(30) }, 4), (q with { Text = "DOMAIN adm" }, 2), (q with { Text = "100%_[" }, 0), (q with { LogonTypes = [3], Actions = ["logon_failed"] }, 1), (q with { Statuses = ["0xc000006a"] }, 1),
            (q with { Computer = "contoso-dc01.contoso.test" }, 5), (q with { TargetSids = [e.TargetSid!] }, 2), (q with { Actor = "x'; DROP TABLE events; --" }, 0), (q with { ObjectGuid = E(1, fixture: 5136).ObjectGuid, CorrelationId = E(1, fixture: 5136).CorrelationId, ObjectDn = E(1, fixture: 5136).ObjectDn, Attributes = [E(1, fixture: 5136).Attribute!] }, 1), (q with { Host = "*", ExcludeMachineActors = true, LogonId = "0x0" }, 0)];
        foreach (var (c, n) in cases) Assert.True(n == await s.Panel.CountAsync(c, default), $"{System.Text.Json.JsonSerializer.Serialize(c)}: oczekiwano {n}, jest {await s.Panel.CountAsync(c, default)}");

        var p1 = await s.Panel.EventsAsync(q, null, 3, true, default); var p2 = await s.Panel.EventsAsync(q, new(p1[^1].Time, p1[^1].Id), 3, true, default);
        Assert.Equal(5, p1.Concat(p2).Select(r => r.Id).Distinct().Count()); Assert.Equal(DateTimeKind.Utc, p1[0].Time.Kind);
        var full = await s.Panel.EventAsync(p1[0].Id, p1[0].Time, Contoso, default);
        Assert.Contains("<Event", full!.Xml); Assert.Contains("TargetUserName", full.Data);
        Assert.Null(await s.Panel.EventAsync(p1[0].Id, p1[0].Time, ["fabrikam.test"], default));
        foreach (var by in new[] { "category", "action", "domain", "success" }) foreach (var daily in new[] { true, false }) Assert.Equal(5, (await s.Panel.TimelineAsync(q, by, daily, default)).Sum(b => b.Count));
        foreach (var by in new[] { "actor", "target", "member", "ip", "host", "computer", "status", "action", "category", "domain", "object", "attribute", "eventId", "logonType" }) await s.Panel.TopAsync(q, by, 5, default);
        Assert.Equal(2, (await s.Panel.TopAsync(q with { Categories = ["group"] }, "target", 5, default))[0].Count);
        Assert.Contains(await s.Panel.NamesOfSidAsync(e.TargetSid!, Contoso, default), n => n.Name == "domain admins");
        Assert.Equal(6, (await s.Panel.NewEventsAsync(0, 100, default)).Count); Assert.True(await s.Panel.MaxEventIdAsync(default) >= 6);
    }

    [SkippableFact]
    public async Task Session_origin_is_the_latest_logon_before_the_change()
    {
        var s = await Create(); AuditEvent L(long id, DateTime t, string ip) => E(id, t, 4624) with { ActorLogonId = "0xabc", SourceIp = ip };
        await s.Ingest.InsertAsync([L(1, T0.AddHours(-3), "10.0.0.1"), L(2, T0.AddHours(-1), "10.0.0.2"), L(3, T0.AddHours(1), "10.0.0.3")], default);
        var o = await s.Panel.OriginsAsync([("CONTOSO-DC01.contoso.test", "0xabc", T0)], default);
        Assert.Equal("10.0.0.2", o.Where(x => x.Time <= T0).MaxBy(x => x.Time)!.Ip);
    }

    // ---------- katalog

    private static DirectoryObject Obj(string guid, string type, string name, string dn, string? sid = null, int? uac = null, params string[] members) => new() { Guid = guid, Type = type, Name = name, SamName = name, Dn = dn, Sid = sid, Uac = uac, Enabled = uac is null ? null : (uac & 2) == 0, Members = type == "group" ? [.. members] : null, Data = new() { ["description"] = "o'pis", ["servicePrincipalName"] = "HTTP/x" }, LastLogonAt = T0.AddYears(-1), PasswordSetAt = T0.AddYears(-2), CreatedAt = DateTime.UtcNow.AddDays(-1) };

    [SkippableFact]
    public async Task Directory_snapshot_membership_and_deleted_accounts()
    {
        var s = await Create();
        var jan = Obj("{1}", "user", "jan", "CN=Jan,DC=contoso,DC=test", "S-1-5-21-9-1", 512 | 0x10000 | 0x400000); var grp = Obj("{2}", "group", "Admini", "CN=Admini,DC=contoso,DC=test", "S-1-5-21-9-512", null, "CN=JAN,DC=contoso,DC=test"); var ewa = Obj("{3}", "user", "ewa", "CN=Ewa,DC=contoso,DC=test", "S-1-5-21-9-3", 514);
        async Task<bool> Sync(string snap, int count, params DirectoryObject[] o) { await s.Ingest.SaveDirectoryAsync(new("a", "contoso.test", snap, [.. o]), default); return await s.Ingest.CompleteDirectoryAsync(new("a", "contoso.test", snap, "CONTOSO", "S-1-5-21-9", count, new() { ["minPwdLength"] = "7" }), default); }
        Assert.True(await Sync("s1", 3, jan, grp, ewa));
        Assert.Equal("jan", Assert.Single(await s.Panel.MembersAsync(["{2}"], default)).SamName); Assert.Equal("{2}", Assert.Single(await s.Panel.ParentsAsync(await s.Panel.DirectoryByGuidAsync([jan.Guid], default), default)).Guid);
        Assert.Contains(await s.Ingest.IdentitiesAsync(default), i => i is { NetBios: "CONTOSO", SamName: "jan", Sid: "S-1-5-21-9-1" });
        Assert.False(await Sync("s2", 99, jan));        // niepełna migawka niczego nie usuwa
        Assert.Equal(3, (await s.Panel.DirectoryAsync(new() { Domains = Contoso }, default)).Count);
        Assert.True(await Sync("s3", 2, jan, grp));
        Assert.Equal("ewa", Assert.Single(await s.Panel.DirectoryAsync(new() { Domains = Contoso, Preset = "deleted" }, default)).SamName);
        Assert.Equal("ewa", Assert.Single(await s.Panel.DirectoryBySidAsync(["S-1-5-21-9-3"], default)).SamName);
        foreach (var (p, n) in new[] { ("disabled", 0), ("inactive", 1), ("never_logged_on", 0), ("password_never_expires", 1), ("password_not_required", 0), ("no_preauth", 1), ("unconstrained_delegation", 0), ("kerberoastable", 1), ("old_password", 1), ("admin_count", 0), ("recently_created", 2), ("expired", 0) })
            Assert.True(n == (await s.Panel.DirectoryAsync(new() { Domains = Contoso, Preset = p }, default)).Count, p);
        Assert.Single(await s.Panel.DirectoryAsync(new() { Domains = Contoso, Text = "JAN", Types = ["user"] }, default));
        Assert.Equal(2, (await s.Panel.DomainsAsync(default))[0].ObjectCount);
    }

    // ---------- tabele panelu

    [SkippableFact]
    public async Task Panel_tables_round_trip()
    {
        var s = await Create(); var now = new DateTime(2026, 12, 11, 12, 0, 0, DateTimeKind.Utc);
        await s.Panel.AddAssignmentAsync(new() { Id = "1", GroupSid = "S-1", GroupName = "g", Role = "viewer", Domains = "*", CreatedBy = "a", CreatedAt = now }, default);
        Assert.Equal(now, Assert.Single(await s.Panel.AssignmentsAsync(default)).CreatedAt); Assert.True(await s.Panel.DeleteAssignmentAsync("1", default));
        await s.Panel.SetSettingAsync(new("k", "1", "a", now), default); await s.Panel.SetSettingAsync(new("k", "2", "a", now), default); Assert.Equal("2", Assert.Single(await s.Panel.SettingsAsync(default)).Value);
        await s.Panel.AddSavedSearchAsync(new() { Id = "1", OwnerSid = "S-1", Name = "n", Query = "q", Shared = true, CreatedAt = now }, default);
        Assert.Single(await s.Panel.SavedSearchesAsync("S-2", default)); Assert.False(await s.Panel.DeleteSavedSearchAsync("1", "S-2", default));
        var a = new Alert { Id = "1", DedupeKey = "k", Rule = "r", Severity = "high", Domain = "contoso.test", Title = "t", Details = "d", FirstEvent = now, LastEvent = now, EventCount = 1, CreatedAt = now, UpdatedAt = now };
        Assert.True(await s.Panel.RaiseAlertAsync(a, default)); Assert.False(await s.Panel.RaiseAlertAsync(a with { Id = "2", EventCount = 5 }, default));
        await s.Panel.UpdateAlertAsync("1", "closed", "ja", new() { Id = "n", AlertId = "1", Author = "ja", Status = "closed", Note = "ok", CreatedAt = now }, default);
        var got = Assert.Single(await s.Panel.AlertsAsync(Contoso, "closed", now.AddDays(-1), 10, default)); Assert.Equal((5, "ja"), (got.EventCount, got.AssignedTo)); Assert.Single(await s.Panel.AlertNotesAsync("1", default)); Assert.Empty(await s.Panel.AlertsAsync(["fabrikam.test"], null, null, 10, default));
        await s.Ingest.SaveStatusAsync(new() { Agent = "w", Version = "1", SentAt = now }, default); await s.Ingest.SaveStatusAsync(new() { Agent = "w", Version = "1", SentAt = now, Position = 7, CertificateExpires = now }, default);
        Assert.Equal(7, Assert.Single(await s.Panel.AgentsAsync(default)).Position);
        await s.Ingest.InsertAsync([E(1)], default); Assert.Equal(T0, Assert.Single(await s.Panel.SourcesAsync(default)).LastEventTime);
        await s.Panel.AuditAsync("S", "u", "1.1.1.1", "x", "y", default); Assert.Single(await s.Panel.PanelAuditAsync(null, 10, default), x => x.Action == "x"); Assert.True(await s.Panel.IsReadyAsync(default)); Assert.True(await s.Ingest.IsReadyAsync(default));
    }

    // ---------- retencja i usuwanie

    [SkippableFact]
    public async Task Policy_archives_whole_months_and_never_deletes()
    {
        var s = await Create(); var now = new DateTime(2026, 12, 11, 0, 0, 0, DateTimeKind.Utc);
        await s.Ingest.InsertAsync([E(1, now.AddDays(-1)), E(2, new(2025, 11, 30, 23, 0, 0, DateTimeKind.Utc)), E(3, new(2025, 12, 1, 1, 0, 0, DateTimeKind.Utc)), E(4, new(2024, 11, 5, 0, 0, 0, DateTimeKind.Utc))], default);
        await Runner(s).RunPolicyAsync(now, default);
        var q = new EventQuery { Domains = Contoso };
        Assert.Equal(2, await s.Panel.CountAsync(q, default));                                  // 2025-12 skończył się niecałe 12 miesięcy temu
        Assert.Equal(4, (await s.Panel.EventsAsync(q, null, 10, true, default)).Count);          // 2024-11 jest po okresie przechowywania, ale sam się nie usuwa
        Assert.Equal(new(2024, 11, 5, 0, 0, 0, DateTimeKind.Utc), await s.Panel.OldestEventAsync(default));
        Assert.Equal([new DateOnly(2024, 11, 1), new DateOnly(2025, 11, 1)], await s.Maintenance.MonthsAsync(true, default));
        // spóźniony event z zarchiwizowanego miesiąca dołącza do archiwum, powtórka nie tworzy dubla
        await s.Ingest.InsertAsync([E(2, new(2025, 11, 30, 23, 0, 0, DateTimeKind.Utc)), E(9, new(2025, 11, 30, 23, 0, 0, DateTimeKind.Utc))], default);
        await Runner(s).RunPolicyAsync(now, default);
        Assert.Equal(5, (await s.Panel.EventsAsync(q, null, 10, true, default)).Count);
        var log = await s.Panel.MaintenanceLogAsync(default); Assert.True(LogChain.IsIntact(log)); Assert.Contains(log, l => l.Operation == "archive");
        Assert.False(LogChain.IsIntact(log.Where(l => l.Id != 2))); Assert.False(LogChain.IsIntact(log.Select(l => l.Id == 2 ? l with { Details = "x" } : l)));
    }

    private static async Task<(int Code, string Out)> Purge(IPurgeStore store, DateTime now, string? answer, params string[] args)
    {
        var o = new StringWriter(System.Globalization.CultureInfo.InvariantCulture); var win = new List<string>();
        try { return (await new PurgeCommand(store, o, _ => answer, win.Add).RunAsync(args[0], PurgeCommand.Options(args[1..]), now, default), o.ToString() + string.Join('\n', win)); }
        catch (InvalidOperationException ex) { return (-1, ex.Message); }
    }

    [SkippableFact]
    public async Task Purge_command_deletes_only_confirmed_old_months_and_leaves_a_trace()
    {
        var s = await Create(); var now = DateTime.UtcNow; var m = new DateTime(now.Year, now.Month, 1, 0, 0, 0, DateTimeKind.Utc); var q = new EventQuery { Domains = Contoso };
        await s.Ingest.InsertAsync([E(1, now), E(2, m.AddMonths(-2)), E(3, m.AddMonths(-13)), E(4, m.AddMonths(-25)), E(5, m.AddMonths(-24))], default); await Runner(s).RunPolicyAsync(now, default);
        Task<int> Left() => Task.Run(async () => (await s.Panel.EventsAsync(q, null, 10, true, default)).Count);
        Assert.Contains("po okresie", (await Purge(s.Purge, now, null, "list")).Out);
        foreach (var bad in new string[][] { ["delete", "--by-policy"], ["delete", "--reason", "porządki"], ["delete", "--before", "2020-1", "--reason", "porządki"], ["delete", "--before", $"{m.AddMonths(1):yyyy-MM}", "--reason", "porządki"], ["delete", "--befor", "2020-01", "--reason", "porządki"], ["delete", "--before", "2020-01", "--by-policy", "--reason", "porządki"] })
            Assert.Equal(-1, (await Purge(s.Purge, now, "1", bad)).Code);
        Assert.Equal(1, (await Purge(s.Purge, now, "tak", "delete", "--by-policy", "--reason", "porządki")).Code); Assert.Equal(5, await Left());
        var r = await Purge(s.Purge, now, "1", "delete", "--by-policy", "--reason", "porządki"); Assert.Equal(0, r.Code); Assert.Contains($"wykonał: {Purger}", r.Out); Assert.Equal(4, await Left());
        Assert.Equal(0, (await Purge(s.Purge, now, "3", "delete", "--before", $"{m:yyyy-MM}", "--reason", "koniec testu")).Code); Assert.Equal(1, await Left());
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => s.Purge.DropMonthAsync(DateOnly.FromDateTime(m), false, "porządki", default));      // bieżącego miesiąca pilnuje też baza
        var log = await s.Panel.MaintenanceLogAsync(default); Assert.True(LogChain.IsIntact(log)); Assert.Contains(log, l => l.Operation == "purge" && l.Details.Contains("koniec testu") && l.Login == Purger);
        var arc = await s.Panel.ArchiveLogAsync(default); Assert.True(LogChain.IsIntact(arc)); Assert.Equal(3, arc.Count); Assert.All(arc, l => Assert.Equal(Purger, l.Login));
    }

    [SkippableFact]
    public async Task Interrupted_purge_says_what_was_deleted()
    {
        var s = await Create(); var now = DateTime.UtcNow; await s.Ingest.InsertAsync([E(1, now.AddMonths(-2)), E(2, now.AddMonths(-3))], default);
        var n = 0; var p = Faulty<IPurgeStore>.Wrap(s.Purge, (x, _) => { if (x == "DropMonthAsync" && ++n == 2) throw new InvalidOperationException("dysk"); });
        var r = await Purge(p, now, "2", "delete", "--before", $"{now:yyyy-MM}", "--reason", "porządki"); Assert.Equal(1, r.Code); Assert.Contains("PRZERWANO po usunięciu 1 ", r.Out);
        Assert.Equal(1, await s.Panel.CountAsync(new() { Domains = Contoso }, default)); Assert.Contains(await s.Panel.MaintenanceLogAsync(default), l => l.Details.Contains("przerwano po usunięciu 1 ") && l.Details.Contains("dysk"));
    }

    [SkippableFact]
    public async Task Purge_command_changes_the_policy()
    {
        var s = await Create(); var now = DateTime.UtcNow;
        Assert.Null(await s.Panel.OldestEventAsync(default)); await s.Ingest.InsertAsync([E(1)], default); Assert.Equal(T0, await s.Panel.OldestEventAsync(default));     // pusta baza, potem puste archiwum
        Assert.Equal(-1, (await Purge(s.Purge, now, "TAK", "policy", "--archive", "24", "--keep", "12", "--reason", "odwrotnie")).Code);
        Assert.Equal(1, (await Purge(s.Purge, now, "nie", "policy", "--archive", "6", "--keep", "never", "--reason", "na zawsze")).Code); Assert.Equal(new(12, 24), await s.Panel.PolicyAsync(default));
        Assert.Equal(0, (await Purge(s.Purge, now, "TAK", "policy", "--archive", "6", "--keep", "never", "--reason", "na zawsze")).Code); Assert.Equal(new(6, null), await s.Panel.PolicyAsync(default));
        Assert.Equal(-1, (await Purge(s.Purge, now, "1", "delete", "--by-policy", "--reason", "bez okresu")).Code);
    }

    [SkippableFact]
    public async Task Purge_account_cannot_read_or_change_events()
    {
        var s = await Create(); await s.Ingest.InsertAsync([E(1)], default);
        foreach (var sql in new[] { "SELECT count(*) FROM events", "DELETE FROM events", "DROP TABLE events", "UPDATE retention_policy SET delete_after_months = 1", "DELETE FROM maintenance_log", "UPDATE maintenance_log SET details = 'x'", "INSERT INTO maintenance_log (id, time, operation, details, previous_hash, hash) VALUES (99, '2026-01-01', 'x', 'x', '', 'x')", "SELECT admon_log('x', 'x')", "EXEC admon_log 'x', 'x'", "SELECT count(*) FROM panel_settings" }) await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("purge", sql));
        foreach (var r in new[] { "ingest", "panel" }) foreach (var sql in new[] { "SELECT admon_set_policy(1, 2, 'powód')", "EXEC admon_set_policy 1, 2, 'powód'" }) await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec(r, sql));
    }

    protected static readonly DateTime T0Log = new(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);
    /// <summary>Instalacja z wersji 1.12 po aktualizacji schematu.</summary>
    protected abstract Task<Stores> CreateOld();
    /// <summary>Konto komputera, któremu ktoś dał rolę usuwania.</summary>
    protected abstract Task<IPurgeStore> Machine();
    protected abstract string Purger { get; }

    [SkippableFact]
    public async Task Upgrade_keeps_the_old_log_and_policy()
    {
        var s = await CreateOld(); Assert.True(await s.Maintenance.IsReadyAsync(default)); Assert.Equal(new(6, null), await s.Panel.PolicyAsync(default));
        await s.Purge.NoteAsync("po aktualizacji: 日本 🔒 'x'\nlinia", default); var l = await s.Panel.MaintenanceLogAsync(default);
        Assert.True(LogChain.IsIntact(l)); Assert.Equal([null, "admon_owner", Purger], l.Select(x => x.Login)); Assert.Equal("migrate", l[1].Operation); Assert.False(LogChain.IsIntact(l.Select(x => x with { Login = x.Login is null ? null : "ktoś inny" })));
        await s.Schema.InitializeAsync(new(1, 2), default); Assert.Equal(3, (await s.Panel.MaintenanceLogAsync(default)).Count);
    }

    [SkippableFact]
    public async Task Maintenance_account_can_only_archive_months_that_are_due()
    {
        var s = await Create(); var now = DateTime.UtcNow; var m = new DateTime(now.Year, now.Month, 1, 0, 0, 0, DateTimeKind.Utc); var due = DateOnly.FromDateTime(m.AddMonths(-13)); var fresh = DateOnly.FromDateTime(m.AddMonths(-12));
        await s.Ingest.InsertAsync([E(1, m.AddMonths(-13)), E(2, m.AddMonths(-12))], default); var q = new EventQuery { Domains = Contoso };
        string Fin(DateOnly d, int n) => this is SqlServerStoreTests ? $"EXEC admon_archive_finish '{d:yyyy-MM-dd}', {n}" : $"SELECT admon_archive_finish('{d:yyyy-MM-dd}', {n})";
        foreach (var sql in new[] { "DELETE FROM events", "UPDATE events SET computer = 'x'", "TRUNCATE TABLE events", "DROP TABLE events", "INSERT INTO install_settings (\"key\", value) VALUES ('a', 'b')", "UPDATE retention_policy SET archive_after_months = 1", "SELECT count(*) FROM panel_settings", "SELECT count(*) FROM panel_audit", "DELETE FROM maintenance_log",
            "INSERT INTO maintenance_log (id, time, operation, details, previous_hash, hash) VALUES (99, '2026-01-01', 'x', 'x', '', 'x')", "CREATE TABLE x (a int)", "DROP TRIGGER events_immutable ON events", "DROP TRIGGER events_immutable", "ALTER TABLE events DISABLE TRIGGER ALL", "SELECT admon_log('x', 'x')", "EXEC admon_log 'x', 'x'", "SELECT admon_purge_month('2020-01-01', 'powód')", "EXEC admon_purge_month '2020-01-01', 'powód'",
            "SELECT admon_set_policy(1, 2, 'powód')", "EXEC admon_set_policy 1, 2, 'powód'", "GRANT admon_owner TO admon_maintenance", "ALTER ROLE db_owner ADD MEMBER u_maintenance", Fin(fresh, 1), Fin(due, 0) })
            Assert.True(await Refused("maintenance", sql), sql);
        foreach (var sql in new[] { "DELETE FROM events", "UPDATE events SET computer = 'x'", "TRUNCATE TABLE events", "DROP TABLE events", "SELECT admon_purge_month('2020-01-01', 'powód')", "EXEC admon_purge_month '2020-01-01', 'powód'" }) Assert.True(await Refused("archive-maintenance", sql), sql);
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => s.Maintenance.InitializeAsync(new(1, 2), default)); await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => s.Maintenance.ArchiveMonthAsync(fresh, default));
        Assert.Equal(2, await s.Panel.CountAsync(q, default)); await Runner(s).RunPolicyAsync(now, default); Assert.Equal(1, await s.Panel.CountAsync(q, default)); Assert.Equal(2, (await s.Panel.EventsAsync(q, null, 10, true, default)).Count);
        var l = Assert.Single(await s.Panel.MaintenanceLogAsync(default), x => x.Operation == "archive"); Assert.Equal("admon_maintenance", l.Login); Assert.Contains("1 eventów", l.Details);
    }
    private async Task<bool> Refused(string role, string sql) { try { await Exec(role, sql); return false; } catch (System.Data.Common.DbException) { return true; } }

    [SkippableFact]
    public async Task Database_itself_records_who_deleted_and_refuses_machines()
    {
        var s = await Create(); var t = DateTime.UtcNow.AddMonths(-3); var month = new DateOnly(t.Year, t.Month, 1); await s.Ingest.InsertAsync([E(1, t)], default); var pc = await Machine();
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => pc.WhoAsync(default)); await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => pc.DropMonthAsync(month, false, "porządki", default)); await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => pc.SetPolicyAsync(new(null, 1), "porządki", default)); await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => pc.NoteAsync("x", default));
        await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => s.Purge.DropMonthAsync(month, false, " x ", default)); await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => s.Purge.SetPolicyAsync(new(null, 1), null!, default));
        Assert.Equal(new(12, 24), await s.Panel.PolicyAsync(default)); Assert.Equal(1, await s.Panel.CountAsync(new() { Domains = Contoso }, default)); Assert.Single(await s.Panel.MaintenanceLogAsync(default));
        // z pominięciem programu, samym SQL-em: ślad i tak jest
        await Exec("purge", this is SqlServerStoreTests ? $"EXEC admon_purge_month '{month:yyyy-MM-dd}', N'z ręki, bez programu'" : $"SELECT admon_purge_month('{month:yyyy-MM-dd}', 'z ręki, bez programu')");
        var l = await s.Panel.MaintenanceLogAsync(default); Assert.True(LogChain.IsIntact(l)); Assert.Equal((Purger, "purge"), (l[^1].Login, l[^1].Operation)); Assert.Contains($"{month:yyyy-MM} (baza główna): usunięto 1 eventów; powód: z ręki, bez programu", l[^1].Details);
        await s.Purge.SetPolicyAsync(new(null, 36), "nowa polityka", default); Assert.Equal("archiwum po 12 mies. -> nigdy, usuwanie po 24 mies. -> po 36 mies.; powód: nowa polityka", (await s.Panel.MaintenanceLogAsync(default))[^1].Details);
    }

    // ---------- alerty

    [SkippableFact]
    public async Task Alerts_fire_once()
    {
        var s = await Create(); var now = DateTime.UtcNow; now = now.AddTicks(-(now.Ticks % TimeSpan.TicksPerSecond)); var t = now.AddMinutes(-20); long id = 1;
        List<AuditEvent> l = [E(id++, t), E(id++, t, 1102) with { Computer = "CONTOSO-DC01.contoso.test" }];
        for (var i = 0; i < 9; i++) l.Add(Fail(id++, t.AddSeconds(i * 10), $"user{i}"));                                       // spray
        for (var i = 0; i < 12; i++) l.Add(Fail(id++, t.AddSeconds(i * 7), "ofiara", "10.0.0.66", "S-1-5-21-7-7"));            // zgadywanie
        l.Add(E(id++, t.AddMinutes(3), 4624) with { ActorSid = "S-1-5-21-7-7", ActorName = "ofiara", SourceIp = "10.0.0.66" });
        l.Add(E(id++, t, 4720) with { TargetSid = "S-1-5-21-7-8", TargetName = "tmp" }); l.Add(E(id++, t.AddMinutes(5), 4720) with { Action = "user_deleted", EventId = 4726, TargetSid = "S-1-5-21-7-8", TargetName = "tmp" });
        for (var i = 0; i < 5; i++) l.Add(E(id++, t.AddSeconds(i), 4740) with { TargetSid = $"S-{i}", TargetName = $"u{i}" });
        l.Add(E(id++, t, 5136) with { Attribute = "nTSecurityDescriptor", ValueChange = "deleted", CorrelationId = "c1", AttributeValue = "O:DAG:DAD:AI(A;;GA;;;SY)" }); l.Add(E(id++, t, 5136) with { Attribute = "nTSecurityDescriptor", ValueChange = "added", CorrelationId = "c1", AttributeValue = "O:DAG:DAD:AI(A;;GA;;;SY)(OA;;CR;1131f6ad-9c07-11d1-f79f-00c04fc2dcd2;;S-1-5-21-7-7)" });
        // wiek hasła: wymuszenie zmiany i zaraz jego wyłączenie (alert) oraz zwykły reset hasła z 4724 (bez alertu)
        AuditEvent Pls(long i, DateTime at, string sid, string v) { var e = E(i, at, 4738); return e with { TargetSid = sid, TargetName = "u" + sid[^1], Data = new(e.Data) { ["PasswordLastSet"] = v } }; }
        l.Add(Pls(id++, t, "S-1-5-21-7-9", "%%1794")); l.Add(Pls(id++, t.AddSeconds(3), "S-1-5-21-7-9", "11.12.2026 10:00:03"));
        l.Add(E(id++, t, 4738) with { EventId = 4724, Action = "password_reset", TargetSid = "S-1-5-21-7-6" }); l.Add(Pls(id++, t, "S-1-5-21-7-6", "11.12.2026 10:00:00"));
        await s.Ingest.InsertAsync(l, default);
        for (var run = 0; run < 2; run++) while (await new AlertEngine(s.Panel, new(s.Panel), NullLogger<AlertEngine>.Instance).RunAsync(now, default)) { }
        var rules = (await s.Panel.AlertsAsync(Contoso, null, null, 100, default)).GroupBy(a => a.Rule).ToDictionary(g => g.Key, g => g.Count());
        foreach (var r in new[] { "privileged_member_added", "log_cleared", "password_spray", "brute_force", "success_after_failures", "short_lived_account", "mass_lockout", "dangerous_acl", "password_age_reset" }) Assert.True(rules.GetValueOrDefault(r) == 1, $"{r}: {rules.GetValueOrDefault(r)}");
        var age = (await s.Panel.AlertsAsync(Contoso, null, null, 100, default)).Single(a => a.Rule == "password_age_reset");
        Assert.Equal("S-1-5-21-7-9", age.SubjectSid); Assert.StartsWith("Najpierw wymuszono", age.Details);
    }

    [SkippableFact]
    public async Task Custom_rules_fire_for_groups_in_an_ou_nested_groups_copies_and_thresholds()
    {
        var s = await Create(); var now = DateTime.UtcNow; now = now.AddTicks(-(now.Ticks % TimeSpan.TicksPerSecond)); var t = now.AddMinutes(-20); long id = 1;
        const string Ou = "OU=Grupy,DC=contoso,DC=test";
        // Wrazliwe <- Posrednia <- Kadry (zagnieżdżenie), Finanse w OU, Inne poza wszystkim
        DirectoryObject G(string guid, string name, string dn, string sid, params string[] m) => Obj(guid, "group", name, dn, sid, null, m);
        var fin = G("{10}", "Finanse", $"CN=Finanse,{Ou}", "S-1-5-21-9-1001"); var kadry = G("{11}", "Kadry", "CN=Kadry,CN=Users,DC=contoso,DC=test", "S-1-5-21-9-1002");
        var pos = G("{12}", "Posrednia", "CN=Posrednia,CN=Users,DC=contoso,DC=test", "S-1-5-21-9-1004", kadry.Dn); var wra = G("{13}", "Wrazliwe", "CN=Wrazliwe,CN=Users,DC=contoso,DC=test", "S-1-5-21-9-1003", pos.Dn);
        var inne = G("{14}", "Inne", "CN=Inne,CN=Users,DC=contoso,DC=test", "S-1-5-21-9-1005");
        await s.Ingest.SaveDirectoryAsync(new("a", "contoso.test", "s1", [fin, kadry, pos, wra, inne]), default);
        await s.Ingest.CompleteDirectoryAsync(new("a", "contoso.test", "s1", "CONTOSO", "S-1-5-21-9", 5, []), default);

        List<AuditEvent> l = [E(id++, t)];      // Domain Admins
        foreach (var g in new[] { fin, kadry, wra, inne }) l.Add(E(id++, t.AddMinutes(1), 4728) with { TargetSid = g.Sid, TargetName = g.Name });
        await s.Ingest.InsertAsync(l, default);

        var priv = BuiltinRules.Describe("privileged_member_added", new(true, 0, 0));
        CustomRule[] rules =
        [
            new() { Id = "c-ou", Name = "Grupy z OU", Severity = "high", Match = new() { Categories = [Categories.Group], Target = new() { InOus = [Ou] } } },
            new() { Id = "c-nest", Name = "Grupy w Wrazliwe", Severity = "high", Match = new() { Categories = [Categories.Group], Target = new() { InGroups = [new(wra.Sid!, "Wrazliwe")] } } },
            new() { Id = "c-priv", Name = "Kopia", BasedOn = "privileged_member_added", Match = priv.Match! },
            new() { Id = "c-many", Name = "Seria zmian", Match = new() { Actions = ["member_added"] }, Threshold = new(3, 10, "actor", null) },
            new() { Id = "c-off", Name = "Wyłączona", Enabled = false, Match = new() { Actions = ["member_added"] } },
        ];
        foreach (var r in rules) { Assert.Null(CustomRules.Validate(r)); await s.Panel.SetSettingAsync(new(CustomRules.Prefix + r.Id, System.Text.Json.JsonSerializer.Serialize(r, Json.Options), "test", now), default); }
        for (var run = 0; run < 2; run++) while (await new AlertEngine(s.Panel, new(s.Panel), NullLogger<AlertEngine>.Instance).RunAsync(now, default)) { }

        var alerts = await s.Panel.AlertsAsync(Contoso, null, null, 100, default);
        string[] Subjects(string rule) => [.. alerts.Where(a => a.Rule == rule).Select(a => a.SubjectName!).Order()];
        Assert.Equal(["Finanse"], Subjects("c-ou"));
        Assert.Equal(["Kadry", "Wrazliwe"], Subjects("c-nest"));
        Assert.Equal(alerts.Count(a => a.Rule == "privileged_member_added"), alerts.Count(a => a.Rule == "c-priv"));
        Assert.Equal(5, Assert.Single(alerts, a => a.Rule == "c-many").EventCount);
        Assert.DoesNotContain(alerts, a => a.Rule == "c-off");
        Assert.Equal("high", alerts.First(a => a.Rule == "c-ou").Severity);
    }
}
