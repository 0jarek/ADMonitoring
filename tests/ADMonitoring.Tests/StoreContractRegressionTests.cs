using System.Reflection;
using System.Text.Json;
using ADMonitoring.Core;
using ADMonitoring.Server;
using Microsoft.Extensions.Logging.Abstractions;

namespace ADMonitoring.Tests;

/// <summary>Przepuszcza wywołania do prawdziwego obiektu, chyba że Before rzuci wyjątek: udaje awarię w wybranym miejscu.</summary>
public class Faulty<T> : DispatchProxy where T : class
{
    private T _inner = null!; private Action<string, object?[]> _before = null!;
    public static T Wrap(T inner, Action<string, object?[]> before) { var p = Create<T, Faulty<T>>(); var f = (Faulty<T>)(object)p; f._inner = inner; f._before = before; return p; }
    protected override object? Invoke(MethodInfo? m, object?[]? a)
    {
        _before(m!.Name, a ?? []);
        try { return m.Invoke(_inner, a); } catch (TargetInvocationException ex) { throw ex.InnerException!; }
    }
}

// Błędy z audytu 1.5.0; każdy test nie przechodził przed poprawką.
public abstract partial class StoreContract
{
    private static string Noise(int n) { var r = new Random(1); return new string([.. Enumerable.Range(0, n).Select(_ => (char)r.Next('a', 'z' + 1))]); }
    private static DateTime Now() { var n = DateTime.UtcNow; return n.AddTicks(-(n.Ticks % TimeSpan.TicksPerSecond)); }
    private static AlertEngine Engine(IPanelStore p) => new(p, new(p), NullLogger<AlertEngine>.Instance);
    private static async Task Drain(AlertEngine e, DateTime now) { while (await e.RunAsync(now, default)) { } }
    private static async Task<List<Alert>> Alerts(Stores s, string rule) => [.. (await s.Panel.AlertsAsync(Contoso, null, null, 500, default)).Where(a => a.Rule == rule)];
    private static AuditEvent Cleared(long id, DateTime t) => E(id, t, 1102) with { Computer = "CONTOSO-DC01.contoso.test" };
    private static AuditEvent Rc4(long id, DateTime t, string svc) { var e = E(id, t, 4769); return e with { ActorName = "napastnik@CONTOSO.TEST", ActorSid = "S-1-5-21-7-7", TargetName = svc, Success = true, Data = new(e.Data) { ["TicketEncryptionType"] = "0x17" } }; }
    private static async Task Sync(Stores s, string domain, string sid, params DirectoryObject[] o)
    {
        foreach (var c in o.Chunk(5000)) await s.Ingest.SaveDirectoryAsync(new("a", domain, "s-" + domain, [.. c]), default);
        Assert.True(await s.Ingest.CompleteDirectoryAsync(new("a", domain, "s-" + domain, domain.Split('.')[0].ToUpperInvariant(), sid, o.Length, []), default));
    }
    private static async Task Save(Stores s, CustomRule r) => await s.Panel.SetSettingAsync(new(CustomRules.Prefix + r.Id, JsonSerializer.Serialize(r, Json.Options), "test", DateTime.UtcNow), default);

    // ---------- zapis

    [SkippableFact]
    public async Task Event_with_an_impossible_time_does_not_block_the_batch()
    {
        var s = await Create(); var now = Now();
        AuditEvent[] b = [E(1, now), E(2, now.AddYears(3)), E(3, new(1980, 1, 1, 0, 0, 0, DateTimeKind.Utc))];
        Assert.Equal(3, (await s.Ingest.InsertAsync(b, default)).Inserted); Assert.Equal(0, (await s.Ingest.InsertAsync(b, default)).Inserted);
        var rows = await s.Panel.EventsAsync(new() { Domains = Contoso }, null, 10, false, default);
        Assert.All(rows, r => Assert.InRange(r.Time, now.AddHours(-2), now.AddHours(1)));
        var f = (await s.Panel.EventAsync(rows.Single(r => r.RecordId == 2).Id, rows.Single(r => r.RecordId == 2).Time, Contoso, default))!;
        Assert.Contains(now.AddYears(3).ToString("yyyy-MM-dd"), f.Data);       // oryginalny czas zostaje w danych
        Assert.True((await s.Panel.SourcesAsync(default)).Single().LastEventTime < now.AddHours(1));
    }

    [SkippableFact]
    public async Task Very_long_names_do_not_block_the_batch()
    {
        var s = await Create(); var n = Noise(9000); var emoji = new string('x', 255) + "😀😀";
        await s.Ingest.InsertAsync([E(1), Fail(2, T0, n), E(3) with { TargetName = n, MemberSid = n, CorrelationId = n, ActorLogonId = n, SourceIp = n, ObjectGuid = n }, Fail(4, T0, emoji)], default);
        Assert.Equal(4, await s.Panel.CountAsync(new() { Domains = Contoso }, default));
    }

    [SkippableFact]
    public async Task Archive_cannot_be_truncated_by_the_owner()
    {
        Skip.If(this is SqlServerStoreTests, "SQL Server nie ma wyzwalacza na TRUNCATE; ograniczenie opisane w docs/bezpieczenstwo.md");
        var s = await Create(); var now = new DateTime(2026, 12, 11, 0, 0, 0, DateTimeKind.Utc);
        await s.Ingest.InsertAsync([E(2, new(2025, 11, 30, 23, 0, 0, DateTimeKind.Utc))], default); await Runner(s).RunPolicyAsync(now, default);
        foreach (var t in new[] { "events", "events_202511" }) await Assert.ThrowsAnyAsync<System.Data.Common.DbException>(() => Exec("archive", $"TRUNCATE {t}"));
    }

    // ---------- alerty: jeden zły event ani jedna zła reguła nie zatrzymują reszty

    [SkippableFact]
    public async Task Long_spn_raises_its_alert_and_does_not_stop_others()
    {
        var s = await Create(); var now = Now(); var t = now.AddMinutes(-5);
        await s.Ingest.InsertAsync([E(1, t, 5136) with { Attribute = "servicePrincipalName", ObjectClass = "user", ValueChange = "added", AttributeValue = "HTTP/" + Noise(9000), Category = "directory" }, Cleared(2, t)], default);
        for (var i = 0; i < 2; i++) await Drain(Engine(s.Panel), now);
        Assert.Single(await Alerts(s, "log_cleared")); Assert.Single(await Alerts(s, "spn_added"));
    }

    [SkippableFact]
    public async Task Failing_alert_is_retried_then_skipped()
    {
        var s = await Create(); var now = Now(); await s.Ingest.InsertAsync([E(1, now.AddMinutes(-2)), Cleared(2, now.AddMinutes(-1))], default);
        var p = Faulty<IPanelStore>.Wrap(s.Panel, (m, a) => { if (m == "RaiseAlertAsync" && ((Alert)a[0]!).Rule == "privileged_member_added") throw new InvalidOperationException("zły event"); });
        var e = Engine(p); for (var i = 0; i < 5; i++) await Drain(e, now);
        Assert.Single(await Alerts(s, "log_cleared"));
        await s.Ingest.InsertAsync([Cleared(3, now)], default); await Drain(e, now); Assert.Equal(2, (await Alerts(s, "log_cleared")).Count);
        // przejściowa awaria: po powrocie alert powstaje
        var broken = true; var q = Faulty<IPanelStore>.Wrap(s.Panel, (m, _) => { if (broken && m == "RaiseAlertAsync") throw new InvalidOperationException("baza znikła"); });
        await s.Ingest.InsertAsync([Cleared(4, now.AddSeconds(5))], default); var e2 = Engine(q); await Drain(e2, now); broken = false; await Drain(e2, now);
        Assert.Equal(3, (await Alerts(s, "log_cleared")).Count);
    }

    [SkippableFact]
    public async Task Broken_custom_rule_does_not_stop_alerts()
    {
        var s = await Create(); var now = Now();
        foreach (var (id, json) in new[] { ("c-1", """{"id":"c-1","name":"x","severity":"low","match":{"eventIds":[1102],"fields":[{"field":"computer","op":"contains","value":null}]}}"""), ("c-2", """{"id":"c-2","name":"x","severity":"low","match":{"eventIds":null}}"""), ("c-3", "{zepsute") })
            await s.Panel.SetSettingAsync(new(CustomRules.Prefix + id, json, "t", now), default);
        await s.Ingest.InsertAsync([Cleared(2, now.AddMinutes(-1))], default);
        await Drain(Engine(s.Panel), now); Assert.Single(await Alerts(s, "log_cleared"));
    }

    // ---------- wykrywanie

    [SkippableFact]
    public async Task Kerberoasting_spread_over_runs_is_seen()
    {
        var s = await Create(); var now = Now(); var t = now.AddMinutes(-10); var e = Engine(s.Panel);
        await s.Ingest.InsertAsync([.. Enumerable.Range(0, 8).Select(i => E(100 + i, t.AddSeconds(i), 4769) with { ActorName = "zwykly@CONTOSO.TEST", TargetName = "svc" + i, Success = true })], default);      // AES: bez alertu
        for (var i = 0; i < 8; i++) { await s.Ingest.InsertAsync([Rc4(i + 1, t.AddSeconds(i * 20), "svc" + i)], default); await Drain(e, now); }
        Assert.Equal("S-1-5-21-7-7", Assert.Single(await Alerts(s, "kerberoasting")).SubjectSid);
    }

    [SkippableFact]
    public async Task Success_after_failures_counts_every_success()
    {
        var s = await Create(); var now = Now(); var t = new DateTime(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc).AddHours(-2); const string sid = "S-1-5-21-7-7";
        AuditEvent Ok(long i, DateTime at) => E(i, at, 4624) with { ActorSid = sid, ActorName = "ofiara", SourceIp = "10.0.0.66" };
        List<AuditEvent> l = [Ok(1, t)]; for (var i = 0; i < 12; i++) l.Add(Fail(10 + i, t.AddSeconds(30 + i * 7), "ofiara", "10.0.0.66", sid)); l.Add(Ok(50, t.AddMinutes(3))); l.Add(Ok(51, t.AddMinutes(4)));
        await s.Ingest.InsertAsync(l, default); await Drain(Engine(s.Panel), now);
        Assert.Single(await Alerts(s, "success_after_failures"));
    }

    [SkippableFact]
    public async Task Noise_from_another_account_does_not_hide_a_spray()
    {
        var s = await Create(); var now = Now(); var t = now.AddMinutes(-30); long id = 1;
        await s.Ingest.InsertAsync([.. Enumerable.Range(0, 9).Select(i => Fail(id++, t.AddSeconds(i), "cel" + i, "10.0.0.66"))], default);
        await s.Ingest.InsertAsync([.. Enumerable.Range(0, 2500).Select(i => Fail(id++, t.AddSeconds(20 + i / 10), "usluga", "10.0.0.7"))], default);
        await Drain(Engine(s.Panel), now); Assert.Contains(await Alerts(s, "password_spray"), a => a.SubjectName == "10.0.0.66");
    }

    [SkippableFact]
    public async Task Expired_password_and_clock_skew_are_not_password_guessing()
    {
        var s = await Create(); var now = Now(); var t = now.AddMinutes(-30); long id = 1;
        foreach (var st in new[] { "0xc0000071", "0xc0000224", "0xc0000133", "0xc000015b" }) await s.Ingest.InsertAsync([.. Enumerable.Range(0, 15).Select(i => Fail(id++, t.AddSeconds(i), "konto" + st, "10.0.0.7") with { Status = st })], default);
        await Drain(Engine(s.Panel), now); Assert.Empty(await Alerts(s, "brute_force"));
    }

    [SkippableFact]
    public async Task New_events_reopen_a_closed_alert()
    {
        var s = await Create(); var now = Now(); var t = new DateTime(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc).AddHours(-2); long id = 1; var e = Engine(s.Panel);
        await s.Ingest.InsertAsync([.. Enumerable.Range(0, 9).Select(i => Fail(id++, t.AddMinutes(1).AddSeconds(i), "a" + i))], default); await Drain(e, now);
        var al = Assert.Single(await Alerts(s, "password_spray")); await s.Panel.UpdateAlertAsync(al.Id, "closed", "op", new() { Id = "n", AlertId = al.Id, Author = "op", Status = "closed", Note = "", CreatedAt = now }, default);
        await Drain(Engine(s.Panel), now); Assert.Equal("closed", Assert.Single(await Alerts(s, "password_spray")).Status);      // te same eventy nie otwierają
        await s.Ingest.InsertAsync([.. Enumerable.Range(0, 40).Select(i => Fail(id++, t.AddMinutes(40).AddSeconds(i), "b" + i))], default); await Drain(e, now);
        Assert.Contains(await Alerts(s, "password_spray"), a => a.Status == "open");
    }

    [SkippableFact]
    public async Task Closed_silent_agent_alert_stays_closed()
    {
        var s = await Create(); var now = Now(); await s.Ingest.SaveStatusAsync(new() { Agent = "wec.contoso.test", Version = "1", SentAt = now.AddHours(-1) }, default);
        var e = Engine(s.Panel); await Drain(e, now); var al = Assert.Single(await Alerts(s, "agent_problem"));
        await s.Panel.UpdateAlertAsync(al.Id, "closed", "op", new() { Id = "n", AlertId = al.Id, Author = "op", Status = "closed", Note = "", CreatedAt = now }, default);
        await Drain(e, now.AddMinutes(5)); Assert.Equal("closed", Assert.Single(await Alerts(s, "agent_problem")).Status);
    }

    [SkippableFact]
    public async Task Rejected_events_raise_an_agent_alert()
    {
        var s = await Create(); var now = Now(); await s.Ingest.SaveStatusAsync(new() { Agent = "wec.contoso.test", Version = "1", SentAt = now, RejectedEvents = 5 }, default);
        await Drain(Engine(s.Panel), now); Assert.Contains("5", Assert.Single(await Alerts(s, "agent_problem")).Title);
    }

    // ---------- reguły własne z progiem

    [SkippableFact]
    public async Task Threshold_is_reachable_despite_noise_and_high_values_are_refused()
    {
        var s = await Create(); var now = Now(); var t = now.AddMinutes(-30); long id = 1;
        await Save(s, new() { Id = "c-t", Name = "Seria", Match = new() { EventIds = [4625] }, Threshold = new(1500, 60, "actor", null) });
        AuditEvent F(string user, int i) => Fail(id++, t.AddMilliseconds(i * 20), user, sid: "S-" + user);
        // wolna seria jednego konta w tle dużo głośniejszego
        for (var b = 0; b < 6; b++) await s.Ingest.InsertAsync([.. Enumerable.Range(0, 250).Select(i => F("cel", b * 5000 + i)), .. Enumerable.Range(0, 4750).Select(i => F("szum", b * 5000 + 250 + i))], default);
        await Drain(Engine(s.Panel), now); Assert.Contains(await Alerts(s, "c-t"), a => a.SubjectSid == "S-cel");
        Assert.NotNull(CustomRules.Validate(new() { Name = "x", Match = new() { EventIds = [4625] }, Threshold = new(20_001, 60, "actor", null) }));
    }

    [SkippableFact]
    public async Task Retry_after_an_error_does_not_count_events_twice()
    {
        var s = await Create(); var now = Now(); var fail = true;
        await Save(s, new() { Id = "c-t", Name = "Dwa razy", Match = new() { EventIds = [1102] }, Threshold = new(2, 10, "computer", null) });
        var e = Engine(Faulty<IPanelStore>.Wrap(s.Panel, (m, a) => { if (fail && m == "AgentsAsync") throw new InvalidOperationException("awaria"); }));
        await s.Ingest.InsertAsync([Cleared(1, now.AddMinutes(-2))], default);
        for (var i = 0; i < 3; i++) try { await Drain(e, now); } catch (InvalidOperationException) { }
        fail = false; await Drain(e, now); Assert.Empty(await Alerts(s, "c-t"));
        await s.Ingest.InsertAsync([Cleared(2, now.AddMinutes(-1))], default); await Drain(e, now); Assert.Equal(2, Assert.Single(await Alerts(s, "c-t")).EventCount);
    }

    // ---------- katalog

    [SkippableFact]
    public async Task Members_include_primary_group_other_domains_and_other_forests()
    {
        var s = await Create();
        await Sync(s, "contoso.test", "S-1-5-21-9", Obj("{1}", "group", "Domain Admins", "CN=Domain Admins,CN=Users,DC=contoso,DC=test", "S-1-5-21-9-512", null, "CN=obcy,CN=Users,DC=child,DC=contoso,DC=test", "CN=S-1-5-21-8-1300,CN=ForeignSecurityPrincipals,DC=contoso,DC=test"),
            Obj("{2}", "user", "ukryty", "CN=ukryty,CN=Users,DC=contoso,DC=test", "S-1-5-21-9-1200", null, null!) with { PrimaryGroupSid = "S-1-5-21-9-512" });
        await Sync(s, "child.contoso.test", "S-1-5-21-7", Obj("{3}", "user", "obcy", "CN=obcy,CN=Users,DC=child,DC=contoso,DC=test", "S-1-5-21-7-1300", null, null!));
        await Sync(s, "fabrikam.test", "S-1-5-21-8", Obj("{4}", "user", "zaufany", "CN=zaufany,CN=Users,DC=fabrikam,DC=test", "S-1-5-21-8-1300", null, null!));
        Assert.Equal(["obcy", "ukryty", "zaufany"], (await s.Panel.MembersAsync(["{1}"], default)).Select(m => m.SamName).Order());
    }

    [SkippableFact]
    public async Task Domain_controllers_are_found_in_a_large_directory_with_read_only_ones()
    {
        var s = await Create(); var now = Now();
        DirectoryObject Pc(string n, int uac) => new() { Guid = $"{{{n}}}", Type = "computer", Name = n, SamName = n + "$", Dn = $"CN={n},DC=contoso,DC=test", Uac = uac, Enabled = true };
        await Sync(s, "contoso.test", "S-1-5-21-9", [.. Enumerable.Range(0, 50_000).Select(i => Pc($"a{i:D5}", 4096)), Pc("zdc", 0x82000), Pc("rodc", 0x5001000)]);
        await s.Ingest.InsertAsync([.. new[] { "zdc", "rodc" }.Select((c, i) => E(i + 1, now.AddMinutes(-3)) with { Computer = c + ".contoso.test", EventId = 4697, Action = "service_installed", Channel = "Security", TargetName = "zla" + c })], default);
        await Drain(Engine(s.Panel), now); Assert.Equal(2, (await Alerts(s, "service_on_dc")).Count);
    }

    // ---------- utrzymanie

    [SkippableFact]
    public async Task Domains_are_known_without_directory_sync()
    {
        var s = await Create(); await s.Ingest.InsertAsync([E(1)], default);
        Assert.Contains("contoso.test", await new MonitoredDomains(s.Panel, new Microsoft.Extensions.Configuration.ConfigurationBuilder().Build()).AllAsync(default));
    }

    [SkippableFact]
    public async Task Approved_request_waits_and_can_be_cancelled()
    {
        var s = await Create(); var now = DateTime.UtcNow; await s.Ingest.InsertAsync([E(1, now.AddMonths(-2))], default);
        foreach (var id in new[] { "r1", "r2" }) { await s.Panel.CreateRequestAsync(id, "purge", $$"""{"before":"{{now:yyyy-MM}}"}""", "porządki", "S-A", "ala", default); await s.Panel.DecideRequestAsync(id, true, "S-B", "bob", default); }
        var r = new MaintenanceRunner(s.Maintenance, new Admins("S-A", "S-B"), Microsoft.Extensions.Logging.Abstractions.NullLogger<MaintenanceRunner>.Instance, TimeSpan.FromHours(24));
        await r.RunRequestsAsync(now, default); await r.RunRequestsAsync(now.AddHours(23), default);
        Assert.Equal(1, await s.Panel.CountAsync(new() { Domains = Contoso }, default)); Assert.Equal(2, (await s.Panel.MaintenanceLogAsync(default)).Count(l => l.Details.Contains("nie wcześniej niż")));
        await s.Panel.DecideRequestAsync("r1", false, "S-A", "ala", default);
        await Assert.ThrowsAsync<InvalidOperationException>(() => s.Panel.DecideRequestAsync("r1", true, "S-B", "bob", default));
        await r.RunRequestsAsync(now.AddHours(25), default);
        var all = (await s.Panel.RequestsAsync(default)).ToDictionary(x => x.Id); Assert.Equal("rejected", all["r1"].Status); Assert.Equal("executed", all["r2"].Status);
        Assert.Equal(0, await s.Panel.CountAsync(new() { Domains = Contoso }, default));
    }

    [SkippableFact]
    public async Task Interrupted_purge_says_what_was_deleted()
    {
        var s = await Create(); var now = Now(); await s.Ingest.InsertAsync([E(1, now.AddMonths(-2)), E(2, now.AddMonths(-3))], default);
        await s.Panel.CreateRequestAsync("r1", "purge", $$"""{"before":"{{now:yyyy-MM}}"}""", "porządki", "S-A", "ala", default); await s.Panel.DecideRequestAsync("r1", true, "S-B", "bob", default);
        var n = 0; var m = Faulty<IMaintenanceStore>.Wrap(s.Maintenance, (x, _) => { if (x == "DropMonthAsync" && ++n == 2) throw new InvalidOperationException("dysk"); });
        await Runner(new(s.Ingest, s.Panel, m), "S-A", "S-B").RunRequestsAsync(now, default);
        Assert.Equal(1, await s.Panel.CountAsync(new() { Domains = Contoso }, default));
        var r = (await s.Panel.RequestsAsync(default))[0]; Assert.Equal("failed", r.Status); Assert.Contains("usunięto 1 ", r.Result); Assert.Contains("dysk", r.Result);
        Assert.DoesNotContain(await s.Panel.MaintenanceLogAsync(default), l => l.Details.StartsWith("NIE wykonano"));
    }

    [SkippableFact]
    public async Task Steady_stream_does_not_raise_an_alert_on_every_pass()
    {
        var s = await Create(); var t = Now().AddHours(-5); var engine = Engine(s.Panel);
        await Save(s, new() { Id = "c-merge", Name = "Łączone", Severity = "low", Match = new() { Actions = ["user_changed"] }, Threshold = new(1, 60, "target", null), UpdatedAt = t });
        await Save(s, new() { Id = "c-burst", Name = "Seria", Severity = "low", Match = new() { Actions = ["user_changed"] }, Threshold = new(3, 10, "target", null), UpdatedAt = t });
        for (var i = 0; i < 100; i++) { await s.Ingest.InsertAsync([E(1000 + i, t.AddMinutes(3 * i), 4738)], default); await Drain(engine, Now()); }
        var merged = (await Alerts(s, "c-merge")).OrderBy(a => a.FirstEvent).ToList();
        Assert.Equal(5, merged.Count);                                   // 297 minut, jeden alert na 60 minut
        Assert.Equal(100, merged.Sum(a => a.EventCount));                // każdy event w dokładnie jednym alercie
        Assert.All(merged, a => Assert.True(a.LastEvent - a.FirstEvent <= TimeSpan.FromMinutes(60)));
        var burst = Assert.Single(await Alerts(s, "c-burst"));           // seria trwa bez przerwy, więc to jeden alert
        Assert.Equal(t, burst.FirstEvent); Assert.Equal(t.AddMinutes(297), burst.LastEvent);
    }
}
