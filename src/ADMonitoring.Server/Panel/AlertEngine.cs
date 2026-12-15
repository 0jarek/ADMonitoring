using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Co 30 s sprawdza nowe eventy. Pozycję trzyma w ustawieniach panelu; klucz alertu nie dopuszcza powtórzeń.</summary>
public sealed class AlertEngine(IPanelStore store, NameResolver names, ILogger<AlertEngine> log) : BackgroundService
{
    private const string PositionKey = "alerts.position";
    private static readonly TimeSpan MaxAge = TimeSpan.FromDays(7);     // przy wczytywaniu starej historii nie zalewamy alertami

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { while (await RunAsync(DateTime.UtcNow, ct)) { } }
            catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogError(ex, "Alerty: błąd, ponowienie za 30 s."); }
            try { await Task.Delay(TimeSpan.FromSeconds(30), ct); } catch (OperationCanceledException) { return; }
        }
    }

    public static RuleConfig Config(RuleInfo r, IReadOnlyDictionary<string, string> s)
    {
        var d = new RuleConfig(true, r.DefaultThreshold, r.DefaultMinutes);
        return s.TryGetValue("rule." + r.Id, out var v) ? JsonSerializer.Deserialize<RuleConfig>(v, Json.Options) ?? d : d;
    }

    private long _confirmed = -1;

    /// <summary>Zwraca true, gdy zostały kolejne eventy do sprawdzenia.</summary>
    public async Task<bool> RunAsync(DateTime now, CancellationToken ct)
    {
        var all = await store.SettingsAsync(ct); var settings = all.ToDictionary(s => s.Key, s => s.Value);
        var custom = CustomRules.Parse(all).Where(r => r.Enabled).ToList();
        var cfg = AlertRules.All.ToDictionary(r => r.Id, r => Config(r, settings));
        var pos = _confirmed >= 0 ? _confirmed : settings.TryGetValue(PositionKey, out var p) ? long.Parse(p) : 0;
        var events = await store.NewEventsAsync(pos, 2000, ct);

        var domains = await store.DomainsAsync(ct);
        var dcs = (await store.DirectoryAsync(new() { Domains = [.. domains.Select(d => d.Domain)], Types = [DirectoryTypes.Computer], Limit = 50_000 }, ct)).Where(c => ((c.Uac ?? 0) & 0x2000) != 0).Select(c => $"{(c.SamName ?? c.Name).TrimEnd('$')}.{c.Domain}").ToHashSet(StringComparer.OrdinalIgnoreCase);
        var gpos = await names.AllGposAsync(ct);

        var fresh = events.Where(e => e.Time > now - MaxAge).ToList();
        foreach (var e in fresh)
            foreach (var h in SingleEventRules.Check(e, dcs, id => gpos.GetValueOrDefault(id)?.Name).Where(h => cfg[h.Rule].Enabled))
                await Raise(h.Rule, h.Key, e.Domain, h.Title, h.Details, h.SubjectSid, h.SubjectName, e.Time, e.Time, 1, h.Query, now, ct);
        if (cfg["dangerous_acl"].Enabled) await Acl(fresh, domains, now, ct);
        if (fresh.Count > 0) await Thresholds(fresh, cfg, now, ct);
        if (fresh.Count > 0 && custom.Count > 0) await Custom(custom, fresh, dcs, now, ct);
        if (events.Count < 2000) await Health(cfg, dcs, now, ct);

        if (events.Count > 0) { _confirmed = events[^1].Id; await store.SetSettingAsync(new(PositionKey, _confirmed.ToString(), "system", now), ct); }
        return events.Count == 2000;
    }

    private Task Raise(string rule, string key, string domain, Txt title, Txt details, string? sid, string? name, DateTime first, DateTime last, int count, Dictionary<string, string> query, DateTime now, CancellationToken ct, string? severity = null) =>
        store.RaiseAlertAsync(new()
        {
            Id = Guid.NewGuid().ToString("N"), DedupeKey = $"{rule}|{key}", Rule = rule, Severity = severity ?? AlertRules.Get(rule).Severity, Domain = domain, Title = title.Pl, Details = details.Pl, TitleEn = title.En, DetailsEn = details.En, SubjectSid = sid, SubjectName = name,
            FirstEvent = first, LastEvent = last, EventCount = count, Query = JsonSerializer.Serialize(query.Where(x => x.Value.Length > 0).ToDictionary(), Json.Options), CreatedAt = now, UpdatedAt = now,
        }, ct);

    private async Task Acl(List<EventFull> events, IReadOnlyList<DomainRow> domains, DateTime now, CancellationToken ct)
    {
        foreach (var g in events.Where(e => e is { EventId: 5136, ValueChange: "added", CorrelationId: not null } && string.Equals(e.Attribute, "nTSecurityDescriptor", StringComparison.OrdinalIgnoreCase)).GroupBy(e => (e.CorrelationId, e.ObjectGuid)))
        {
            var e = g.First();
            var all = await store.EventsAsync(new() { Domains = [e.Domain], CorrelationId = e.CorrelationId, ObjectGuid = e.ObjectGuid, From = e.Time.AddMinutes(-5), To = e.Time.AddMinutes(5) }, null, 50, false, ct);
            var before = all.FirstOrDefault(x => x.ValueChange == "deleted" && x.Attribute == e.Attribute)?.AttributeValue;
            if (before is null) continue;       // bez starej wartości nie wiadomo, co jest nowe
            var dom = domains.FirstOrDefault(d => d.Domain == e.Domain);
            List<AceChange> Bad(bool en) => [.. Sddl.Diff(before, e.AttributeValue, dom?.Sid, en).Where(c => c.Critical && !c.Inherited && !c.Trustee.EndsWith("-512") && !c.Trustee.EndsWith("-519") && c.Trustee is not "S-1-5-18" and not "S-1-5-32-544")];
            var bad = Bad(false);
            if (bad.Count == 0) continue;
            var trustees = (await store.DirectoryBySidAsync([.. bad.Select(b => b.Trustee).Distinct()], ct)).GroupBy(x => x.Sid!).ToDictionary(x => x.Key, x => x.First().SamName ?? x.First().Name);
            var obj = e.ObjectDn?.Split(',')[0].Split('=')[^1];
            string List(bool en) => string.Join("; ", Bad(en).Select(b => $"{trustees.GetValueOrDefault(b.Trustee, WellKnownSids.Name(b.Trustee, en) ?? b.Trustee)}: {b.Rights}"));
            await Raise("dangerous_acl", $"{e.CorrelationId}|{e.ObjectGuid}", e.Domain, new($"Uprawnienia do {obj}", $"Permissions on {obj}"),
                new($"{e.ObjectDn}. {List(false)}. Wykonał: {e.ActorDomain}\\{e.ActorName}.", $"{e.ObjectDn}. {List(true)}. By {e.ActorDomain}\\{e.ActorName}."),
                bad[0].Trustee, trustees.GetValueOrDefault(bad[0].Trustee), e.Time, e.Time, 1, new() { ["correlationId"] = e.CorrelationId! }, now, ct);
        }
    }

    private static readonly int[] FailIds = [4625, 4771, 4776, 4768];

    /// <summary>Okno liczymy wstecz od nowych eventów, a nie od teraz, więc reguły działają tak samo po przerwie w łączności.</summary>
    private async Task Thresholds(List<EventFull> fresh, Dictionary<string, RuleConfig> cfg, DateTime now, CancellationToken ct)
    {
        foreach (var dom in fresh.GroupBy(e => e.Domain).Where(g => g.Key.Length > 0))
        {
            var fails = dom.Where(e => e.Category == Categories.Logon && !e.Success && FailIds.Contains(e.EventId)).ToList();
            async Task<List<EventRow>> Window(EventQuery q) => [.. await store.EventsAsync(q, null, 2000, false, ct)];

            if (fails.Count > 0)
            {
                var c = cfg["password_spray"]; var b = cfg["brute_force"]; var from = fails.Min(e => e.Time).AddMinutes(-Math.Max(c.Minutes, b.Minutes));
                var w = (await Window(new() { Domains = [dom.Key], From = from, To = fails.Max(e => e.Time).AddSeconds(1), EventIds = FailIds, Success = false })).OrderBy(e => e.Time).ToList();
                // ten sam błąd zapisuje kilka eventów (4625 + 4771/4776), więc próba = konto i sekunda
                if (c.Enabled)
                    foreach (var src in w.Where(e => e.ActorName is not null).GroupBy(e => Source(e)))
                        foreach (var win in Windows([.. src], c.Minutes, x => x.Select(e => e.ActorName!.ToLowerInvariant()).Distinct().Count() >= c.Threshold))
                        {
                            var n = win.Select(e => e.ActorName!.ToLowerInvariant()).Distinct().Count();
                            await Raise("password_spray", $"{dom.Key}|{src.Key}|{win[0].Time:yyyyMMddHH}", dom.Key, new($"Błędne hasła dla {n} kont ze źródła {src.Key}", $"Wrong passwords for {n} accounts from {src.Key}"), new Txt("Konta: ", "Accounts: ") + $"{string.Join(", ", win.Select(e => e.ActorName).Distinct(StringComparer.OrdinalIgnoreCase).Take(15))}{(n > 15 ? "…" : "")}", null, src.Key, win[0].Time, win[^1].Time, n, Range(win, new() { ["category"] = "logon", ["success"] = "false", ["domain"] = dom.Key }), now, ct);
                        }
                if (b.Enabled)
                    foreach (var acc in w.Where(e => e.ActorName is not null).GroupBy(e => e.ActorSid ?? e.ActorName!.ToLowerInvariant()))
                        foreach (var win in Windows([.. acc.DistinctBy(e => e.Time.Ticks / TimeSpan.TicksPerSecond)], b.Minutes, x => x.Count >= b.Threshold))
                            await Raise("brute_force", $"{dom.Key}|{acc.Key}|{win[0].Time:yyyyMMddHH}", dom.Key, new($"{win.Count} błędnych haseł: {win[0].ActorName}", $"{win.Count} wrong passwords: {win[0].ActorName}"), new Txt("Źródła: ", "Sources: ") + string.Join(", ", win.Select(Source).Distinct().Take(5)), win[0].ActorSid, win[0].ActorName, win[0].Time, win[^1].Time, win.Count, Range(win, new() { ["actor"] = win[0].ActorName!, ["category"] = "logon", ["success"] = "false" }), now, ct);
            }

            var s = cfg["success_after_failures"];
            if (s.Enabled)
                foreach (var ok in dom.Where(e => e is { EventId: 4624, ActorSid: not null }).GroupBy(e => e.ActorSid!).Select(g => g.MinBy(e => e.Time)!))
                {
                    var w = (await Window(new() { Domains = [dom.Key], ActorSid = ok.ActorSid, From = ok.Time.AddMinutes(-s.Minutes), To = ok.Time, EventIds = FailIds, Success = false })).DistinctBy(e => e.Time.Ticks / TimeSpan.TicksPerSecond).ToList();
                    if (w.Count >= s.Threshold) await Raise("success_after_failures", $"{dom.Key}|{ok.ActorSid}|{ok.Time:yyyyMMddHH}", dom.Key, new($"{ok.ActorName}: logowanie po {w.Count} błędach", $"{ok.ActorName}: logon after {w.Count} failures"), new($"Udane z: {Source(ok)}. Błędy z: {string.Join(", ", w.Select(Source).Distinct().Take(5))}", $"Succeeded from: {Source(ok)}. Failures from: {string.Join(", ", w.Select(Source).Distinct().Take(5))}"), ok.ActorSid, ok.ActorName, w.Min(e => e.Time), ok.Time, w.Count + 1, new() { ["actorSid"] = ok.ActorSid!, ["category"] = "logon", ["from"] = w.Min(e => e.Time).ToString("O"), ["to"] = ok.Time.AddMinutes(1).ToString("O") }, now, ct);
                }

            var k = cfg["kerberoasting"];
            if (k.Enabled)
                foreach (var t in dom.Where(IsRc4).GroupBy(e => e.ActorSid ?? e.ActorName ?? ""))
                    foreach (var win in Windows([.. t.OrderBy(e => e.Time)], k.Minutes, x => x.Select(e => e.TargetName).Distinct().Count() >= k.Threshold))
                        await Raise("kerberoasting", $"{dom.Key}|{t.Key}|{win[0].Time:yyyyMMddHH}", dom.Key, new($"{win[0].ActorName}: bilety RC4 do wielu usług", $"{win[0].ActorName}: RC4 tickets for many services"), new Txt("Usługi: ", "Services: ") + string.Join(", ", win.Select(e => e.TargetName).Distinct().Take(10)), win[0].ActorSid, win[0].ActorName, win[0].Time, win[^1].Time, win.Count, Range(win, new() { ["actor"] = win[0].ActorName ?? "", ["eventId"] = "4769" }), now, ct);

            var m = cfg["mass_lockout"];
            if (m.Enabled && dom.Where(e => e.Action == "user_locked").ToList() is { Count: > 0 } locks)
                foreach (var win in Windows((await Window(new() { Domains = [dom.Key], Actions = ["user_locked"], From = locks.Min(e => e.Time).AddMinutes(-m.Minutes), To = locks.Max(e => e.Time).AddSeconds(1) })).OrderBy(e => e.Time).ToList(), m.Minutes, x => x.Select(e => e.TargetSid).Distinct().Count() >= m.Threshold))
                    await Raise("mass_lockout", $"{dom.Key}|{win[0].Time:yyyyMMddHH}", dom.Key, new($"Zablokowane konta: {win.Select(e => e.TargetSid).Distinct().Count()}", $"Locked accounts: {win.Select(e => e.TargetSid).Distinct().Count()}"), Txt.Same(string.Join(", ", win.Select(e => e.TargetName).Distinct().Take(20))), null, null, win[0].Time, win[^1].Time, win.Count, Range(win, new() { ["action"] = "user_locked", ["domain"] = dom.Key }), now, ct);

            // 4738 z nową datą PasswordLastSet bez zmiany, resetu ani utworzenia konta obok: wiek hasła odnowiony sztuczką
            var pr = cfg["password_age_reset"];
            if (pr.Enabled)
                foreach (var e in dom.Where(e => e is { EventId: 4738, TargetSid: not null } && e.TargetName?.EndsWith('$') != true && PasswordLastSet(e) is not (null or "-" or "%%1794")))
                {
                    if ((await store.EventsAsync(new() { Domains = [dom.Key], TargetSids = [e.TargetSid!], Actions = ["password_changed", "password_reset", "user_created"], From = e.Time.AddMinutes(-2), To = e.Time.AddMinutes(2) }, null, 1, false, ct)).Count > 0) continue;
                    var expired = dom.Any(x => x is { EventId: 4738 } && x.TargetSid == e.TargetSid && x.Time <= e.Time && x.Time > e.Time.AddHours(-24) && PasswordLastSet(x) == "%%1794");
                    await Raise("password_age_reset", $"{e.TargetSid}|{e.Computer}|{e.RecordId}", dom.Key, new($"Wiek hasła odnowiony bez zmiany: {e.TargetName}", $"Password age reset without a change: {e.TargetName}"),
                        (expired ? new Txt("Najpierw wymuszono zmianę hasła, potem ją wyłączono. ", "Password change was forced and then cleared. ") : new Txt("pwdLastSet ustawione na teraz bez zmiany hasła. ", "pwdLastSet set to now without a password change. ")) + new Txt($"Wykonał: {e.ActorDomain}\\{e.ActorName} na {e.Computer}.", $"By {e.ActorDomain}\\{e.ActorName} on {e.Computer}."),
                        e.TargetSid, e.TargetName, e.Time, e.Time, 1, new() { ["sid"] = e.TargetSid!, ["eventId"] = "4738", ["from"] = e.Time.AddMinutes(-30).ToString("O"), ["to"] = e.Time.AddMinutes(1).ToString("O") }, now, ct);
                }

            var l = cfg["short_lived_account"];
            if (l.Enabled)
                foreach (var del in dom.Where(e => e is { Action: "user_deleted", TargetSid: not null }))
                    if ((await store.EventsAsync(new() { Domains = [dom.Key], TargetSids = [del.TargetSid!], Actions = ["user_created"], From = del.Time.AddHours(-l.Threshold), To = del.Time }, null, 1, false, ct)).FirstOrDefault() is { } born)
                        await Raise("short_lived_account", del.TargetSid!, dom.Key, new($"Konto {del.TargetName} istniało {Math.Max(1, (int)(del.Time - born.Time).TotalMinutes)} min", $"Account {del.TargetName} existed {Math.Max(1, (int)(del.Time - born.Time).TotalMinutes)} min"), new($"Utworzył: {born.ActorName}, usunął: {del.ActorName}.", $"Created by {born.ActorName}, deleted by {del.ActorName}."), del.TargetSid, del.TargetName, born.Time, del.Time, 2, new() { ["sid"] = del.TargetSid! }, now, ct);
        }
    }

    // eventy pasujące do reguł progowych z ostatnich okien; po restarcie usługi okna liczą się od nowa
    private readonly Dictionary<string, List<EventFull>> _buffer = [];

    private async Task Custom(List<CustomRule> rules, List<EventFull> fresh, HashSet<string> dcs, DateTime now, CancellationToken ct)
    {
        // bufor też, żeby klucz progu (np. DN celu z katalogu) wychodził tak samo jak w poprzednim przebiegu
        var ctx = await RuleContext.BuildAsync(store, rules, fresh.Concat(_buffer.Values.SelectMany(x => x)), dcs, ct);
        foreach (var id in _buffer.Keys.Except(rules.Where(r => r.Threshold is not null).Select(r => r.Id)).ToList()) _buffer.Remove(id);
        foreach (var r in rules)
        {
            var hits = fresh.Where(e => RuleMatcher.Matches(r, e, e.Data, ctx)).ToList();
            if (r.Threshold is not { } t)
            {
                foreach (var e in hits)
                    await Raise(r.Id, $"{e.Computer}|{e.Channel}|{e.RecordId}|{e.Time.Ticks}", e.Domain, CustomTitle(r, e), CustomDetails(e), e.TargetSid ?? e.ActorSid, e.TargetName ?? RuleMatcher.Rdn(e.ObjectDn) ?? e.ActorName, e.Time, e.Time, 1,
                        e.CorrelationId is not null ? new() { ["correlationId"] = e.CorrelationId } : new() { ["computer"] = e.Computer, ["eventId"] = e.EventId.ToString(), ["from"] = e.Time.AddSeconds(-1).ToString("O"), ["to"] = e.Time.AddSeconds(1).ToString("O") }, now, ct, r.Severity);
                continue;
            }
            if (!_buffer.TryGetValue(r.Id, out var buf)) _buffer[r.Id] = buf = [];
            if (hits.Count == 0) continue;
            buf.AddRange(hits); var newest = buf.Max(e => e.Time); buf.RemoveAll(e => e.Time < newest.AddMinutes(-2 * t.Minutes));
            if (buf.Count > 20_000) buf.RemoveRange(0, buf.Count - 20_000);
            var added = hits.Select(e => e.Id).ToHashSet();
            int Size(List<EventFull> x) => t.Distinct is null ? x.Count : x.Select(e => RuleMatcher.Key(e, t.Distinct, ctx)).Distinct().Count();
            foreach (var g in buf.GroupBy(e => RuleMatcher.Key(e, t.GroupBy, ctx)))
                foreach (var win in Windows([.. g.OrderBy(e => e.Time)], t.Minutes, x => Size(x) >= t.Count).Where(w => w.Any(e => added.Contains(e.Id))))
                {
                    var label = RuleMatcher.Label(win[0], t.GroupBy); var n = Size(win);
                    var values = t.Distinct is null ? null : string.Join(", ", win.Select(e => RuleMatcher.Label(e, t.Distinct)).Distinct(StringComparer.OrdinalIgnoreCase).Take(15));
                    var q = new Dictionary<string, string> { ["domain"] = win[0].Domain };
                    if (r.Match.EventIds.Length == 1) q["eventId"] = r.Match.EventIds[0].ToString();
                    if (r.Match.Actions.Length == 1) q["action"] = r.Match.Actions[0];
                    switch (t.GroupBy) { case "actor" when win[0].ActorSid is { } s: q["actorSid"] = s; break; case "computer": q["computer"] = win[0].Computer; break; case "target" when win[0].TargetSid is { } s: q["sid"] = s; break; }
                    // prosta reguła ma obiekt w nazwie, więc nie powtarzamy go w tytule
                    var title = t.Count == 1 && r.Name.Contains(label, StringComparison.OrdinalIgnoreCase) ? r.Name : $"{r.Name}: {(t.Count > 1 ? $"{n} × " : "")}{label}";
                    var ids = string.Join(", ", win.Select(e => e.EventId).Distinct()); var who = string.Join(", ", win.Select(e => RuleMatcher.Label(e, "actor")).Distinct(StringComparer.OrdinalIgnoreCase).Take(5));
                    await Raise(r.Id, $"{g.Key}|{win[0].Time:yyyyMMddHHmmss}", win[0].Domain, Txt.Same(title),
                        values is null ? new($"Eventów: {win.Count} ({ids}). Wykonał: {who}.", $"Events: {win.Count} ({ids}). By: {who}.") : new($"Wartości: {values}{(n > 15 ? "…" : "")}", $"Values: {values}{(n > 15 ? "…" : "")}"),
                        t.GroupBy == "actor" ? win[0].ActorSid : t.GroupBy == "target" ? win[0].TargetSid : null, label, win[0].Time, win[^1].Time, win.Count, Range(win, q), now, ct, r.Severity);
                }
        }
    }

    private static Txt CustomTitle(CustomRule r, EventRow e)
    {
        var target = e.TargetName ?? RuleMatcher.Rdn(e.ObjectDn) ?? e.ActorName ?? "?";
        return Txt.Same(e.MemberName is not null || e.MemberSid is not null ? $"{r.Name}: {RuleMatcher.Rdn(e.MemberName) ?? e.MemberSid} → {target}" : $"{r.Name}: {target}");
    }

    private static Txt CustomDetails(EventRow e)
    {
        var who = RuleMatcher.Label(e, "actor"); var attr = e.Attribute is null ? "" : $" {e.Attribute}";
        return new($"Event {e.EventId} ({e.Action}{attr}) na {e.Computer}. Wykonał: {who}.", $"Event {e.EventId} ({e.Action}{attr}) on {e.Computer}. By {who}.");
    }

    private async Task Health(Dictionary<string, RuleConfig> cfg, HashSet<string> dcs, DateTime now, CancellationToken ct)
    {
        var agents = await store.AgentsAsync(ct); var alive = agents.Any(a => a.SentAt > now.AddMinutes(-5) && a.QueuedBatches < 10);
        // gdy milczy agent, milczą wszystkie źródła; wtedy wystarczy jeden alert
        if (cfg["source_silent"] is { Enabled: true } c && alive)
            foreach (var s in (await store.SourcesAsync(ct)).Where(s => s.LastEventTime < now.AddMinutes(-c.Threshold) && s.LastEventTime > now.AddDays(-30)))
            {
                var dom = s.Computer[(s.Computer.IndexOf('.') + 1)..].ToLowerInvariant();
                if (!dcs.Contains(s.Computer)) continue;        // zwykły serwer może nie mieć eventów audytowych przez godziny
                await Raise("source_silent", $"{s.Computer}|{s.LastEventTime:yyyyMMddHHmm}", dom, new($"{s.Computer} milczy", $"{s.Computer} is silent"), new($"Ostatni event: {s.LastEventTime:yyyy-MM-dd HH:mm} UTC.", $"Last event: {s.LastEventTime:yyyy-MM-dd HH:mm} UTC."), null, s.Computer, s.LastEventTime, now, 1, new() { ["computer"] = s.Computer }, now, ct);
            }
        if (!cfg["agent_problem"].Enabled) return;
        foreach (var a in agents)
        {
            var dom = a.Agent[(a.Agent.IndexOf('.') + 1)..].ToLowerInvariant();
            if (a.SentAt < now.AddMinutes(-10)) await Raise("agent_problem", $"{a.Agent}|silent|{a.SentAt:yyyyMMddHHmm}", dom, new($"Agent {a.Agent} nie zgłasza się", $"Agent {a.Agent} is not reporting"), new($"Ostatni sygnał: {a.SentAt:yyyy-MM-dd HH:mm} UTC. Eventy czekają na WEC.", $"Last signal: {a.SentAt:yyyy-MM-dd HH:mm} UTC. Events are waiting on WEC."), null, a.Agent, a.SentAt, now, 1, [], now, ct);
            if (a.MissingEvents > 0) await Raise("agent_problem", $"{a.Agent}|missing|{a.MissingEvents}", dom, new($"Agent {a.Agent}: brakuje {a.MissingEvents} eventów", $"Agent {a.Agent}: {a.MissingEvents} events missing"), new("Tych eventów nie było już w dzienniku WEC ani w jego archiwach.", "These events were no longer in the WEC log or its archives."), null, a.Agent, now, now, 1, [], now, ct);
            if (a.CertificateExpires < now.AddDays(30)) await Raise("agent_problem", $"{a.Agent}|cert|{a.CertificateExpires:yyyyMMdd}", dom, new($"Certyfikat agenta {a.Agent} wygasa {a.CertificateExpires:yyyy-MM-dd}", $"Agent {a.Agent} certificate expires {a.CertificateExpires:yyyy-MM-dd}"), new("Po wygaśnięciu agent przestanie wysyłać eventy.", "After it expires the agent will stop sending events."), null, a.Agent, now, now, 1, [], now, ct);
        }
    }

    private static string? PasswordLastSet(EventFull e) { try { using var d = JsonDocument.Parse(e.Data); return d.RootElement.TryGetProperty("PasswordLastSet", out var v) ? v.GetString()?.Trim() : null; } catch (JsonException) { return null; } }
    private static bool IsRc4(EventFull e) => e.EventId == 4769 && e.Success && e.Data.Replace(" ", "").Contains("\"TicketEncryptionType\":\"0x17\"") && e.TargetName?.EndsWith('$') == false && e.TargetName != "krbtgt";
    private static string Source(EventRow e) => e.SourceIp is { } ip and not "::1" and not "127.0.0.1" ? ip : e.SourceHost ?? e.Computer;
    private static Dictionary<string, string> Range(List<EventRow> w, Dictionary<string, string> q) { q["from"] = w[0].Time.AddSeconds(-1).ToString("O"); q["to"] = w[^1].Time.AddSeconds(1).ToString("O"); return q; }
    private static Dictionary<string, string> Range(List<EventFull> w, Dictionary<string, string> q) => Range([.. w.Cast<EventRow>()], q);

    /// <summary>Rozłączne okna o zadanej długości, które spełniają próg; okno rośnie, dopóki kolejne eventy są blisko.</summary>
    internal static IEnumerable<List<T>> Windows<T>(List<T> sorted, int minutes, Func<List<T>, bool> hit) where T : EventRow
    {
        var i = 0;
        while (i < sorted.Count)
        {
            var end = i; while (end + 1 < sorted.Count && sorted[end + 1].Time - sorted[i].Time <= TimeSpan.FromMinutes(minutes)) end++;
            var w = sorted.GetRange(i, end - i + 1);
            if (!hit(w)) { i++; continue; }
            while (end + 1 < sorted.Count && sorted[end + 1].Time - sorted[end].Time <= TimeSpan.FromMinutes(minutes)) end++;
            yield return sorted.GetRange(i, end - i + 1); i = end + 1;
        }
    }
}
