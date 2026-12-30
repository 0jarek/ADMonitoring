using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Seen: stan alertu, na który patrzył użytkownik.</summary>
public sealed record AlertUpdate(string Status, string? Note, SeenAlert? Seen);
/// <summary>Alert w stanie, w jakim użytkownik widział go na liście.</summary>
public sealed record SeenAlert(string Id, string Status, DateTime LastEvent, int EventCount);
public sealed record BulkAlertUpdate(SeenAlert[] Alerts, string Status, string? Note);
/// <summary>Token z podglądu; bez niego import tylko pokazuje, co się stanie.</summary>
public sealed record RuleImport(UploadedFile[] Files, string Mode, bool Disabled, string? Token);
public sealed record AssignmentInput(string GroupSid, string Role, string[]? Domains);
public sealed record SearchInput(string Name, string Query, bool Shared);

public static class AdminApi
{
    /// <summary>Alert w języku panelu; starsze alerty mają tylko polski tekst.</summary>
    private static Alert In(this Alert a, bool en) => !en ? a : a.TitleEn is not null ? a with { Title = a.TitleEn, Details = a.DetailsEn ?? a.Details } : a with { Title = LegacyAlerts.Title(a.Title), Details = LegacyAlerts.Details(a.Details) };

    private static IReadOnlyCollection<string> Doms(HttpContext http, string? domain) { var mine = http.Access().Domains(1); return string.IsNullOrEmpty(domain) ? mine : [.. mine.Intersect(domain.Split(','), StringComparer.OrdinalIgnoreCase)]; }
    private static string? None(string? s) => string.IsNullOrEmpty(s) ? null : s;
    private static DateTime? Since(int? days) => days is { } n ? DateTime.UtcNow.AddDays(-Math.Clamp(n, 1, 3650)) : null;

    public static void MapAlerts(this RouteGroupBuilder g)
    {
        g.MapGet("/alerts", async (HttpContext http, IPanelStore store, string? status, int? days, string? domain, string? severity, string? rule, int? offset, CancellationToken ct) =>
        {
            var en = http.En(); return Results.Ok((await store.AlertsAsync(Doms(http, domain), None(status), Since(days), 500, ct, None(severity), None(rule), Math.Clamp(offset ?? 0, 0, 1_000_000))).Select(a => a.In(en)));
        });
        g.MapGet("/alerts/counts", async (HttpContext http, IPanelStore store, string? status, int? days, string? domain, CancellationToken ct) => Results.Ok(await store.AlertCountsAsync(Doms(http, domain), None(status), Since(days), ct)));
        // nazwy reguł własnych do filtrów na liście alertów
        g.MapGet("/rule-names", async (IPanelStore store, CancellationToken ct) => (await CustomRules.AllAsync(store, ct)).ToDictionary(r => r.Id, r => r.Name));
        g.MapGet("/alerts/{id}", async (string id, HttpContext http, IPanelStore store, CancellationToken ct) =>
            await store.AlertAsync(id, ct) is { } a && http.Access().Can(a.Domain, 1) ? Results.Ok(new { Alert = a.In(http.En()), Rule = AlertRules.All.FirstOrDefault(r => r.Id == a.Rule)?.View(http.En()) ?? (CustomRules.IsCustom(a.Rule) ? (await CustomRules.AllAsync(store, ct)).FirstOrDefault(r => r.Id == a.Rule) is { } c ? new { c.Id, c.Severity, Title = c.Name, c.Description, ThresholdLabel = (string?)null, DefaultThreshold = 0, DefaultMinutes = 0 } : null : null), Notes = await store.AlertNotesAsync(id, ct), CanHandle = http.Access().Can(a.Domain, 3) }) : Results.NotFound());
        g.MapPost("/alerts/{id}", async (string id, AlertUpdate u, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var me = http.Access();
            if (await store.AlertAsync(id, ct) is not { } a || !me.Can(a.Domain, 1)) return Results.NotFound();
            if (!me.Can(a.Domain, 3)) return Results.StatusCode(403);
            if (u.Status is not ("open" or "in_progress" or "closed" or "false_positive") || (u.Note?.Length ?? 0) > 2000 || u.Seen is not { Status: not null } seen) return Results.BadRequest();
            var done = Unchanged(a, seen, u.Status) ? await store.UpdateAlertsAsync([Change(a, u.Status)], u.Status, me.Name, u.Note?.Trim() ?? "", DateTime.UtcNow, _ => new(me.Sid, me.Name, http.Ip(), "alert_update", $"{a.Title}: {u.Status}"), ct) : [];
            return done.Count > 0 ? Results.NoContent() : http.Error(409, new("Alert zmienił się, odkąd go otwarto: doszły zdarzenia albo ktoś zmienił status. Nic nie zapisano. Poniżej jest aktualny stan.", "The alert changed since you opened it: new events arrived or someone changed its status. Nothing was saved. The current state is shown below."));
        });
        g.MapPost("/alerts/bulk", async (BulkAlertUpdate u, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            if (u.Status is not ("in_progress" or "closed" or "false_positive") || (u.Note?.Length ?? 0) > 2000 || u.Alerts is not { Length: > 0 and <= 500 } || u.Alerts.Any(a => a?.Id is null || a.Status is null)) return Results.BadRequest();
            var n = await BulkAsync(u, http.Access(), http.Ip(), store, ct); return Results.Ok(new { Changed = n, Skipped = u.Alerts.Length - n });
        });
    }

    /// <summary>Wzięcie alertu i notatka niczego nie ukrywają, więc nowe zdarzenia im nie przeszkadzają. Alerty o stanie mają czas przesuwany zegarem.</summary>
    private static AlertChange Change(Alert a, string to) => new(a, to is "closed" or "false_positive" && !AlertRules.States.Contains(a.Rule));
    internal static bool Unchanged(Alert a, SeenAlert seen, string to) => a.Status == seen.Status && (!Change(a, to).SameEvents || a.LastEvent == seen.LastEvent.ToUniversalTime() && a.EventCount == seen.EventCount);
    /// <summary>Jedna zmiana dla wielu zaznaczonych alertów. Zwraca liczbę zmienionych; reszta zmieniła się od odczytu listy albo brak do niej prawa.</summary>
    public static async Task<int> BulkAsync(BulkAlertUpdate u, UserAccess me, string? ip, IPanelStore store, CancellationToken ct)
    {
        var seen = u.Alerts.DistinctBy(a => a.Id).ToDictionary(a => a.Id);
        // zamknięcie alertu, do którego doszły nowe zdarzenia, ukryłoby coś, czego nikt nie widział
        var ok = (await store.AlertsByIdAsync(seen.Keys, ct)).Where(a => me.Can(a.Domain, 3) && a.Status != u.Status && Unchanged(a, seen[a.Id], u.Status)).Select(a => Change(a, u.Status)).ToList();
        return (await store.UpdateAlertsAsync(ok, u.Status, me.Name, u.Note?.Trim() ?? "", DateTime.UtcNow, done => new(me.Sid, me.Name, ip, "alert_bulk", $"{u.Status}: {done.Count} ({string.Join(", ", done.GroupBy(a => a.Rule).OrderByDescending(x => x.Count()).ThenBy(x => x.Key).Select(x => $"{x.Key} {x.Count()}"))})"), ct)).Count;
    }

    public static void MapSearches(this RouteGroupBuilder g)
    {
        g.MapGet("/searches", async (HttpContext http, IPanelStore store, CancellationToken ct) => (await store.SavedSearchesAsync(http.Access().Sid, ct)).Select(s => new { s.Id, s.Name, s.Query, s.Shared, Mine = s.OwnerSid == http.Access().Sid }));
        g.MapPost("/searches", async (SearchInput i, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(i.Name) || i.Name.Length > 100 || i.Query is null || i.Query.Length > 4000) return Results.BadRequest();
            var s = new SavedSearch { Id = Guid.NewGuid().ToString("N"), OwnerSid = http.Access().Sid, Name = i.Name.Trim(), Query = i.Query, Shared = i.Shared, CreatedAt = DateTime.UtcNow };
            await store.AddSavedSearchAsync(s, ct); return Results.Ok(new { s.Id });
        });
        g.MapDelete("/searches/{id}", async (string id, HttpContext http, IPanelStore store, CancellationToken ct) => await store.DeleteSavedSearchAsync(id, http.Access().Sid, ct) ? Results.NoContent() : Results.NotFound());
    }

    private static readonly Txt Changed = new("Reguły zmieniły się w międzyczasie. Nic nie zapisano. Odśwież stronę i spróbuj ponownie.", "The rules changed in the meantime. Nothing was saved. Refresh the page and try again.");
    private static SettingChange RuleChange(IReadOnlyList<Setting> all, string id, string value, string by, DateTime now) => new(new(CustomRules.Prefix + id, value, by, now), all.FirstOrDefault(s => s.Key == CustomRules.Prefix + id));
    private static string SaveText(CustomRule r) => $"{r.Name}: {(r.Enabled ? "włączona" : "WYŁĄCZONA")}, {r.Severity}";

    public static void MapAdmin(this RouteGroupBuilder root)
    {
        // stan zbierania widzi każdy; reszta tylko dla administratora
        root.MapGet("/health", async (HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var mine = http.Access().Domains(1);
            return Results.Ok(new { Agents = await store.AgentsAsync(ct), Sources = (await store.SourcesAsync(ct)).Where(s => mine.Contains(s.Computer[(s.Computer.IndexOf('.') + 1)..], StringComparer.OrdinalIgnoreCase)), Domains = (await store.DomainsAsync(ct)).Where(d => mine.Contains(d.Domain)) });
        });

        var g = root.MapGroup("/admin").AddEndpointFilter(async (c, next) => c.HttpContext.Access().IsAdmin ? await next(c) : Results.StatusCode(403));

        // grupa administratorów ma pełne prawa z konfiguracji, nie z przydziału; panel pokazuje ją jako stały wiersz
        g.MapGet("/assignments", async (IPanelStore store, AccessOptions o, CancellationToken ct) => new { Items = await store.AssignmentsAsync(ct), o.AdminGroup, o.UserGroup });
        g.MapGet("/groups", async (string q, IPanelStore store, AccessOptions o, CancellationToken ct) => (await store.DirectoryAsync(new() { Domains = [o.Domain], Types = [DirectoryTypes.Group], Text = q, Limit = 20 }, ct)).Select(x => new { x.Sid, Name = x.SamName ?? x.Name, x.Dn }));
        g.MapPost("/assignments", async (AssignmentInput i, HttpContext http, IPanelStore store, AccessService access, MonitoredDomains domains, AccessOptions o, CancellationToken ct) =>
        {
            var me = http.Access(); var all = await domains.AllAsync(ct);
            var grp = (await store.DirectoryBySidAsync([i.GroupSid ?? ""], ct)).FirstOrDefault(x => x.Type == DirectoryTypes.Group && x.Domain.Equals(o.Domain, StringComparison.OrdinalIgnoreCase) && x.DeletedAt is null);
            if (grp is null) return http.Error(400, new("Nie ma takiej grupy w domenie logowania.", "There is no such group in the sign-in domain."));
            if (Roles.Level(i.Role ?? "") == 0) return http.Error(400, new("Nieznana rola.", "Unknown role."));
            var d = i.Domains is null or { Length: 0 } || i.Role == Roles.Admin ? "*" : string.Join(',', i.Domains.Intersect(all, StringComparer.OrdinalIgnoreCase).Order());
            if (d.Length == 0) return http.Error(400, new("Wybierz domeny.", "Select domains."));
            var a = new RoleAssignment { Id = Guid.NewGuid().ToString("N"), GroupSid = grp.Sid!, GroupName = grp.SamName ?? grp.Name, Role = i.Role!, Domains = d, CreatedBy = me.Name, CreatedAt = DateTime.UtcNow };
            await store.AddAssignmentAsync(a, ct); await store.AuditAsync(me.Sid, me.Name, http.Ip(), "assignment_add", $"{a.GroupName}: {a.Role} na {a.Domains}", ct); access.Invalidate();
            return Results.Ok(a);
        });
        g.MapDelete("/assignments/{id}", async (string id, HttpContext http, IPanelStore store, AccessService access, CancellationToken ct) =>
        {
            var a = (await store.AssignmentsAsync(ct)).FirstOrDefault(x => x.Id == id); if (a is null) return Results.NotFound();
            await store.DeleteAssignmentAsync(id, ct); access.Invalidate(); var me = http.Access();
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), "assignment_delete", $"{a.GroupName}: {a.Role} na {a.Domains}", ct); return Results.NoContent();
        });

        g.MapGet("/rules", async (HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var all = await store.SettingsAsync(ct); var s = all.ToDictionary(x => x.Key, x => x.Value); var en = http.En();
            var custom = CustomRules.Parse(all); var names = new Dictionary<string, object>();
            foreach (var chunk in custom.SelectMany(CustomRules.Sids).Distinct().Chunk(500))
                foreach (var o in await store.DirectoryBySidAsync(chunk, ct)) if (o.Sid is not null && (o.DeletedAt is null || !names.ContainsKey(o.Sid))) names[o.Sid] = new { Name = o.SamName ?? o.Name, o.Dn, o.Domain, o.Type };
            return new
            {
                Builtin = AlertRules.All.Select(r => { var c = AlertEngine.Config(r, s); var (m, t, notes) = BuiltinRules.Describe(r.Id, c); return new { Rule = r.View(en), Config = c, Match = m, Threshold = t, Notes = notes.Select(x => x.For(en)) }; }),
                Custom = custom, Directory = (await store.DomainsAsync(ct)).Count > 0, Names = names,
            };
        });
        g.MapPost("/rules/custom", async (CustomRule r, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            if ((CustomRules.Validate(r) ?? RuleFile.TooLarge(r)) is { } err) return http.Error(400, err);
            var me = http.Access(); var all = await store.SettingsAsync(ct); var existing = CustomRules.Parse(all); var now = DateTime.UtcNow;
            if (r.Id.Length > 0)
            {
                if (existing.FirstOrDefault(x => x.Id == r.Id) is not { } was) return Results.NotFound();
                if (was.UpdatedAt?.ToUniversalTime() != r.UpdatedAt?.ToUniversalTime()) return http.Error(409, Changed);
            }
            if (RuleFile.TooMany([.. existing.Where(x => x.Id != r.Id), r]) is { } many) return http.Error(400, many);
            r = r with { Id = r.Id.Length > 0 ? r.Id : RuleFile.NewId(), Name = r.Name.Trim(), Description = r.Description.Trim(), UpdatedBy = me.Name, UpdatedAt = now };
            return await store.SetSettingsAsync([RuleChange(all, r.Id, JsonSerializer.Serialize(r, Json.Options), me.Name, now)], [new(me.Sid, me.Name, http.Ip(), "rule_custom_save", SaveText(r))], ct) ? Results.Ok(r) : http.Error(409, Changed);
        });
        g.MapDelete("/rules/custom/{id}", async (string id, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var all = await store.SettingsAsync(ct); if (CustomRules.Parse(all).FirstOrDefault(x => x.Id == id) is not { } r) return Results.NotFound();
            // ustawienia nie mają usuwania; pusta wartość oznacza usuniętą regułę
            var me = http.Access(); return await store.SetSettingsAsync([RuleChange(all, id, "null", me.Name, DateTime.UtcNow)], [new(me.Sid, me.Name, http.Ip(), "rule_custom_delete", r.Name)], ct) ? Results.NoContent() : http.Error(409, Changed);
        });
        g.MapGet("/rules/export", async (string? id, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var l = (await CustomRules.AllAsync(store, ct)).Where(r => id is null || r.Id == id).ToList(); if (l.Count == 0) return Results.NotFound();
            var me = http.Access(); await store.AuditAsync(me.Sid, me.Name, http.Ip(), "rule_export", string.Join(", ", l.Select(r => r.Name)).Clip(2000), ct);
            var now = DateTime.UtcNow; var v = typeof(RuleFile).Assembly.GetName().Version!.ToString(3);
            return id is null ? Results.File(RuleFile.WriteZip(l, now, v), "application/zip", $"admonitoring-reguly-{now:yyyyMMdd-HHmmss}.zip") : Results.File(RuleFile.Write(l, now, v), "application/json", RuleFile.FileName(l[0]) + ".json");
        });
        // bez tokenu tylko pokazuje, co się stanie; zapis wymaga tokenu z podglądu tego samego pliku, opcji i stanu reguł
        g.MapPost("/rules/import", async (RuleImport i, HttpContext http, IPanelStore store, MonitoredDomains domains, CancellationToken ct) =>
        {
            if (!RuleFile.Modes.Contains(i.Mode) || i.Files is not { Length: > 0 and <= RuleFile.MaxRules } || i.Files.Any(f => f?.Name is null || f.Data is null)) return Results.BadRequest();
            var (unread, files) = RuleFile.Open(i.Files); if (unread is not null) return http.Error(400, unread.Value);
            var all = await store.SettingsAsync(ct); var existing = CustomRules.Parse(all); var token = RuleFile.Token(all, files, i.Mode, i.Disabled);
            if (i.Token is not null && i.Token != token) return http.Error(409, RuleFile.Outdated);
            var (err, items) = RuleFile.Plan(files, existing, i.Mode, i.Disabled, await domains.AllAsync(ct), http.En()); if (err is not null) return http.Error(400, err.Value);
            var me = http.Access(); var save = items.Where(x => x.Action != "skip").ToList();
            if (RuleFile.TooMany([.. existing.Where(x => !save.Any(y => y.Rule!.Id == x.Id)), .. save.Select(x => x.Rule!)]) is { } many) return http.Error(400, many);
            if (i.Token is not null && save.Count > 0)
            {
                var now = DateTime.UtcNow; int N(string a) => save.Count(x => x.Action == a);
                var old = all.ToDictionary(x => x.Key);
                var ok = await store.SetSettingsAsync([.. save.Select(x => new SettingChange(new(CustomRules.Prefix + x.Rule!.Id, JsonSerializer.Serialize(x.Rule with { UpdatedBy = me.Name, UpdatedAt = now }, Json.Options), me.Name, now), old.GetValueOrDefault(CustomRules.Prefix + x.Rule.Id)))],
                    [new(me.Sid, me.Name, http.Ip(), "rule_import", $"dodane: {N("add") + N("copy")}, zastąpione: {N("replace")}, pominięte: {items.Count - save.Count}"),
                     .. save.Select(x => new AuditEntry(me.Sid, me.Name, http.Ip(), "rule_custom_save", SaveText(x.Rule!)))], ct);
                if (!ok) return http.Error(409, RuleFile.Outdated);
            }
            // obcy SID nie wywoła alertu; sprawdzamy tylko, gdy jest z czym porównać
            var sids = items.Where(x => x.Rule is not null).SelectMany(x => RuleFile.DomainSids(x.Rule!)).Distinct().ToList(); var known = new HashSet<string>(); var directory = (await store.DomainsAsync(ct)).Count > 0;
            if (directory) foreach (var chunk in sids.Chunk(500)) known.UnionWith((await store.DirectoryBySidAsync(chunk, ct)).Select(o => o.Sid).OfType<string>());
            return Results.Ok(new { Token = token, Items = items.Select(x => new { x.File, x.Name, x.State, x.Action, x.Rule, x.Existing, x.Error, Warnings = !directory || x.Rule is null ? x.Warnings : [.. x.Warnings, .. RuleFile.DomainSids(x.Rule).Where(s => !known.Contains(s)).Select(s => new Txt($"SID {s} nie jest znany w katalogu AD tego serwera.", $"SID {s} is not known in this server's AD directory.").For(http.En()))] }) });
        }).WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(72 * 1024 * 1024));
        // ile alertów dałaby reguła w ostatnich dniach (z bieżącym katalogiem)
        g.MapPost("/rules/custom/preview", async (CustomRule r, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            if (CustomRules.Validate(r) is { } err) return http.Error(400, err);
            var now = DateTime.UtcNow; var m = r.Match; var doms = http.Access().Domains(1);
            var q = new EventQuery { Domains = r.Domains.Length > 0 ? [.. doms.Intersect(r.Domains, StringComparer.OrdinalIgnoreCase)] : doms, EventIds = m.EventIds, Actions = m.Actions, Categories = m.Categories, Success = m.Success, From = now.AddDays(-7), To = now, ActorSid = CustomRules.OnlyActorSid(r) };
            var rows = await store.EventsAsync(q, null, 5000, false, ct);
            var domains = await store.DomainsAsync(ct);
            var dcs = m.OnDomainControllers ? await DomainControllers.NamesAsync(store, domains, ct) : [];
            var ctx = await RuleContext.BuildAsync(store, [r], rows, dcs, ct);
            // dane eventu (pola data.*) są tylko w pełnym evencie; dla podglądu doczytujemy je, póki jest ich niewiele
            var data = new Dictionary<long, string>();
            if (CustomRules.UsesData(r)) foreach (var e in rows.Take(500)) if (await store.EventAsync(e.Id, e.Time, doms, ct) is { } f) data[e.Id] = f.Data;
            var hits = rows.Where(e => (!CustomRules.UsesData(r) || data.ContainsKey(e.Id)) && RuleMatcher.Matches(r, e, data.GetValueOrDefault(e.Id, "{}"), ctx)).OrderBy(e => e.Time).ToList();
            var alerts = r.Threshold is not { } t ? hits.Count : hits.GroupBy(e => RuleMatcher.Key(e, t.GroupBy, ctx)).Sum(g => AlertEngine.Split([.. g], t, x => t.Distinct is null ? x.Count : x.Select(e => RuleMatcher.Key(e, t.Distinct, ctx)).Distinct().Count()).Count());
            // eventy są od najnowszych; przy niepełnym podglądzie Since mówi, jak daleko wstecz sięgnął
            var used = CustomRules.UsesData(r) ? Math.Min(rows.Count, 500) : rows.Count; var truncated = rows.Count == 5000 || used < rows.Count;
            return Results.Ok(new
            {
                Scanned = used, Truncated = truncated, Since = truncated ? rows[used - 1].Time : now.AddDays(-7), Matched = hits.Count, Alerts = alerts,
                NeedsDirectory = CustomRules.NeedsDirectory(r) && domains.Count == 0,
                Sample = hits.TakeLast(8).Reverse().Select(e => new { e.Id, e.Time, e.EventId, e.Action, e.Computer, Actor = RuleMatcher.Label(e, "actor"), Target = RuleMatcher.Label(e, "target"), Member = e.MemberName is null ? null : RuleMatcher.Label(e, "member") }),
            });
        });
        // grupy i OU ze wszystkich domen, do warunków reguł
        g.MapGet("/rules/objects", async (string type, string q, IPanelStore store, CancellationToken ct) =>
        {
            var types = type.Split(',');
            if (types.Any(t => t is not (DirectoryTypes.Group or DirectoryTypes.Ou or DirectoryTypes.User or DirectoryTypes.Computer or DirectoryTypes.ServiceAccount)) || q.Trim().Length < 2) return Results.BadRequest();
            var domains = (await store.DomainsAsync(ct)).Select(d => d.Domain).ToList();
            return Results.Ok((await store.DirectoryAsync(new() { Domains = domains, Types = types, Text = q.Trim(), Limit = 30 }, ct)).Select(x => new { x.Sid, Name = x.SamName ?? x.Name, x.Dn, x.Domain, x.Type }));
        });
        g.MapPut("/rules/{id}", async (string id, RuleConfig c, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            if (AlertRules.All.FirstOrDefault(r => r.Id == id) is not { } r) return Results.NotFound();
            if (r.DefaultThreshold > 0 && c.Threshold is < 1 or > CustomRules.MaxThreshold || r.DefaultMinutes > 0 && c.Minutes is < 1 or > 1440) return http.Error(400, new("Próg lub okno poza zakresem.", "Threshold or window out of range."));
            var me = http.Access(); await store.SetSettingAsync(new("rule." + id, JsonSerializer.Serialize(c, Json.Options), me.Name, DateTime.UtcNow), ct);
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), "rule_change", $"{r.Title.Pl}: {(c.Enabled ? "włączona" : "WYŁĄCZONA")}, próg {c.Threshold}, okno {c.Minutes}", ct); return Results.NoContent();
        });
        g.MapDirectoryConfig(); g.MapNotify();
        g.MapGet("/audit", async (long? before, HttpContext http, IPanelStore store, CancellationToken ct) => { var l = await store.PanelAuditAsync(before, 200, ct); return http.En() ? l.Select(x => x with { Details = AuditText.En(x.Action, x.Details) }).ToList() : l; });

        // tylko podgląd: politykę zmienia i dane usuwa polecenie „purge” na serwerze
        g.MapGet("/retention", async (IPanelStore store, FileFeature f, ILogger<FileFeature> logger, CancellationToken ct) =>
        {
            var l = await store.MaintenanceLogAsync(ct); var arc = await store.ArchiveLogAsync(ct);
            // awaria bazy plików nie może zasłonić stanu głównej
            object? files = null;
            if (f.Store is not null) try { var m = await f.Store.MaintenanceLogAsync(ct); files = new { Policy = await f.Store.PolicyAsync(ct), Log = m.Reverse().Take(100), LogIntact = LogChain.IsIntact(m) }; } catch (System.Data.Common.DbException ex) { logger.LogWarning("Baza plików niedostępna: {Error}", ex.GetBaseException().Message); }
            return Results.Ok(new { Files = files, Policy = await store.PolicyAsync(ct), Oldest = await store.OldestEventAsync(ct), Log = l.Reverse().Take(200), LogIntact = LogChain.IsIntact(l) && LogChain.IsIntact(arc), ArchiveLog = arc.Reverse().Take(100) });
        });
    }
}
