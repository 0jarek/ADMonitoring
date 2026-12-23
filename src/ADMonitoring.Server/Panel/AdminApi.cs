using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

public sealed record AlertUpdate(string Status, string? AssignedTo, string? Note);
public sealed record AssignmentInput(string GroupSid, string Role, string[]? Domains);
public sealed record RequestInput(string Kind, int? ArchiveAfterMonths, int? DeleteAfterMonths, string? Before, string Reason);
public sealed record DecisionInput(bool Approve);
public sealed record SearchInput(string Name, string Query, bool Shared);

public static class AdminApi
{
    /// <summary>Alert w języku panelu; starsze alerty mają tylko polski tekst.</summary>
    private static Alert In(this Alert a, bool en) => !en ? a : a.TitleEn is not null ? a with { Title = a.TitleEn, Details = a.DetailsEn ?? a.Details } : a with { Title = LegacyAlerts.Title(a.Title), Details = LegacyAlerts.Details(a.Details) };

    public static void MapAlerts(this RouteGroupBuilder g)
    {
        g.MapGet("/alerts", async (HttpContext http, IPanelStore store, string? status, int? days, string? domain, CancellationToken ct) =>
        {
            var mine = http.Access().Domains(1); IReadOnlyCollection<string> d = string.IsNullOrEmpty(domain) ? mine : [.. mine.Intersect(domain.Split(','), StringComparer.OrdinalIgnoreCase)];
            var en = http.En(); return Results.Ok((await store.AlertsAsync(d, string.IsNullOrEmpty(status) ? null : status, days is { } n ? DateTime.UtcNow.AddDays(-Math.Clamp(n, 1, 3650)) : null, 500, ct)).Select(a => a.In(en)));
        });
        // nazwy reguł własnych do filtrów na liście alertów
        g.MapGet("/rule-names", async (IPanelStore store, CancellationToken ct) => (await CustomRules.AllAsync(store, ct)).ToDictionary(r => r.Id, r => r.Name));
        g.MapGet("/alerts/{id}", async (string id, HttpContext http, IPanelStore store, CancellationToken ct) =>
            await store.AlertAsync(id, ct) is { } a && http.Access().Can(a.Domain, 1) ? Results.Ok(new { Alert = a.In(http.En()), Rule = AlertRules.All.FirstOrDefault(r => r.Id == a.Rule)?.View(http.En()) ?? (CustomRules.IsCustom(a.Rule) ? (await CustomRules.AllAsync(store, ct)).FirstOrDefault(r => r.Id == a.Rule) is { } c ? new { c.Id, c.Severity, Title = c.Name, c.Description, ThresholdLabel = (string?)null, DefaultThreshold = 0, DefaultMinutes = 0 } : null : null), Notes = await store.AlertNotesAsync(id, ct), CanHandle = http.Access().Can(a.Domain, 3) }) : Results.NotFound());
        g.MapPost("/alerts/{id}", async (string id, AlertUpdate u, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var me = http.Access();
            if (await store.AlertAsync(id, ct) is not { } a || !me.Can(a.Domain, 1)) return Results.NotFound();
            if (!me.Can(a.Domain, 3)) return Results.StatusCode(403);
            if (u.Status is not ("open" or "in_progress" or "closed" or "false_positive") || (u.Note?.Length ?? 0) > 2000) return Results.BadRequest();
            // „Zajmę się tym” (przejście do W toku) przypisuje alert klikającemu; kolejne notatki nie zmieniają przypisania
            var who = u.Status == "open" ? null : u.Status == "in_progress" && a.Status != "in_progress" ? me.Name : u.AssignedTo ?? a.AssignedTo ?? me.Name;
            await store.UpdateAlertAsync(id, u.Status, who, new() { Id = Guid.NewGuid().ToString("N"), AlertId = id, Author = me.Name, Status = u.Status, Note = u.Note?.Trim() ?? "", CreatedAt = DateTime.UtcNow }, ct);
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), "alert_update", $"{a.Title}: {u.Status}", ct);
            return Results.NoContent();
        });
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
            if (CustomRules.Validate(r) is { } err) return http.Error(400, err);
            var me = http.Access(); var existing = await CustomRules.AllAsync(store, ct);
            if (r.Id.Length > 0 && !existing.Any(x => x.Id == r.Id)) return Results.NotFound();
            r = r with { Id = r.Id.Length > 0 ? r.Id : "c-" + Guid.NewGuid().ToString("N")[..10], Name = r.Name.Trim(), Description = r.Description.Trim(), UpdatedBy = me.Name, UpdatedAt = DateTime.UtcNow };
            await store.SetSettingAsync(new(CustomRules.Prefix + r.Id, JsonSerializer.Serialize(r, Json.Options), me.Name, DateTime.UtcNow), ct);
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), "rule_custom_save", $"{r.Name}: {(r.Enabled ? "włączona" : "WYŁĄCZONA")}, {r.Severity}", ct);
            return Results.Ok(r);
        });
        g.MapDelete("/rules/custom/{id}", async (string id, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            if ((await CustomRules.AllAsync(store, ct)).FirstOrDefault(x => x.Id == id) is not { } r) return Results.NotFound();
            // ustawienia nie mają usuwania; pusta wartość oznacza usuniętą regułę
            var me = http.Access(); await store.SetSettingAsync(new(CustomRules.Prefix + id, "null", me.Name, DateTime.UtcNow), ct);
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), "rule_custom_delete", r.Name, ct); return Results.NoContent();
        });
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
        g.MapDirectoryConfig();
        g.MapGet("/audit", async (long? before, HttpContext http, IPanelStore store, CancellationToken ct) => { var l = await store.PanelAuditAsync(before, 200, ct); return http.En() ? l.Select(x => x with { Details = AuditText.En(x.Action, x.Details) }).ToList() : l; });

        g.MapGet("/retention", async (HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var l = await store.MaintenanceLogAsync(ct); var me = http.Access();
            return Results.Ok(new { Policy = await store.PolicyAsync(ct), FourEyes = await store.FourEyesAsync(ct), Requests = await store.RequestsAsync(ct), Log = l.Reverse().Take(200), LogIntact = LogChain.IsIntact(l), CanRequest = me.IsRootAdmin, MySid = me.Sid });
        });
        // panel tylko składa wniosek; wykonuje go osobna usługa na osobnym koncie
        g.MapPost("/requests", async (RequestInput i, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var me = http.Access(); if (!me.IsRootAdmin) return Results.StatusCode(403);
            string p;
            try
            {
                if (i.Kind == "change_retention") p = JsonSerializer.Serialize(MaintenanceRunner.Validate(new(i.ArchiveAfterMonths, i.DeleteAfterMonths)), new JsonSerializerOptions(JsonSerializerDefaults.Web));
                else if (i.Kind == "purge" && DateOnly.TryParseExact(i.Before + "-01", "yyyy-MM-dd", out var b) && b <= DateOnly.FromDateTime(DateTime.UtcNow)) p = JsonSerializer.Serialize(new PurgeParameters(i.Before!), Json.Options);
                else return http.Error(400, new("Błędny wniosek.", "Invalid request."));
                await store.CreateRequestAsync(Guid.NewGuid().ToString("N"), i.Kind, p, i.Reason ?? "", me.Sid, me.Name, ct);
            }
            catch (InvalidOperationException ex) { return Results.BadRequest(new { error = http.Translate(ex.Message) }); }
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), "request_create", $"{i.Kind} {p}; powód: {i.Reason}", ct); return Results.NoContent();
        });
        g.MapPost("/requests/{id}", async (string id, DecisionInput d, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var me = http.Access(); if (!me.IsRootAdmin) return Results.StatusCode(403);
            try { await store.DecideRequestAsync(id, d.Approve, me.Sid, me.Name, ct); } catch (InvalidOperationException ex) { return Results.BadRequest(new { error = http.Translate(ex.Message) }); }
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), d.Approve ? "request_approve" : "request_reject", id, ct); return Results.NoContent();
        });
    }
}
