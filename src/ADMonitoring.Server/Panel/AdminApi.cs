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
        g.MapGet("/alerts/{id}", async (string id, HttpContext http, IPanelStore store, CancellationToken ct) =>
            await store.AlertAsync(id, ct) is { } a && http.Access().Can(a.Domain, 1) ? Results.Ok(new { Alert = a.In(http.En()), Rule = AlertRules.All.FirstOrDefault(r => r.Id == a.Rule)?.View(http.En()), Notes = await store.AlertNotesAsync(id, ct), CanHandle = http.Access().Can(a.Domain, 3) }) : Results.NotFound());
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

        g.MapGet("/rules", async (HttpContext http, IPanelStore store, CancellationToken ct) => { var s = (await store.SettingsAsync(ct)).ToDictionary(x => x.Key, x => x.Value); var en = http.En(); return AlertRules.All.Select(r => new { Rule = r.View(en), Config = AlertEngine.Config(r, s) }); });
        g.MapPut("/rules/{id}", async (string id, RuleConfig c, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            if (AlertRules.All.FirstOrDefault(r => r.Id == id) is not { } r) return Results.NotFound();
            if (r.DefaultThreshold > 0 && c.Threshold is < 1 or > 100_000 || r.DefaultMinutes > 0 && c.Minutes is < 1 or > 1440) return http.Error(400, new("Próg lub okno poza zakresem.", "Threshold or window out of range."));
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
