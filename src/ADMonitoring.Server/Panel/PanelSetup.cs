using ADMonitoring.Core;

namespace ADMonitoring.Server;

public static class PanelSetup
{
    public static void UsePanelSecurity(this WebApplication app) => app.Use(async (c, next) =>
    {
        var h = c.Response.Headers;
        h.ContentSecurityPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
        h.XContentTypeOptions = "nosniff"; h["Referrer-Policy"] = "no-referrer"; h.XFrameOptions = "DENY"; h.StrictTransportSecurity = "max-age=31536000";
        if (c.Request.Path.StartsWithSegments("/api"))
        {
            h.CacheControl = "no-store";
            // oprócz SameSite=Strict: zmiany tylko z nagłówkiem, którego obca strona nie wyśle
            if (!HttpMethods.IsGet(c.Request.Method) && c.Request.Headers["X-ADMonitoring"] != "1") { c.Response.StatusCode = 400; return; }
        }
        try { await next(); }
        catch (Microsoft.AspNetCore.Authentication.AuthenticationFailureException ex) when (!c.Response.HasStarted)
        {
            // NTLM na tym serwerze jest wyłączony, a klient bez biletu Kerberos próbuje właśnie nim
            app.Logger.LogWarning("Odrzucone logowanie Windows z {Ip}: {Reason}", c.Ip(), ex.Message);
            c.Response.StatusCode = 403; await c.Response.WriteAsJsonAsync(new { error = new Txt("Logowanie Windows wymaga Kerberosa. Użyj formularza.", "Windows sign-in requires Kerberos. Use the form.").For(c.En()) });
        }
        catch (Exception ex) when (ex is System.DirectoryServices.Protocols.LdapException or System.Data.Common.DbException && !c.Response.HasStarted)
        {
            app.Logger.LogError(ex, "Żądanie {Path}: baza lub AD niedostępne.", c.Request.Path);
            c.Response.StatusCode = 503; await c.Response.WriteAsJsonAsync(new { error = (ex is System.Data.Common.DbException ? new Txt("Baza danych nie odpowiada.", "The database is not responding.") : new Txt("Kontroler domeny nie odpowiada, nie można sprawdzić uprawnień.", "The domain controller is not responding, permissions cannot be checked.")).For(c.En()) });
        }
    });

    public static void MapPanelApi(this WebApplication app)
    {
        var g = app.MapGroup("/api").RequireAuthorization();
        g.MapGet("/me", async (HttpContext http, IPanelStore store, MonitoredDomains domains, FileFeature files, CancellationToken ct) =>
        {
            var a = http.Access();
            return Results.Ok(new { a.Sid, a.Name, a.DisplayName, a.IsAdmin, a.IsRootAdmin, Files = files.Store is not null, Levels = a.Levels.Where(l => l.Value > 0).ToDictionary(), Version = typeof(PanelSetup).Assembly.GetName().Version?.ToString(3) });
        });
        g.MapEvents(); g.MapFiles(); g.MapDirectory(); g.MapPki(); g.MapAlerts(); g.MapSearches(); g.MapReports(); g.MapAdmin();
    }
}

public static class Seed
{
    /// <summary>Przy pierwszym starcie grupa wejścia dostaje rolę Viewer we wszystkich domenach. Administrator może to usunąć i już nie wróci.</summary>
    public static async Task DefaultsAsync(IPanelStore store, AdLookup ad, AccessOptions o, ILogger log)
    {
        if ((await store.SettingsAsync(default)).Any(s => s.Key == "seeded")) return;
        try
        {
            if (ad.GroupSid(o.UserGroup) is not { } sid) { log.LogWarning("Nie ma grupy {Group}.", o.UserGroup); return; }
            await store.AddAssignmentAsync(new() { Id = Guid.NewGuid().ToString("N"), GroupSid = sid, GroupName = o.UserGroup, Role = Roles.Viewer, Domains = "*", CreatedBy = "instalacja", CreatedAt = DateTime.UtcNow }, default);
            await store.SetSettingAsync(new("seeded", "1", "instalacja", DateTime.UtcNow), default);
        }
        catch (System.DirectoryServices.Protocols.LdapException ex) { log.LogWarning("Domena niedostępna: {Error}", ex.Message); }
    }
}
