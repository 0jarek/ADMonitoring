using System.Globalization;
using System.Text;
using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

public static class FilesApi
{
    private static FileQuery Query(HttpContext http, int level = 1)
    {
        var q = http.Request.Query; string? S(string n) => q[n].FirstOrDefault() is { Length: > 0 } v ? v.Length > 1000 ? throw new BadHttpRequestException($"za długa wartość: {n}") : v : null;
        DateTime? D(string n) => S(n) is not { } v ? null : DateTime.TryParse(v, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : throw new BadHttpRequestException($"błędna data: {n}");
        string[] L(string n) => [.. q[n].SelectMany(v => v!.Split(',')).Where(v => v.Length > 0).Take(50)];
        var mine = http.Access().Domains(level); var dom = L("domain");
        return new()
        {
            From = D("from"), To = D("to"), Domains = dom.Length > 0 ? [.. mine.Intersect(dom, StringComparer.OrdinalIgnoreCase)] : mine, Actions = L("action"), Server = S("server"), Path = S("path"), Exact = S("exact"), Folder = S("folder"),
            Actor = S("actor"), ActorSid = S("actorSid"), Ip = S("ip"), ExcludeMachineActors = S("noMachines") == "true",
        };
    }

    public static void MapFiles(this RouteGroupBuilder root)
    {
        var g = root.MapGroup("/files").AddEndpointFilter(async (c, next) => c.HttpContext.RequestServices.GetRequiredService<FileFeature>().Store is null ? Results.NotFound() : await next(c));

        g.MapGet("", async (HttpContext http, FileFeature f, string? cursor, int? limit, CancellationToken ct) =>
        {
            var n = Math.Clamp(limit ?? 100, 1, 500); var rows = await f.Store!.FilesAsync(Query(http), EventsApi.ParseCursor(cursor), n, ct);
            // treść uprawnień jest potrzebna dopiero w szczegółach
            return Results.Ok(new { Rows = rows.Select(r => r.Detail?.Length > 200 ? r with { Detail = null } : r), Next = rows.Count == n ? $"{rows[^1].Time:O}|{rows[^1].Id}" : null });
        });
        g.MapGet("/{id:long}", async (long id, DateTime time, HttpContext http, FileFeature f, NameResolver names, CancellationToken ct) =>
        {
            if (await f.Store!.FileAsync(id, time, http.Access().Domains(1), ct) is not { } e) return Results.NotFound();
            var (old, cur) = FileAlertEngine.Descriptors(e.Detail); var dom = e.ActorSid?.StartsWith("S-1-5-21-", StringComparison.Ordinal) == true ? e.ActorSid[..e.ActorSid.LastIndexOf('-')] : null;
            var acl = e.Action is FileActions.Permissions or FileActions.Owner or FileActions.ShareChanged ? FileAcl.Diff(old, cur, dom, http.En()) : [];
            return Results.Ok(new { File = e, Acl = acl, AuditReduced = e.Action == FileActions.Audit && old is not null && cur is not null && FileAcl.AuditReduced(old, cur), Names = await names.ForSidsAsync(acl.Select(a => a.Trustee), ct) });
        });
        g.MapGet("/counts", async (HttpContext http, FileFeature f, bool? daily, CancellationToken ct) => await f.Store!.CountsAsync(Query(http), daily ?? false, ct));
        g.MapGet("/top", async (string by, int? limit, HttpContext http, FileFeature f, CancellationToken ct) => by is "actor" or "path" or "ip" ? Results.Ok(await f.Store!.TopAsync(Query(http), by, Math.Clamp(limit ?? 10, 1, 100), ct)) : Results.BadRequest());
        g.MapGet("/servers", async (HttpContext http, FileFeature f, CancellationToken ct) =>
        {
            var mine = http.Access().Domains(1);
            return Results.Ok(new { Servers = (await f.Store!.ServersAsync(ct)).Where(s => mine.Contains(s.Domain, StringComparer.OrdinalIgnoreCase)), Agents = await f.Store.StatusAsync(ct), Policy = await f.Store.PolicyAsync(ct) });
        });
        g.MapGet("/export", async (HttpContext http, FileFeature f, IPanelStore store, CancellationToken ct) =>
        {
            var a = http.Access(); var q = Query(http, 2); if (q.Domains.Count == 0) return Results.StatusCode(403);
            await store.AuditAsync(a.Sid, a.Name, http.Ip(), "export", "files" + (http.Request.QueryString.Value ?? ""), ct);
            return Results.Stream(async s =>
            {
                await using var w = new StreamWriter(s, new UTF8Encoding(true)); var en = http.En();
                await w.WriteLineAsync(en ? "Time (UTC);Last (UTC);Server;Action;Path;Target folder;Actor;Actor SID;IP address;Share;Program;Count" : "Czas (UTC);Ostatnio (UTC);Serwer;Działanie;Ścieżka;Folder docelowy;Wykonawca;SID wykonawcy;Adres IP;Udział;Program;Ile razy");
                Cursor? c = null;
                for (var total = 0; total < EventsApi.MaxExport;)
                {
                    var rows = await f.Store!.FilesAsync(q, c, 500, ct); if (rows.Count == 0) break;
                    foreach (var r in rows)
                        await w.WriteLineAsync(string.Join(';', new object?[] { T(r.Time), T(r.LastTime), r.Server, FileAlertEngine.Verb(r.Action).For(en), r.Path, r.Target, string.IsNullOrEmpty(r.ActorDomain) ? r.ActorName : $"{r.ActorDomain}\\{r.ActorName}", r.ActorSid, r.SourceIp, r.Share, r.Process, r.Count }.Select(EventsApi.Csv)));
                    total += rows.Count; c = new(rows[^1].Time, rows[^1].Id); if (rows.Count < 500) break;
                }
            }, "text/csv; charset=utf-8", $"admonitoring-pliki-{DateTime.UtcNow:yyyyMMdd-HHmmss}.csv");
        });

        // lista zdradza, które foldery są pod nadzorem i kogo reguła pomija, więc tylko dla administratora
        var w = g.MapGroup("/watch").AddEndpointFilter(async (c, next) => c.HttpContext.Access().IsAdmin ? await next(c) : Results.StatusCode(403));
        w.MapGet("", async (IPanelStore store, CancellationToken ct) => WatchedFolder.Parse((await store.SettingsAsync(ct)).FirstOrDefault(s => s.Key == WatchedFolder.Key)?.Value));
        w.MapPut("", async (WatchedFolder[] l, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            if (l.Any(x => x is null) || WatchedFolder.Validate(l) is not null) return http.Error(400, l.Any(x => x is null) ? new("Niepoprawny wpis.", "Invalid entry.") : WatchedFolder.Validate(l)!.Value);
            var me = http.Access(); l = [.. l.Select(x => x with { Id = x.Id is { Length: > 0 and <= 40 } ? x.Id : Guid.NewGuid().ToString("N")[..10], Path = x.Path.Trim().TrimEnd('\\') is { Length: 2 } drive ? drive + "\\" : x.Path.Trim().TrimEnd('\\'), Server = x.Server.Trim().ToLowerInvariant() })];
            await store.SetSettingAsync(new(WatchedFolder.Key, JsonSerializer.Serialize(l, Json.Options), me.Name, DateTime.UtcNow), ct);
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), "files_watch", string.Join("; ", l.Select(x => x.Path)).Clip(3000), ct);
            return Results.Ok(l);
        });
    }
    private static string T(DateTime t) => t.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture);
}
