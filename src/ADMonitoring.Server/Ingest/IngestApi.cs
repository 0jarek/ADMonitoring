using ADMonitoring.Core;

namespace ADMonitoring.Server;

public static class IngestApi
{
    public static void MapIngest(this WebApplication app, IngestOptions o)
    {
        var g = app.MapGroup("/api/ingest").AddEndpointFilter(async (c, next) =>
            // agent może przedstawiać się tylko nazwą ze swojego certyfikatu
            c.HttpContext.Connection.ClientCertificate is { } cert && c.Arguments.Select(AgentOf).FirstOrDefault(a => a is not null) is { } agent
                && string.Equals(Certificates.AgentName(cert, o), agent, StringComparison.OrdinalIgnoreCase)
                ? await next(c) : Results.StatusCode(StatusCodes.Status403Forbidden));

        g.MapPost("/batch", async (EventBatch batch, IIngestStore store, Enricher enricher, ILogger<EventBatch> log, CancellationToken ct) =>
        {
            var r = await store.InsertAsync([.. batch.Events.Select(enricher.Enrich)], ct);
            log.LogInformation("{Agent}: {Inserted} nowych, {Duplicates} powtórzonych", batch.Agent, r.Inserted, r.Duplicates);
            return Results.Ok(r);
        });
        // certyfikat bierzemy z połączenia, nie od agenta: panel szyfruje nim hasło do katalogu
        g.MapPost("/status", async (AgentStatus s, HttpContext http, IIngestStore store, CancellationToken ct) => { await store.SaveStatusAsync(s with { Certificate = Convert.ToBase64String(http.Connection.ClientCertificate!.RawData) }, ct); return Results.NoContent(); });
        // pliki: osobna baza i jedna paczka naraz, żeby ich zaległości nie zajmowały dysku i procesora potrzebnych zdarzeniom AD; reszta czeka u agenta
        g.MapPost("/files/batch", async (FileBatch batch, HttpContext http, IServiceProvider s, ILogger<FileBatch> log, CancellationToken ct) =>
        {
            if (s.GetService<IFileIngestStore>() is not { } files || !await FilesReady(files, ct)) { http.Response.Headers.RetryAfter = "30"; return Results.StatusCode(503); }
            await OneFileBatch.WaitAsync(ct);
            try { var r = await files.InsertAsync(batch.Events, ct); log.LogInformation("{Agent}: pliki, {Inserted} nowych, {Duplicates} powtórzonych", batch.Agent, r.Inserted, r.Duplicates); return Results.Ok(r); }
            finally { OneFileBatch.Release(); }
        });
        g.MapPost("/files/status", async (AgentStatus x, IServiceProvider s, CancellationToken ct) =>
        {
            if (s.GetService<IFileIngestStore>() is not { } files || !await FilesReady(files, ct)) return Results.StatusCode(503);
            await files.SaveStatusAsync(x, ct); return Results.NoContent();
        });
        g.MapPost("/config", async (AgentConfigRequest r, IIngestStore store, CancellationToken ct) => await store.DirectoryConfigAsync(ct) is { } json ? Results.Content(json, "application/json") : Results.NoContent());
        g.MapPost("/directory", async (DirectoryChunk k, IIngestStore store, CancellationToken ct) => { await store.SaveDirectoryAsync(k, ct); return Results.NoContent(); });
        g.MapPost("/directory/complete", async (DirectoryComplete d, IIngestStore store, Enricher enricher, ILogger<DirectoryComplete> log, CancellationToken ct) =>
        {
            if (!await store.CompleteDirectoryAsync(d, ct)) { log.LogWarning("{Domain}: niepełna migawka katalogu, pominięta", d.Domain); return Results.Conflict(); }
            log.LogInformation("{Domain}: katalog zsynchronizowany, {Count} obiektów", d.Domain, d.ObjectCount);
            await enricher.ReloadAsync(ct);
            return Results.NoContent();
        });
    }

    private static readonly SemaphoreSlim OneFileBatch = new(1);
    private static volatile bool _filesReady;
    private static async Task<bool> FilesReady(IFileIngestStore s, CancellationToken ct) => _filesReady || (_filesReady = await s.IsReadyAsync(ct));
    private static string? AgentOf(object? a) => a switch { EventBatch b => b.Agent, FileBatch f => f.Agent, AgentStatus s => s.Agent, DirectoryChunk k => k.Agent, DirectoryComplete d => d.Agent, AgentConfigRequest r => r.Agent, _ => null };
}
