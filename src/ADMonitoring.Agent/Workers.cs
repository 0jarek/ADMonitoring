using System.Text.Json;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Reflection;
using System.Security.Cryptography;
using ADMonitoring.Core;
using Microsoft.Extensions.Options;

namespace ADMonitoring.Agent;

public sealed class CollectWorker(Collector collector, IOptions<AgentOptions> o, ILogger<CollectWorker> log) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken ct) => Task.Factory.StartNew(() => Loop(ct), ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    private void Loop(CancellationToken ct)
    {
        log.LogInformation("Start od pozycji {Position}.", collector.State.Position);
        while (!ct.IsCancellationRequested)
        {
            var wait = TimeSpan.FromSeconds(o.Value.PollSeconds);
            try { if (collector.RunOnce(ct)) continue; }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                // np. restart usługi EventLog: pozycja jest zapisana, próbujemy ponownie
                log.LogError(ex, "Błąd odczytu dziennika, ponowienie za 15 s.");
                wait = TimeSpan.FromSeconds(15);
            }
            ct.WaitHandle.WaitOne(wait);
        }
        if (collector is Files.FileCollector f) f.Save();
    }
}

public sealed class SendWorker(Spool spool, Collector collector, HttpClient http, IOptions<AgentOptions> o, ILogger<SendWorker> log) : BackgroundService
{
    private static readonly string Version = Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;
    private bool _offline;

    // osobno: błąd statusu nie może zatrzymać wysyłania eventów, a długa paczka statusu
    protected override Task ExecuteAsync(CancellationToken ct) => Task.WhenAll(SendBatches(ct), SendStatuses(ct));

    private async Task SendStatuses(CancellationToken ct)
    {
        var failed = false;
        while (!ct.IsCancellationRequested)
        {
            try { await SendStatus(ct); if (failed) log.LogInformation("Status agenta znowu dociera do serwera."); failed = false; }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
            catch (Exception ex) { if (!failed) log.LogWarning("Nie udało się wysłać statusu agenta: {Error}", ex.GetBaseException().Message); failed = true; }
            try { await Task.Delay(TimeSpan.FromMinutes(1), ct); } catch (OperationCanceledException) { return; }
        }
    }

    private async Task SendBatches(CancellationToken ct)
    {
        var delay = TimeSpan.Zero;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (spool.Oldest() is { } f) await SendBatch(f, ct);
                else await Task.Delay(1000, ct);
                if (_offline) { _offline = false; log.LogInformation("Połączenie z serwerem wróciło, wysyłam kolejkę."); }
                delay = TimeSpan.Zero;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                if (!_offline) { _offline = true; log.LogWarning("Serwer niedostępny ({Error}). Eventy zostają w kolejce na dysku.", ex.GetBaseException().Message); }
                delay = TimeSpan.FromSeconds(Math.Clamp(delay.TotalSeconds * 2, 2, 60));
                try { await Task.Delay(delay, ct); } catch (OperationCanceledException) { break; }
            }
        }
    }

    private async Task SendBatch(string file, CancellationToken ct)
    {
        using var body = new ByteArrayContent(await File.ReadAllBytesAsync(file, ct));
        body.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        body.Headers.ContentEncoding.Add("gzip");
        using var r = await http.PostAsync(new Uri(o.Value.ServerUrl, o.Value.BatchPath), body, ct);
        if (r.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.RequestEntityTooLarge)
        {
            log.LogError("Serwer odrzucił paczkę {File}: {Status} {Body}. Plik jest w katalogu rejected.", Path.GetFileName(file), (int)r.StatusCode, await r.Content.ReadAsStringAsync(ct));
            spool.Reject(file);
            return;
        }
        r.EnsureSuccessStatusCode();
        Spool.Complete(file);
    }

    private DateTime? CertificateExpires() { try { return Net.MachineCertificate(string.IsNullOrEmpty(o.Value.CertificateName) ? Net.MachineName() : o.Value.CertificateName).NotAfter.ToUniversalTime(); } catch (Exception ex) when (ex is InvalidOperationException or CryptographicException) { return null; } }
    private static string? LogonCertificates() { try { return JsonSerializer.Serialize(Net.LogonCertificates(), Json.Options); } catch (CryptographicException) { return null; } }

    private async Task SendStatus(CancellationToken ct)
    {
        var s = collector.State; var (count, bytes) = spool.Size();
        using var r = await http.PostAsJsonAsync(new Uri(o.Value.ServerUrl, o.Value.StatusPath), new AgentStatus
        {
            Agent = Net.MachineName(), Version = Version, SentAt = DateTime.UtcNow, Position = s.Position, LastEventTime = s.LastEventTime,
            QueuedBatches = count, QueuedBytes = bytes, MissingEvents = s.Missing, RejectedEvents = s.Rejected + spool.RejectedEvents, CertificateExpires = CertificateExpires(), Certificates = LogonCertificates(),
        }, Json.Options, ct);
        r.EnsureSuccessStatusCode();
    }
}
