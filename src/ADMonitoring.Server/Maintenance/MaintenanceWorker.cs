using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

public sealed record PurgeParameters(string Before);

/// <summary>
/// Jedyny kod, który usuwa dane. Wykonuje wyłącznie: partycje, archiwizację i retencję według polityki oraz zatwierdzone wnioski.
/// Każda operacja trafia do maintenance_log i do dziennika Windows (stąd na WEC, poza zasięg administratora tej bazy).
/// </summary>
public sealed class MaintenanceRunner(IMaintenanceStore store, IAdminCheck admins, ILogger<MaintenanceRunner> log, TimeSpan executionDelay = default)
{
    private readonly HashSet<string> _announced = [];
    private sealed class Progress { public long Deleted; }

    /// <summary>Miesiąc jest „starszy niż N miesięcy”, gdy skończył się co najmniej N miesięcy temu.</summary>
    public static bool IsOlder(DateOnly month, int months, DateTime now) => month.AddMonths(1 + months).ToDateTime(TimeOnly.MinValue) <= now;

    private async Task Record(string op, string details, string? request, CancellationToken ct)
    {
        await store.LogAsync(op, details, request, ct);
        log.LogWarning(new EventId(1000, "Maintenance"), "Utrzymanie [{Operation}] {Details}{Request}", op, details, request is null ? "" : $" (wniosek {request})");
    }

    public async Task RunPolicyAsync(DateTime now, CancellationToken ct)
    {
        var m = new DateOnly(now.Year, now.Month, 1);
        await store.EnsurePartitionAsync(m, ct); await store.EnsurePartitionAsync(m.AddMonths(1), ct);
        if (await store.ExpireRequestsAsync(ct) is > 0 and var n) await Record("expire", $"wygasłe wnioski: {n}", null, ct);

        var p = await store.PolicyAsync(ct);
        if (p.DeleteAfterMonths is { } del) await Drop(x => IsOlder(x, del, now), "retention", null, new(), ct);
        if (p.ArchiveAfterMonths is { } arc)
            foreach (var x in (await store.MonthsAsync(false, ct)).Where(x => IsOlder(x, arc, now)))
                await Record("archive", $"{x:yyyy-MM}: {await store.ArchiveMonthAsync(x, ct)} eventów przeniesionych do archiwum", null, ct);
    }

    private async Task<long> Drop(Func<DateOnly, bool> which, string op, string? request, Progress done, CancellationToken ct)
    {
        foreach (var arch in new[] { false, true })
            foreach (var x in (await store.MonthsAsync(arch, ct)).Where(which))
            {
                var where = arch ? "archiwum" : "baza główna";
                await Record(op, $"{x:yyyy-MM} ({where}): usuwanie", request, ct);          // ślad powstaje przed usunięciem
                var n = await store.DropMonthAsync(x, arch, ct); done.Deleted += n;
                await Record(op, $"{x:yyyy-MM} ({where}): usunięto {n} eventów", request, ct);
            }
        return done.Deleted;
    }

    public async Task RunRequestsAsync(DateTime now, CancellationToken ct)
    {
        foreach (var r in await store.ApprovedRequestsAsync(ct))
        {
            var done = new Progress(); string? result = null;
            try
            {
                if (await store.FourEyesAsync(ct))
                {
                    // baza już tego pilnuje, sprawdzamy drugi raz i pytamy AD, czy oboje nadal są administratorami
                    if (r.DecidedBySid is null || r.DecidedBySid == r.RequestedBySid) throw new InvalidOperationException("brak zgody drugiego administratora");
                    foreach (var (sid, name) in new[] { (r.RequestedBySid, r.RequestedBy), (r.DecidedBySid, r.DecidedBy) })
                        if (!await admins.IsAdminAsync(sid, ct)) throw new InvalidOperationException($"{name} nie jest już w grupie administratorów");
                    // czas na sprzeciw: przejęty panel może podrobić obie zgody, ale nie zrobi tego niezauważenie
                    if (r.DecidedAt is not { } decided) throw new InvalidOperationException("brak daty zatwierdzenia");
                    if (executionDelay > TimeSpan.Zero && decided + executionDelay > now)
                    {
                        if (_announced.Add(r.Id)) await Record("request", $"zatwierdzony, wykonanie nie wcześniej niż {decided + executionDelay:yyyy-MM-dd HH:mm} UTC, do tego czasu można go cofnąć: {r.Kind} {r.Parameters}; wnioskował {r.RequestedBy}, zatwierdził {r.DecidedBy}", r.Id, ct);
                        continue;
                    }
                }
                await Record("request", $"{r.Kind} {r.Parameters}; wnioskował {r.RequestedBy}, zatwierdził {r.DecidedBy ?? "-"}; powód: {r.Reason}", r.Id, ct);
                switch (r.Kind)
                {
                    case "change_retention":
                        var p = Validate(JsonSerializer.Deserialize<RetentionPolicy>(r.Parameters, Json.Options)!);
                        await store.SetPolicyAsync(p, r.Id, ct);
                        result = $"archiwum po {p.ArchiveAfterMonths?.ToString() ?? "-"} mies., usunięcie po {p.DeleteAfterMonths?.ToString() ?? "-"} mies.";
                        break;
                    case "purge":
                        var before = DateOnly.ParseExact(JsonSerializer.Deserialize<PurgeParameters>(r.Parameters, Json.Options)!.Before + "-01", "yyyy-MM-dd");
                        if (before > new DateOnly(now.Year, now.Month, 1)) throw new InvalidOperationException("bieżącego miesiąca nie można usunąć");
                        result = $"usunięto {await Drop(x => x < before, "purge", r.Id, done, ct)} eventów sprzed {before:yyyy-MM}";
                        break;
                    default: throw new InvalidOperationException($"nieznana operacja {r.Kind}");
                }
                await store.FinishRequestAsync(r.Id, true, result, ct);
                await Record("request", $"wykonano: {result}", r.Id, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // usuniętych miesięcy nie da się cofnąć, więc wynik musi mówić, co naprawdę się stało
                if (result is not null) { await store.FinishRequestAsync(r.Id, true, result, ct); await Record("request", $"wykonano: {result}; pierwszy zapis wyniku nie powiódł się: {ex.Message}", r.Id, ct); continue; }
                var failure = done.Deleted > 0 ? $"usunięto {done.Deleted} eventów, potem przerwano: {ex.Message}" : ex.Message;
                await store.FinishRequestAsync(r.Id, false, failure, ct);
                await Record("request", done.Deleted > 0 ? $"wykonano częściowo: {failure}" : $"NIE wykonano: {failure}", r.Id, ct);
            }
        }
    }

    public static RetentionPolicy Validate(RetentionPolicy p) =>
        p.ArchiveAfterMonths is < 1 or > 1200 || p.DeleteAfterMonths is < 1 or > 1200 ? throw new InvalidOperationException("okres musi mieć od 1 do 1200 miesięcy")
        : p is { ArchiveAfterMonths: { } a, DeleteAfterMonths: { } d } && a >= d ? throw new InvalidOperationException("archiwizacja musi następować przed usunięciem") : p;
}

public interface IAdminCheck { Task<bool> IsAdminAsync(string sid, CancellationToken ct); }

public sealed class MaintenanceWorker(MaintenanceRunner runner, IMaintenanceStore store, MaintenanceOptions o, ILogger<MaintenanceWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        // po restarcie maszyny baza może wstać później niż usługa
        for (var i = 1; ; i++)
        {
            try { await store.InitializeAsync(o.FourEyes, new(o.InitialArchiveAfterMonths, o.InitialDeleteAfterMonths), ct); break; }
            catch (System.Data.Common.DbException ex) when (!ct.IsCancellationRequested) { if (i == 1 || i % 12 == 0) log.LogWarning("Baza niedostępna (próba {Try}): {Error}", i, ex.GetBaseException().Message); }
            try { await Task.Delay(TimeSpan.FromSeconds(5), ct); } catch (OperationCanceledException) { return; }
        }
        var nextPolicy = DateTime.MinValue;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await runner.RunRequestsAsync(DateTime.UtcNow, ct);
                if (DateTime.UtcNow >= nextPolicy) { await runner.RunPolicyAsync(DateTime.UtcNow, ct); nextPolicy = DateTime.UtcNow.AddHours(1); }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogError(ex, "Utrzymanie: błąd, ponowienie za minutę."); }
            try { await Task.Delay(TimeSpan.FromMinutes(1), ct); } catch (OperationCanceledException) { return; }
        }
    }
}
