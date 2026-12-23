using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>
/// Usługa utrzymania: partycje i archiwizacja według polityki. Niczego nie usuwa na stałe; to robi wyłącznie polecenie „purge” (PurgeCommand).
/// Każda operacja trafia do maintenance_log i do dziennika Windows (stąd na WEC, poza zasięg administratora tej bazy).
/// </summary>
public sealed class MaintenanceRunner(IMaintenanceStore store, ILogger<MaintenanceRunner> log)
{
    /// <summary>Miesiąc jest „starszy niż N miesięcy”, gdy skończył się co najmniej N miesięcy temu.</summary>
    public static bool IsOlder(DateOnly month, int months, DateTime now) => month.AddMonths(1 + months).ToDateTime(TimeOnly.MinValue) <= now;

    public async Task RunPolicyAsync(DateTime now, CancellationToken ct)
    {
        var m = new DateOnly(now.Year, now.Month, 1);
        await store.EnsurePartitionAsync(m, ct); await store.EnsurePartitionAsync(m.AddMonths(1), ct);
        if ((await store.PolicyAsync(ct)).ArchiveAfterMonths is not { } arc) return;
        foreach (var x in (await store.MonthsAsync(false, ct)).Where(x => IsOlder(x, arc, now)))
        {
            var n = await store.ArchiveMonthAsync(x, ct); if (n == 0) continue;      // pusta partycja
            var details = $"{x:yyyy-MM}: {n} eventów przeniesionych do archiwum";
            await store.LogAsync("archive", details, ct);
            log.LogWarning(new EventId(1000, "Maintenance"), "Utrzymanie [{Operation}] {Details}", "archive", details);
        }
    }

    public static RetentionPolicy Validate(RetentionPolicy p) =>
        p.ArchiveAfterMonths is < 1 or > 1200 || p.DeleteAfterMonths is < 1 or > 1200 ? throw new InvalidOperationException("okres musi mieć od 1 do 1200 miesięcy")
        : p is { ArchiveAfterMonths: { } a, DeleteAfterMonths: { } d } && a >= d ? throw new InvalidOperationException("archiwizacja musi następować przed usunięciem") : p;
}

/// <summary>Schemat i partycje bazy plików, w osobnej pętli: jej awaria nie wstrzymuje utrzymania głównej bazy.</summary>
public sealed class FileMaintenanceWorker(IFileMaintenanceStore store, MaintenanceOptions o, ILogger<FileMaintenanceWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var ready = false;
        for (var i = 0; !ct.IsCancellationRequested; i++)
        {
            var wait = TimeSpan.FromHours(1);
            try
            {
                if (!ready) { await store.InitializeAsync(MaintenanceRunner.Validate(new(null, o.InitialFilesDeleteAfterMonths)), ct); ready = true; }
                var now = DateTime.UtcNow; var m = new DateOnly(now.Year, now.Month, 1); await store.EnsurePartitionAsync(m, ct); await store.EnsurePartitionAsync(m.AddMonths(1), ct); i = 0;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested) { wait = TimeSpan.FromSeconds(10); if (i % 30 == 0) log.LogError(ex, "Utrzymanie bazy plików: błąd, ponawiam co 10 s."); }
            try { await Task.Delay(wait, ct); } catch (OperationCanceledException) { return; }
        }
    }
}

public sealed class MaintenanceWorker(MaintenanceRunner runner, IMaintenanceStore store, MaintenanceOptions o, ILogger<MaintenanceWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        // po restarcie maszyny baza może wstać później niż usługa
        for (var i = 1; ; i++)
        {
            try { await store.InitializeAsync(MaintenanceRunner.Validate(new(o.InitialArchiveAfterMonths, o.InitialDeleteAfterMonths)), ct); break; }
            catch (System.Data.Common.DbException ex) when (!ct.IsCancellationRequested) { if (i == 1 || i % 12 == 0) log.LogWarning("Baza niedostępna (próba {Try}): {Error}", i, ex.GetBaseException().Message); }
            try { await Task.Delay(TimeSpan.FromSeconds(5), ct); } catch (OperationCanceledException) { return; }
        }
        while (!ct.IsCancellationRequested)
        {
            var wait = TimeSpan.FromHours(1);
            try { await runner.RunPolicyAsync(DateTime.UtcNow, ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested) { wait = TimeSpan.FromMinutes(1); log.LogError(ex, "Utrzymanie: błąd, ponowienie za minutę."); }
            try { await Task.Delay(wait, ct); } catch (OperationCanceledException) { return; }
        }
    }
}
