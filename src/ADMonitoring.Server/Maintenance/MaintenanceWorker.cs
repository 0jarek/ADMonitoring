using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>
/// Usługa utrzymania: partycje i archiwizacja według polityki, na roli bez praw właściciela. Niczego nie usuwa na stałe; to robi wyłącznie polecenie „purge” (PurgeCommand).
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
            log.LogWarning(new EventId(1000, "Maintenance"), "Utrzymanie [{Operation}] {Details}", "archive", $"{x:yyyy-MM}: {n} eventów przeniesionych do archiwum");      // wpis w dzienniku bazy zrobiła już baza
        }
    }

    public static RetentionPolicy Validate(RetentionPolicy p) =>
        p.ArchiveAfterMonths is < 1 or > 1200 || p.DeleteAfterMonths is < 1 or > 1200 ? throw new InvalidOperationException("okres musi mieć od 1 do 1200 miesięcy")
        : p is { ArchiveAfterMonths: { } a, DeleteAfterMonths: { } d } && a >= d ? throw new InvalidOperationException("archiwizacja musi następować przed usunięciem") : p;
}

/// <summary>Schemat i partycje bazy plików, w osobnej pętli: jej awaria nie wstrzymuje utrzymania głównej bazy.</summary>
public sealed class FileMaintenanceWorker(IFileMaintenanceStore store, ILogger<FileMaintenanceWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var ready = false;
        for (var i = 0; !ct.IsCancellationRequested; i++)
        {
            var wait = TimeSpan.FromHours(1);
            try
            {
                if (!ready) { if (!await store.IsReadyAsync(ct)) throw new InvalidOperationException("baza niedostępna albo schemat nie jest zaktualizowany (install-server.ps1)"); ready = true; }
                var now = DateTime.UtcNow; var m = new DateOnly(now.Year, now.Month, 1); await store.EnsurePartitionAsync(m, ct); await store.EnsurePartitionAsync(m.AddMonths(1), ct); i = 0;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested) { wait = TimeSpan.FromSeconds(10); if (i % 30 == 0) log.LogError(ex, "Utrzymanie bazy plików: błąd, ponawiam co 10 s."); }
            try { await Task.Delay(wait, ct); } catch (OperationCanceledException) { return; }
        }
    }
}

public sealed class MaintenanceWorker(MaintenanceRunner runner, IMaintenanceStore store, ILogger<MaintenanceWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        // po restarcie maszyny baza może wstać później niż usługa
        for (var i = 1; !await store.IsReadyAsync(ct); i++)
        {
            if (i == 1 || i % 12 == 0) log.LogWarning("Baza niedostępna albo schemat nie jest zaktualizowany (install-server.ps1); próba {Try}.", i);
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

/// <summary>
/// Zakłada i aktualizuje schemat na koncie właściciela baz, po czym kończy pracę. Uruchamia go instalator jako usługę ADMonitoringSchema na osobnym koncie,
/// więc żadna stale działająca usługa nie ma praw właściciela. Wynik instalator czyta z dziennika Windows: 1001 gotowe, 1002 błąd.
/// </summary>
public sealed class SchemaWorker(IConfiguration conf, MaintenanceOptions o, IHostApplicationLifetime life, ILogger<SchemaWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await Task.Delay(1000, ct);      // system musi najpierw zobaczyć usługę jako uruchomioną
        try
        {
            var main = StorageSetup.Maintenance(conf, StorageSetup.Owner); var files = StorageSetup.FileMaintenance(conf, StorageSetup.Owner);
            for (var i = 1; ; i++)
                try
                {
                    await main.InitializeAsync(MaintenanceRunner.Validate(new(o.InitialArchiveAfterMonths, o.InitialDeleteAfterMonths)), ct);
                    if (files is not null) await files.InitializeAsync(MaintenanceRunner.Validate(new(null, o.InitialFilesDeleteAfterMonths)), ct);
                    break;
                }
                // tuż po starcie systemu baza może jeszcze nie przyjmować połączeń; błędu samego schematu nie ma sensu powtarzać
                catch (System.Data.Common.DbException ex) when (i < 12 && ex.IsTransient) { await Task.Delay(TimeSpan.FromSeconds(5), ct); }
            log.LogInformation(new EventId(1001, "Schema"), "Schemat baz jest aktualny.");
        }
        catch (Exception ex) when (!ct.IsCancellationRequested) { Environment.ExitCode = 1; log.LogError(new EventId(1002, "Schema"), "Schemat nie został zaktualizowany: {Error}", ex.GetBaseException().Message); }
        life.StopApplication();
    }
}
