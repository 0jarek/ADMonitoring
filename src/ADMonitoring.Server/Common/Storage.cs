using ADMonitoring.Core;
using ADMonitoring.Storage.Postgres;
using ADMonitoring.Storage.SqlServer;
using Microsoft.Data.SqlClient;
using Npgsql;

namespace ADMonitoring.Server;

/// <summary>Wybór silnika bazy (Storage:Provider). Nowy silnik dopisujemy tutaj.</summary>
public static class StorageSetup
{
    private static (string Provider, string Main, string Archive) Read(IConfiguration c)
    {
        var p = c["Storage:Provider"]?.ToLowerInvariant() ?? ""; var m = c["Storage:ConnectionString"]; var a = c["Storage:ArchiveConnectionString"];
        if (string.IsNullOrEmpty(m) || string.IsNullOrEmpty(a)) throw new InvalidOperationException("Ustaw Storage:ConnectionString i Storage:ArchiveConnectionString.");
        return (p, m, a);
    }
    private static Exception Unknown(string p) => new InvalidOperationException($"Nieznany silnik bazy Storage:Provider = '{p}'. Dostępne: postgres, sqlserver.");
    // nowe połączenie na Windows potrafi trwać 2 s (nazwa serwera daje najpierw IPv6, a baza słucha na IPv4), więc pula zostaje otwarta
    private static NpgsqlDataSource Pg(string cs, string user, int keep = 1) => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(cs) { Username = user, ApplicationName = user, MinPoolSize = keep, ConnectionIdleLifetime = 3600, ConnectionLifetime = 0 });

    private static string Ms(string cs, string app) => new SqlConnectionStringBuilder(cs) { ApplicationName = app }.ConnectionString;

    public static IIngestStore Ingest(IConfiguration c) => Read(c) switch { ("postgres", var m, _) => new PostgresIngestStore(Pg(m, "admon_ingest")), ("sqlserver", var m, _) => new SqlServerIngestStore(Ms(m, "admon_ingest")), var (p, _, _) => throw Unknown(p) };
    public static IPanelStore Panel(IConfiguration c) => Read(c) switch { ("postgres", var m, var a) => PostgresDialect.CreatePanelStore(Pg(m, "admon_panel", 6), Pg(a, "admon_panel")), ("sqlserver", var m, var a) => SqlServerDialect.CreatePanelStore(Ms(m, "admon_panel"), Ms(a, "admon_panel")), var (p, _, _) => throw Unknown(p) };
    /// <summary>Polecenie purge, zawsze na bieżącym koncie Windows. PostgreSQL wpuszcza na rolę admon_purge osoby z pg_ident.conf, SQL Server członków grupy z rolą admon_purge.</summary>
    public static IPurgeStore Purge(IConfiguration c, bool files = false)
    {
        string Sql(string cs) => new SqlConnectionStringBuilder(Ms(cs, "admon_purge")) { Pooling = false }.ConnectionString;
        NpgsqlDataSource Purger(string cs) => Pg(cs, "admon_purge", 0);
        if (files) return Files<IPurgeStore>(c, f => new PostgresPurgeStore(Purger(f), null), f => new SqlServerPurgeStore(Sql(f), null)) ?? throw new InvalidOperationException("Baza plików nie jest skonfigurowana (Storage:FilesConnectionString).");
        return Read(c) switch { ("postgres", var m, var a) => new PostgresPurgeStore(Purger(m), Purger(a)), ("sqlserver", var m, var a) => new SqlServerPurgeStore(Sql(m), Sql(a)), var (p, _, _) => throw Unknown(p) };
    }
    /// <summary>Osobna baza operacji na plikach; bez tego ustawienia cała obsługa plików jest wyłączona.</summary>
    private static string? Files(IConfiguration c) => c["Storage:FilesConnectionString"] is { Length: > 0 } f ? f : null;
    public static bool HasFiles(IConfiguration c) => Files(c) is not null;
    private static T? Files<T>(IConfiguration c, Func<string, T> pg, Func<string, T> ms) where T : class => Files(c) is not { } f ? null : Read(c).Provider switch { "postgres" => pg(f), "sqlserver" => ms(f), var p => throw Unknown(p) };
    public static IFileIngestStore? FileIngest(IConfiguration c) => Files<IFileIngestStore>(c, f => new PostgresFileIngestStore(Pg(f, "admon_ingest")), f => new SqlServerFileIngestStore(Ms(f, "admon_ingest")));
    public static IFileStore? FilePanel(IConfiguration c) => Files(c, f => PostgresDialect.CreateFileStore(Pg(f, "admon_panel", 2)), f => SqlServerDialect.CreateFileStore(Ms(f, "admon_panel")));
    public static IFileMaintenanceStore? FileMaintenance(IConfiguration c, string user = Service) => Files<IFileMaintenanceStore>(c, f => new PostgresFileMaintenanceStore(Pg(f, user)), f => new SqlServerFileMaintenanceStore(Ms(f, user)));

    /// <summary>Rola usługi utrzymania i właściciel schematu; właściciela używa tylko polecenie „schema” podczas instalacji i aktualizacji.</summary>
    public const string Service = "admon_maintenance", Owner = "admon_owner";
    public static bool IsPostgres(IConfiguration c) => Read(c).Provider == "postgres";
    public static IMaintenanceStore Maintenance(IConfiguration c, string user = Service) => Read(c) switch { ("postgres", var m, var a) => new PostgresMaintenanceStore(Pg(m, user), Pg(a, user)), ("sqlserver", var m, var a) => new SqlServerMaintenanceStore(Ms(m, user), Ms(a, user)), var (p, _, _) => throw Unknown(p) };
}

/// <summary>Schemat zakłada instalator (polecenie „schema”). Dopóki baza nie jest gotowa, usługa działa, ale na żądania odpowiada 503 (agent wtedy ponawia).</summary>
public sealed class StorageGate(Func<CancellationToken, Task<bool>> ready, Func<Task>? onReady, ILogger<StorageGate> log) : BackgroundService
{
    public bool Ready { get; private set; }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await Task.Yield();
        for (var i = 1; !await ready(ct); i++)
        {
            if (i == 1 || i % 12 == 0) log.LogWarning("Czekam na bazę i schemat (zakłada go install-server.ps1).");
            try { await Task.Delay(TimeSpan.FromSeconds(5), ct); } catch (OperationCanceledException) { return; }
        }
        if (onReady is not null) await onReady();
        Ready = true;
    }
}

public static class StorageGateSetup
{
    public static void AddGate(this IServiceCollection s, Func<IServiceProvider, CancellationToken, Task<bool>> ready, Func<IServiceProvider, Task>? onReady = null)
    {
        s.AddSingleton(p => new StorageGate(ct => ready(p, ct), onReady is null ? null : () => onReady(p), p.GetRequiredService<ILogger<StorageGate>>()));
        s.AddHostedService(p => p.GetRequiredService<StorageGate>());
    }
    public static void UseGate(this WebApplication app)
    {
        var gate = app.Services.GetRequiredService<StorageGate>();
        app.Use(async (c, next) => { if (!gate.Ready && c.Request.Path.StartsWithSegments("/api")) { c.Response.StatusCode = 503; c.Response.Headers.RetryAfter = "10"; return; } await next(); });
    }
}
