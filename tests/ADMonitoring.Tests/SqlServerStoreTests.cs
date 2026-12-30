using ADMonitoring.Core;
using ADMonitoring.Storage.SqlServer;
using Dapper;
using Microsoft.Data.SqlClient;

namespace ADMonitoring.Tests;

public sealed class SqlServerStoreTests : StoreContract, IAsyncLifetime
{
    // bazy zostawione po testach zajmowały całą pamięć serwera i duże testy czekały na przydział bez końca
    private readonly List<string> _created = [];
    public Task InitializeAsync() => Task.CompletedTask;
    public async Task DisposeAsync()
    {
        foreach (var n in _created) await Run(Environment.GetEnvironmentVariable("ADMON_TEST_SQLSERVER")!, $"IF DB_ID('{n}') IS NOT NULL BEGIN ALTER DATABASE {n} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE {n}; END");
        foreach (var cs in _db.Values) { await using var c = new SqlConnection(cs); SqlConnection.ClearPool(c); }
    }

    private static readonly SemaphoreSlim Logins = new(1);
    private static bool _logins;
    // tylko jednorazowy kontener testowy; wspólne hasło pozwala uruchomić kilka części testów naraz na jednym serwerze
    private static readonly string Password = Environment.GetEnvironmentVariable("ADMON_TEST_PASSWORD") ?? "T!" + Guid.NewGuid().ToString("N");
    private readonly Dictionary<string, string> _db = [];

    private static async Task Run(string cs, string sql) { await using var c = new SqlConnection(cs); await c.OpenAsync(); await c.ExecuteAsync(sql, commandTimeout: 120); }

    private string _name = "";
    private async Task NewDb(string cs, string n)
    {
        _created.Add(n);
        await Run(cs, $"CREATE DATABASE {n} COLLATE Latin1_General_100_CI_AS_SC"); await Run(cs, $"ALTER DATABASE {n} SET READ_COMMITTED_SNAPSHOT ON, RECOVERY SIMPLE, DELAYED_DURABILITY = FORCED");
        // jak w deploy/sqlserver-bazy.sql: użytkownik nazywa się inaczej niż rola
        await Run(new SqlConnectionStringBuilder(cs) { InitialCatalog = n }.ConnectionString, "CREATE ROLE admon_ingest; CREATE ROLE admon_panel; CREATE ROLE admon_purge; CREATE ROLE admon_maintenance; CREATE USER u_maintenance FOR LOGIN admon_maintenance; ALTER ROLE admon_maintenance ADD MEMBER u_maintenance; CREATE USER u_machine FOR LOGIN [admon_srv01$]; ALTER ROLE admon_purge ADD MEMBER u_machine; CREATE USER u_purge FOR LOGIN admon_purge; ALTER ROLE admon_purge ADD MEMBER u_purge; CREATE USER u_owner FOR LOGIN admon_owner; CREATE USER u_panel FOR LOGIN admon_panel; ALTER ROLE db_owner ADD MEMBER u_owner; ALTER ROLE admon_panel ADD MEMBER u_panel" + (!n.EndsWith("_arc") ? "; CREATE USER u_ingest FOR LOGIN admon_ingest; ALTER ROLE admon_ingest ADD MEMBER u_ingest" : ""));
    }

    protected override async Task<FileStores> CreateFiles()
    {
        var s = await Create(); var cs = Environment.GetEnvironmentVariable("ADMON_TEST_SQLSERVER")!; await NewDb(cs, _name + "_fil");
        foreach (var r in new[] { "owner", "ingest", "panel", "purge", "maintenance" }) _db["files-" + r] = new SqlConnectionStringBuilder(cs) { InitialCatalog = _name + "_fil", UserID = "admon_" + r, Password = Password }.ConnectionString;
        var m = new SqlServerFileMaintenanceStore(_db["files-owner"]); await m.InitializeAsync(new(null, 12), default); await m.InitializeAsync(new(null, 12), default);
        return new(s.Panel, new SqlServerFileIngestStore(_db["files-ingest"]), SqlServerDialect.CreateFileStore(_db["files-panel"]), new SqlServerPurgeStore(_db["files-purge"], null));
    }

    protected override async Task<Stores> Create()
    {
        var cs = Environment.GetEnvironmentVariable("ADMON_TEST_SQLSERVER"); Skip.If(cs is null, "brak ADMON_TEST_SQLSERVER (zob. tests/run.sh)");
        await Logins.WaitAsync(); try { if (!_logins) { foreach (var r in new[] { "owner", "ingest", "panel", "purge", "maintenance" }) await Run(cs!, $"EXEC sp_getapplock 'logins', 'Exclusive', 'Session'; IF SUSER_ID('admon_{r}') IS NULL CREATE LOGIN admon_{r} WITH PASSWORD = '{Password}'"); await Run(cs!, $"EXEC sp_getapplock 'logins', 'Exclusive', 'Session'; IF SUSER_ID('admon_srv01$') IS NULL CREATE LOGIN [admon_srv01$] WITH PASSWORD = '{Password}'"); _logins = true; } } finally { Logins.Release(); }
        var name = $"t_{Guid.NewGuid():N}";
        string Db(string role, string suffix = "") => new SqlConnectionStringBuilder(cs) { InitialCatalog = name + suffix, UserID = "admon_" + role, Password = Password }.ConnectionString;
        foreach (var n in new[] { name, name + "_arc" }) await NewDb(cs!, n);
        _name = name;
        foreach (var r in new[] { "owner", "ingest", "panel", "purge", "maintenance" }) _db[r] = Db(r);
        _db["archive"] = Db("owner", "_arc");
        _db["archive-purge"] = Db("purge", "_arc"); _db["archive-maintenance"] = Db("maintenance", "_arc"); _db["machine"] = Db("srv01$"); var m = new SqlServerMaintenanceStore(_db["maintenance"], _db["archive-maintenance"]);
        var schema = new SqlServerMaintenanceStore(_db["owner"], _db["archive"]); await Before(); await schema.InitializeAsync(new(12, 24), default);
        return new(new SqlServerIngestStore(_db["ingest"]), SqlServerDialect.CreatePanelStore(_db["panel"], Db("panel", "_arc")), m, new SqlServerPurgeStore(_db["purge"], _db["archive-purge"]), schema);
    }

    protected override Task Exec(string role, string sql) => Run(_db[role], sql);

    private bool _old;
    private async Task Before()
    {
        if (!_old) return; await SqlServerMaintenanceStore.Migrate(_db["owner"], "sqlserver/0", 9, default); await SqlServerMaintenanceStore.Migrate(_db["archive"], "sqlserver/archive-", 3, default);
        await Exec("owner", $"INSERT INTO retention_policy (id, archive_after_months, delete_after_months, updated_at) VALUES (1, 6, NULL, SYSUTCDATETIME()); INSERT INTO maintenance_log (id, time, operation, details, previous_hash, hash) VALUES (1, '2026-01-02T03:04:05', 'install', N'zażółć', '', '{LogChain.Hash(1, T0Log, "install", "zażółć", null, "")}')");
    }
    protected override Task<Stores> CreateOld() { _old = true; return Create(); }
    protected override Task<IPurgeStore> Machine() => Task.FromResult<IPurgeStore>(new SqlServerPurgeStore(_db["machine"], null));
    protected override string Purger => "admon_purge";
}
