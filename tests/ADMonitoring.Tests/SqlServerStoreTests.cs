using ADMonitoring.Storage.SqlServer;
using Dapper;
using Microsoft.Data.SqlClient;

namespace ADMonitoring.Tests;

public sealed class SqlServerStoreTests : StoreContract
{
    private static readonly SemaphoreSlim Logins = new(1);
    private static bool _logins;
    // tylko jednorazowy kontener testowy; wspólne hasło pozwala uruchomić kilka części testów naraz na jednym serwerze
    private static readonly string Password = Environment.GetEnvironmentVariable("ADMON_TEST_PASSWORD") ?? "T!" + Guid.NewGuid().ToString("N");
    private readonly Dictionary<string, string> _db = [];

    private static async Task Run(string cs, string sql) { await using var c = new SqlConnection(cs); await c.OpenAsync(); await c.ExecuteAsync(sql, commandTimeout: 120); }

    private string _name = "";
    private static async Task NewDb(string cs, string n)
    {
        await Run(cs, $"CREATE DATABASE {n} COLLATE Latin1_General_100_CI_AS_SC"); await Run(cs, $"ALTER DATABASE {n} SET READ_COMMITTED_SNAPSHOT ON, RECOVERY SIMPLE, DELAYED_DURABILITY = FORCED");
        // jak w deploy/sqlserver-bazy.sql: użytkownik nazywa się inaczej niż rola
        await Run(new SqlConnectionStringBuilder(cs) { InitialCatalog = n }.ConnectionString, "CREATE ROLE admon_ingest; CREATE ROLE admon_panel; CREATE ROLE admon_purge; CREATE USER u_purge FOR LOGIN admon_purge; ALTER ROLE admon_purge ADD MEMBER u_purge; CREATE USER u_owner FOR LOGIN admon_owner; CREATE USER u_panel FOR LOGIN admon_panel; ALTER ROLE db_owner ADD MEMBER u_owner; ALTER ROLE admon_panel ADD MEMBER u_panel" + (!n.EndsWith("_arc") ? "; CREATE USER u_ingest FOR LOGIN admon_ingest; ALTER ROLE admon_ingest ADD MEMBER u_ingest" : ""));
    }

    protected override async Task<FileStores> CreateFiles()
    {
        var s = await Create(); var cs = Environment.GetEnvironmentVariable("ADMON_TEST_SQLSERVER")!; await NewDb(cs, _name + "_fil");
        foreach (var r in new[] { "owner", "ingest", "panel", "purge" }) _db["files-" + r] = new SqlConnectionStringBuilder(cs) { InitialCatalog = _name + "_fil", UserID = "admon_" + r, Password = Password }.ConnectionString;
        var m = new SqlServerFileMaintenanceStore(_db["files-owner"]); await m.InitializeAsync(new(null, 12), default); await m.InitializeAsync(new(null, 12), default);
        return new(s.Panel, new SqlServerFileIngestStore(_db["files-ingest"]), SqlServerDialect.CreateFileStore(_db["files-panel"]), new SqlServerPurgeStore(_db["files-purge"], null));
    }

    protected override async Task<Stores> Create()
    {
        var cs = Environment.GetEnvironmentVariable("ADMON_TEST_SQLSERVER"); Skip.If(cs is null, "brak ADMON_TEST_SQLSERVER (zob. tests/run.sh)");
        await Logins.WaitAsync(); try { if (!_logins) { foreach (var r in new[] { "owner", "ingest", "panel", "purge" }) await Run(cs!, $"EXEC sp_getapplock 'logins', 'Exclusive', 'Session'; IF SUSER_ID('admon_{r}') IS NULL CREATE LOGIN admon_{r} WITH PASSWORD = '{Password}'"); _logins = true; } } finally { Logins.Release(); }
        var name = $"t_{Guid.NewGuid():N}";
        string Db(string role, string suffix = "") => new SqlConnectionStringBuilder(cs) { InitialCatalog = name + suffix, UserID = "admon_" + role, Password = Password }.ConnectionString;
        foreach (var n in new[] { name, name + "_arc" }) await NewDb(cs!, n);
        _name = name;
        foreach (var r in new[] { "owner", "ingest", "panel", "purge" }) _db[r] = Db(r);
        _db["archive"] = Db("owner", "_arc");
        var m = new SqlServerMaintenanceStore(_db["owner"], Db("owner", "_arc")); await m.InitializeAsync(new(12, 24), default);
        return new(new SqlServerIngestStore(_db["ingest"]), SqlServerDialect.CreatePanelStore(_db["panel"], Db("panel", "_arc")), m, new SqlServerPurgeStore(_db["purge"], Db("purge", "_arc")));
    }

    protected override Task Exec(string role, string sql) => Run(_db[role], sql);
}
