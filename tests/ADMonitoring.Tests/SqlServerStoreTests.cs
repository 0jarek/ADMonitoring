using ADMonitoring.Storage.SqlServer;
using Dapper;
using Microsoft.Data.SqlClient;

namespace ADMonitoring.Tests;

public sealed class SqlServerStoreTests : StoreContract
{
    private static readonly SemaphoreSlim Logins = new(1);
    private static bool _logins;
    private static readonly string Password = "T!" + Guid.NewGuid().ToString("N");      // tylko jednorazowy kontener testowy
    private readonly Dictionary<string, string> _db = [];

    private static async Task Run(string cs, string sql) { await using var c = new SqlConnection(cs); await c.OpenAsync(); await c.ExecuteAsync(sql, commandTimeout: 120); }

    protected override async Task<Stores> Create(bool fourEyes = true)
    {
        var cs = Environment.GetEnvironmentVariable("ADMON_TEST_SQLSERVER"); Skip.If(cs is null, "brak ADMON_TEST_SQLSERVER (zob. tests/run.sh)");
        await Logins.WaitAsync(); try { if (!_logins) { foreach (var r in new[] { "owner", "ingest", "panel" }) await Run(cs!, $"CREATE LOGIN admon_{r} WITH PASSWORD = '{Password}'"); _logins = true; } } finally { Logins.Release(); }
        var name = $"t_{Guid.NewGuid():N}";
        string Db(string role, string suffix = "") => new SqlConnectionStringBuilder(cs) { InitialCatalog = name + suffix, UserID = "admon_" + role, Password = Password }.ConnectionString;
        foreach (var n in new[] { name, name + "_arc" })
        {
            await Run(cs!, $"CREATE DATABASE {n} COLLATE Latin1_General_100_CI_AS_SC"); await Run(cs!, $"ALTER DATABASE {n} SET READ_COMMITTED_SNAPSHOT ON, RECOVERY SIMPLE");
            // jak w deploy/sqlserver-bazy.sql: użytkownik nazywa się inaczej niż rola
            await Run(new SqlConnectionStringBuilder(cs) { InitialCatalog = n }.ConnectionString, "CREATE ROLE admon_ingest; CREATE ROLE admon_panel; CREATE USER u_owner FOR LOGIN admon_owner; CREATE USER u_panel FOR LOGIN admon_panel; ALTER ROLE db_owner ADD MEMBER u_owner; ALTER ROLE admon_panel ADD MEMBER u_panel" + (n == name ? "; CREATE USER u_ingest FOR LOGIN admon_ingest; ALTER ROLE admon_ingest ADD MEMBER u_ingest" : ""));
        }
        foreach (var r in new[] { "owner", "ingest", "panel" }) _db[r] = Db(r);
        _db["archive"] = Db("owner", "_arc");
        var m = new SqlServerMaintenanceStore(_db["owner"], Db("owner", "_arc")); await m.InitializeAsync(fourEyes, new(12, 24), default);
        return new(new SqlServerIngestStore(_db["ingest"]), SqlServerDialect.CreatePanelStore(_db["panel"], Db("panel", "_arc")), m);
    }

    protected override Task Exec(string role, string sql) => Run(_db[role], sql);
}
