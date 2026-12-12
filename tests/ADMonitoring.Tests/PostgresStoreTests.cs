using ADMonitoring.Storage.Postgres;
using Npgsql;

namespace ADMonitoring.Tests;

public sealed class PostgresStoreTests : StoreContract
{
    private static readonly SemaphoreSlim Roles = new(1);
    private static bool _roles;
    private readonly Dictionary<string, NpgsqlDataSource> _db = [];

    private static async Task Run(string cs, string sql) { await using var d = NpgsqlDataSource.Create(cs); await using var c = d.CreateCommand(sql); await c.ExecuteNonQueryAsync(); }

    protected override async Task<Stores> Create(bool fourEyes = true)
    {
        var cs = Environment.GetEnvironmentVariable("ADMON_TEST_POSTGRES"); Skip.If(cs is null, "brak ADMON_TEST_POSTGRES (zob. tests/run.sh)");
        await Roles.WaitAsync(); try { if (!_roles) { await Run(cs!, "CREATE ROLE admon_owner LOGIN; CREATE ROLE admon_ingest LOGIN; CREATE ROLE admon_panel LOGIN"); _roles = true; } } finally { Roles.Release(); }
        var name = $"t_{Guid.NewGuid():N}";
        foreach (var n in new[] { name, name + "_arc" }) { await Run(cs!, $"CREATE DATABASE {n} OWNER admon_owner"); await Run(cs!, $"REVOKE ALL ON DATABASE {n} FROM PUBLIC; GRANT CONNECT, TEMP ON DATABASE {n} TO admon_ingest; GRANT CONNECT ON DATABASE {n} TO admon_panel"); }
        NpgsqlDataSource Db(string role, string suffix = "") => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(cs) { Database = name + suffix, Username = "admon_" + role, MaxPoolSize = 10 }.ConnectionString);
        foreach (var r in new[] { "owner", "ingest", "panel" }) _db[r] = Db(r);
        var m = new PostgresMaintenanceStore(_db["owner"], Db("owner", "_arc")); await m.InitializeAsync(fourEyes, new(12, 24), default);
        return new(new PostgresIngestStore(_db["ingest"]), PostgresDialect.CreatePanelStore(_db["panel"], Db("panel", "_arc")), m);
    }

    protected override async Task Exec(string role, string sql) { await using var c = _db[role].CreateCommand(sql); await c.ExecuteNonQueryAsync(); }
}
