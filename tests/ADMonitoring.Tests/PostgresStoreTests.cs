using ADMonitoring.Core;
using ADMonitoring.Storage.Postgres;
using Npgsql;

namespace ADMonitoring.Tests;

public sealed class PostgresStoreTests : StoreContract
{
    private static readonly SemaphoreSlim Roles = new(1);
    private static bool _roles;
    private readonly Dictionary<string, NpgsqlDataSource> _db = [];

    private static async Task Run(string cs, string sql) { await using var d = NpgsqlDataSource.Create(cs); await using var c = d.CreateCommand(sql); await c.ExecuteNonQueryAsync(); }

    protected override async Task<Stores> Create()
    {
        var cs = Environment.GetEnvironmentVariable("ADMON_TEST_POSTGRES"); Skip.If(cs is null, "brak ADMON_TEST_POSTGRES (zob. tests/run.sh)");
        await Roles.WaitAsync(); try { if (!_roles) { await Run(cs!, "CREATE ROLE admon_owner LOGIN; CREATE ROLE admon_ingest LOGIN; CREATE ROLE admon_panel LOGIN; CREATE ROLE admon_purge LOGIN"); _roles = true; } } finally { Roles.Release(); }
        var name = $"t_{Guid.NewGuid():N}";
        foreach (var n in new[] { name, name + "_arc" }) { await Run(cs!, $"CREATE DATABASE {n} OWNER admon_owner"); await Run(cs!, $"REVOKE ALL ON DATABASE {n} FROM PUBLIC; GRANT CONNECT, TEMP ON DATABASE {n} TO admon_ingest; GRANT CONNECT ON DATABASE {n} TO admon_panel"); }
        NpgsqlDataSource Db(string role, string suffix = "") => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(cs) { Database = name + suffix, Username = "admon_" + role, MaxPoolSize = 10 }.ConnectionString);
        foreach (var r in new[] { "owner", "ingest", "panel", "purge" }) _db[r] = Db(r);
        _db["archive"] = Db("owner", "_arc");
        var m = new PostgresMaintenanceStore(_db["owner"], Db("owner", "_arc")); await m.InitializeAsync(new(12, 24), default);
        return new(new PostgresIngestStore(_db["ingest"]), PostgresDialect.CreatePanelStore(_db["panel"], Db("panel", "_arc")), m, new PostgresPurgeStore(_db["purge"], Db("purge", "_arc")));
    }

    // panel czyta eventy według id: paczka z wyższymi numerami nie może być widoczna przed paczką z niższymi, bo tamta by przepadła
    [SkippableFact]
    public async Task Batches_are_committed_in_id_order()
    {
        var s = await Create(); await s.Ingest.InsertAsync([EventParser.Parse(ParserTests.Xml(4728), new())!], default);
        await using var c = await _db["ingest"].OpenConnectionAsync(); await using var tx = await c.BeginTransactionAsync();
        await using (var l = new NpgsqlCommand($"SELECT pg_advisory_xact_lock({PostgresIngestStore.InsertLock})", c)) await l.ExecuteNonQueryAsync();
        var second = s.Ingest.InsertAsync([EventParser.Parse(ParserTests.Xml(4728), new())! with { RecordId = 99 }], default);
        await Task.Delay(700); Assert.False(second.IsCompleted);
        await tx.CommitAsync(); Assert.Equal(1, (await second).Inserted);
    }

    protected override async Task Exec(string role, string sql) { await using var c = _db[role].CreateCommand(sql); await c.ExecuteNonQueryAsync(); }
}
