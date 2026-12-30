using ADMonitoring.Core;
using ADMonitoring.Storage.Postgres;
using Npgsql;

namespace ADMonitoring.Tests;

public sealed class PostgresStoreTests : StoreContract, IAsyncLifetime
{
    // pula połączeń żyje, dopóki nie zwolni się źródła; bez tego pełny przebieg zużywał wszystkie połączenia bazy
    private readonly List<NpgsqlDataSource> _all = [];
    private NpgsqlDataSource Open(string cs, string db, string role) { var d = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(cs) { Database = db, Username = "admon_" + role, MaxPoolSize = 10 }.ConnectionString); _all.Add(d); return d; }
    public Task InitializeAsync() => Task.CompletedTask;
    public async Task DisposeAsync() { foreach (var d in _all) await d.DisposeAsync(); }

    private static readonly SemaphoreSlim Roles = new(1);
    private static bool _roles;
    private readonly Dictionary<string, NpgsqlDataSource> _db = [];

    private static async Task Run(string cs, string sql) { await using var d = NpgsqlDataSource.Create(cs); await using var c = d.CreateCommand(sql); await c.ExecuteNonQueryAsync(); }

    private string _name = "";
    private static async Task NewDb(string cs, string n) { await Run(cs, $"CREATE DATABASE {n} OWNER admon_owner"); await Run(cs, $"REVOKE ALL ON DATABASE {n} FROM PUBLIC; GRANT CONNECT, TEMP ON DATABASE {n} TO admon_ingest; GRANT CONNECT ON DATABASE {n} TO admon_panel, \"srv01$\""); }

    protected override async Task<FileStores> CreateFiles()
    {
        var s = await Create(); var cs = Environment.GetEnvironmentVariable("ADMON_TEST_POSTGRES")!; await NewDb(cs, _name + "_fil");
        foreach (var r in new[] { "owner", "ingest", "panel", "purge", "maintenance" }) _db["files-" + r] = Open(cs, _name + "_fil", r);
        var m = new PostgresFileMaintenanceStore(_db["files-owner"]); await m.InitializeAsync(new(null, 12), default); await m.InitializeAsync(new(null, 12), default);
        return new(s.Panel, new PostgresFileIngestStore(_db["files-ingest"]), PostgresDialect.CreateFileStore(_db["files-panel"]), new PostgresPurgeStore(_db["files-purge"], null));
    }

    protected override async Task<Stores> Create()
    {
        var cs = Environment.GetEnvironmentVariable("ADMON_TEST_POSTGRES"); Skip.If(cs is null, "brak ADMON_TEST_POSTGRES (zob. tests/run.sh)");
        await Roles.WaitAsync(); try { if (!_roles) { await Run(cs!, "CREATE ROLE admon_owner LOGIN; CREATE ROLE admon_ingest LOGIN; CREATE ROLE admon_panel LOGIN; CREATE ROLE admon_purge LOGIN; CREATE ROLE admon_maintenance LOGIN; CREATE ROLE \"srv01$\" LOGIN IN ROLE admon_purge"); _roles = true; } } finally { Roles.Release(); }
        var name = $"t_{Guid.NewGuid():N}";
        foreach (var n in new[] { name, name + "_arc" }) await NewDb(cs!, n);
        _name = name;
        NpgsqlDataSource Db(string role, string suffix = "") => Open(cs!, name + suffix, role);
        foreach (var r in new[] { "owner", "ingest", "panel", "purge", "maintenance" }) _db[r] = Db(r);
        _db["archive"] = Db("owner", "_arc");
        _db["archive-purge"] = Db("purge", "_arc"); _db["archive-maintenance"] = Db("maintenance", "_arc"); var m = new PostgresMaintenanceStore(_db["maintenance"], _db["archive-maintenance"]);
        var schema = new PostgresMaintenanceStore(_db["owner"], _db["archive"]); await Before(name); await schema.InitializeAsync(new(12, 24), default);
        return new(new PostgresIngestStore(_db["ingest"]), PostgresDialect.CreatePanelStore(_db["panel"], Db("panel", "_arc")), m, new PostgresPurgeStore(_db["purge"], _db["archive-purge"]), schema);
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

    private bool _old;
    // stan z wersji 1.12: schemat 9 i 3, dziennik prowadzony przez program
    private async Task Before(string name)
    {
        if (!_old) return; await PostgresMaintenanceStore.Migrate(_db["owner"], "postgres/0", 9, default); await PostgresMaintenanceStore.Migrate(_db["archive"], "postgres/archive-", 3, default);
        await Exec("owner", $"INSERT INTO retention_policy (id, archive_after_months, delete_after_months, updated_at) VALUES (1, 6, NULL, now()); INSERT INTO maintenance_log (id, time, operation, details, previous_hash, hash) VALUES (1, '2026-01-02 03:04:05Z', 'install', 'zażółć', '', '{LogChain.Hash(1, T0Log, "install", "zażółć", null, "")}')");
    }
    protected override Task<Stores> CreateOld() { _old = true; return Create(); }
    protected override async Task<IPurgeStore> Machine() { var cs = Environment.GetEnvironmentVariable("ADMON_TEST_POSTGRES")!; var d = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(cs) { Database = _name, Username = "srv01$" }.ConnectionString); _all.Add(d); _db["machine"] = d; await Task.CompletedTask; return new PostgresPurgeStore(d, null); }
    protected override string Purger => "admon_purge";
}
