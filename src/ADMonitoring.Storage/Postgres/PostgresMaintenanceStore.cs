using System.Reflection;
using ADMonitoring.Core;
using Dapper;
using Npgsql;

namespace ADMonitoring.Storage.Postgres;

public sealed class PostgresMaintenanceStore(NpgsqlDataSource main, NpgsqlDataSource archive) : IMaintenanceStore
{
    private const long Lock = 280382164814;
    static PostgresMaintenanceStore() => DapperSetup.Apply();

    public async Task InitializeAsync(RetentionPolicy policy, CancellationToken ct)
    {
        var from = await Migrate(main, "postgres/0", SchemaVersion.Main, ct);
        await Migrate(archive, "postgres/archive-", SchemaVersion.Archive, ct);
        await using var c = await main.OpenConnectionAsync(ct);
        if (await c.ExecuteAsync("INSERT INTO retention_policy (id, archive_after_months, delete_after_months, updated_at) VALUES (1, @ArchiveAfterMonths, @DeleteAfterMonths, now()) ON CONFLICT DO NOTHING", policy) > 0)
            await LogAsync("install", $"schemat {from}->{SchemaVersion.Main}, archiwum po {policy.ArchiveAfterMonths?.ToString() ?? "-"} mies., usunięcie po {policy.DeleteAfterMonths?.ToString() ?? "-"} mies.", ct);
        else if (from < SchemaVersion.Main) await LogAsync("migrate", $"schemat {from}->{SchemaVersion.Main}", ct);
        foreach (var (db, extra) in new[] { (main, PolicyGrants), (archive, "") }) { await using var g = await db.OpenConnectionAsync(ct); await GrantPurge(g, extra); }
    }

    internal const string PolicyGrants = ", admon_set_policy(integer, integer) TO admon_purge; GRANT SELECT ON retention_policy TO admon_purge; GRANT SELECT, INSERT, UPDATE ON maintenance_log";
    /// <summary>Rolę zakłada osobno haslo-czyszczenia.ps1; UPDATE tylko dla LOCK TABLE, zmianę wpisu i tak blokuje wyzwalacz.</summary>
    internal static Task GrantPurge(NpgsqlConnection c, string extra) =>
        c.ExecuteAsync($"DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'admon_purge') THEN EXECUTE format('GRANT CONNECT ON DATABASE %I TO admon_purge', current_database()); GRANT USAGE ON SCHEMA public TO admon_purge; GRANT EXECUTE ON FUNCTION admon_purge_months(), admon_purge_month(date){extra} TO admon_purge; END IF; END $$");

    internal static async Task<int> Migrate(NpgsqlDataSource db, string prefix, int target, CancellationToken ct)
    {
        await using var c = await db.OpenConnectionAsync(ct); await using var tx = await c.BeginTransactionAsync(ct);
        await c.ExecuteAsync($"SELECT pg_advisory_xact_lock({Lock}); CREATE TABLE IF NOT EXISTS schema_version (version int PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())");
        var current = await c.ExecuteScalarAsync<int>("SELECT coalesce(max(version), 0) FROM schema_version");
        var asm = Assembly.GetExecutingAssembly();
        foreach (var n in asm.GetManifestResourceNames().Where(n => n.StartsWith(prefix, StringComparison.Ordinal)).Order(StringComparer.Ordinal))
        {
            var v = int.Parse(Path.GetFileNameWithoutExtension(n).Split('-')[^1]);
            if (v <= current || v > target) continue;
            using var r = new StreamReader(asm.GetManifestResourceStream(n)!);
            await using (var cmd = new NpgsqlCommand(await r.ReadToEndAsync(ct), c) { CommandTimeout = 0 }) await cmd.ExecuteNonQueryAsync(ct);
            await c.ExecuteAsync("INSERT INTO schema_version (version) VALUES (@v)", new { v });
        }
        await tx.CommitAsync(ct);
        return current;
    }

    public async Task EnsurePartitionAsync(DateOnly month, CancellationToken ct)
    {
        await using var cmd = main.CreateCommand("SELECT admon_ensure_partition($1)"); cmd.Parameters.Add(new() { Value = month });
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<RetentionPolicy> PolicyAsync(CancellationToken ct) { await using var c = await main.OpenConnectionAsync(ct); return await c.QuerySingleAsync<RetentionPolicy>("SELECT archive_after_months, delete_after_months FROM retention_policy"); }

    public async Task<IReadOnlyList<DateOnly>> MonthsAsync(bool inArchive, CancellationToken ct)
    {
        await using var c = await (inArchive ? archive : main).OpenConnectionAsync(ct);
        var names = await c.QueryAsync<string>("SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = 'public.events'::regclass ORDER BY 1");
        return [.. names.Select(n => DateOnly.ParseExact(n["events_".Length..] + "01", "yyyyMMdd"))];
    }

    private static string Part(DateOnly m) => $"events_{m:yyyyMM}";

    public async Task<long> ArchiveMonthAsync(DateOnly month, CancellationToken ct)
    {
        var part = Part(month); var next = month.AddMonths(1);
        await using var src = await main.OpenConnectionAsync(ct); await using var stx = await src.BeginTransactionAsync(ct);
        // od tej chwili nikt nie dopisze do tego miesiąca; spóźniony event poczeka i trafi do nowej partycji
        await src.ExecuteAsync($"LOCK TABLE {part} IN SHARE ROW EXCLUSIVE MODE", commandTimeout: 120);
        var count = await src.ExecuteScalarAsync<long>($"SELECT count(*) FROM {part}", commandTimeout: 0);

        await using var dst = await archive.OpenConnectionAsync(ct); await using var dtx = await dst.BeginTransactionAsync(ct);
        await dst.ExecuteAsync($"CREATE TABLE IF NOT EXISTS {part} PARTITION OF events FOR VALUES FROM ('{month:yyyy-MM-dd} 00:00+00') TO ('{next:yyyy-MM-dd} 00:00+00'); CREATE OR REPLACE TRIGGER no_truncate BEFORE TRUNCATE ON {part} FOR EACH STATEMENT EXECUTE FUNCTION admon_forbid()");
        var cols = string.Join(',', await src.QueryAsync<string>("SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'events' ORDER BY ordinal_position"));
        await dst.ExecuteAsync("CREATE TEMP TABLE incoming (LIKE events INCLUDING DEFAULTS) ON COMMIT DROP");
        await using (var read = await src.BeginRawBinaryCopyAsync($"COPY (SELECT {cols} FROM {part}) TO STDOUT (FORMAT BINARY)", ct))
        await using (var write = await dst.BeginRawBinaryCopyAsync($"COPY incoming ({cols}) FROM STDIN (FORMAT BINARY)", ct))
            await read.CopyToAsync(write, 1 << 20, ct);
        await dst.ExecuteAsync($"INSERT INTO events ({cols}) SELECT {cols} FROM incoming ON CONFLICT DO NOTHING", commandTimeout: 0);
        // sprawdzamy zawartość, nie tylko liczbę: każdy event musi być w archiwum z identycznym XML
        var ok = await dst.ExecuteScalarAsync<long>("SELECT count(*) FROM incoming i JOIN events e USING (time, computer, channel, record_id) WHERE e.xml = i.xml AND e.data = i.data", commandTimeout: 0);
        if (ok != count) throw new InvalidOperationException($"Archiwizacja {month:yyyy-MM}: w archiwum {ok} z {count} eventów. Nic nie zostało usunięte.");
        await dtx.CommitAsync(ct);          // najpierw trwałe archiwum, potem usunięcie z głównej bazy
        await src.ExecuteAsync($"DROP TABLE {part}; DELETE FROM event_hourly WHERE hour >= '{month:yyyy-MM-dd} 00:00+00' AND hour < '{next:yyyy-MM-dd} 00:00+00'", commandTimeout: 0);
        await stx.CommitAsync(ct);
        return count;
    }

    public Task LogAsync(string operation, string details, CancellationToken ct) => WriteLogAsync(main, operation, details, ct);

    internal static async Task WriteLogAsync(NpgsqlDataSource db, string operation, string details, CancellationToken ct, Func<NpgsqlConnection, Task>? change = null)
    {
        await using var c = await db.OpenConnectionAsync(ct); await using var tx = await c.BeginTransactionAsync(ct);
        if (change is not null) await change(c);
        await c.ExecuteAsync("LOCK TABLE maintenance_log IN EXCLUSIVE MODE");
        var last = await c.QueryFirstOrDefaultAsync<(long Id, string Hash)>("SELECT id, hash FROM maintenance_log ORDER BY id DESC LIMIT 1");
        var now = new DateTime(DateTime.UtcNow.Ticks / 10 * 10, DateTimeKind.Utc);      // baza trzyma mikrosekundy
        var (id, prev) = (last.Id + 1, last.Hash ?? "");
        await c.ExecuteAsync("INSERT INTO maintenance_log (id, time, operation, details, previous_hash, hash) VALUES (@id, @now, @operation, @details, @prev, @hash)",
            new { id, now, operation, details, prev, hash = LogChain.Hash(id, now, operation, details, null, prev) });
        await tx.CommitAsync(ct);
    }
}

/// <summary>Polecenie „purge” na roli admon_purge: może tylko policzyć i usunąć całe miesiące, zmienić politykę i dopisać do dziennika.</summary>
public sealed class PostgresPurgeStore(NpgsqlDataSource main, NpgsqlDataSource? archive) : IPurgeStore
{
    static PostgresPurgeStore() => DapperSetup.Apply();
    // baza plików nie ma archiwum
    private NpgsqlDataSource Db(bool inArchive) => inArchive ? archive! : main;
    public async Task<RetentionPolicy> PolicyAsync(CancellationToken ct) { await using var c = await main.OpenConnectionAsync(ct); return await c.QuerySingleAsync<RetentionPolicy>("SELECT archive_after_months, delete_after_months FROM retention_policy"); }
    public Task SetPolicyAsync(RetentionPolicy p, string operation, string details, CancellationToken ct) => PostgresMaintenanceStore.WriteLogAsync(main, operation, details, ct, c => c.ExecuteAsync("SELECT admon_set_policy(@ArchiveAfterMonths, @DeleteAfterMonths)", p));
    public async Task<IReadOnlyList<MonthCount>> MonthsAsync(bool inArchive, CancellationToken ct) { if (inArchive && archive is null) return []; await using var c = await Db(inArchive).OpenConnectionAsync(ct); return [.. (await c.QueryAsync<(DateTime M, long N)>("SELECT month::timestamp, events FROM admon_purge_months() ORDER BY 1", commandTimeout: 0)).Select(x => new MonthCount(DateOnly.FromDateTime(x.M), x.N))]; }
    public async Task<long> DropMonthAsync(DateOnly month, bool inArchive, CancellationToken ct)
    {
        await using var cmd = Db(inArchive).CreateCommand("SELECT admon_purge_month($1)"); cmd.CommandTimeout = 0; cmd.Parameters.Add(new() { Value = month });
        return (long)(await cmd.ExecuteScalarAsync(ct))!;
    }
    public Task LogAsync(string operation, string details, CancellationToken ct) => PostgresMaintenanceStore.WriteLogAsync(main, operation, details, ct);
}
