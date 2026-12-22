using System.Reflection;
using ADMonitoring.Core;
using Dapper;
using Npgsql;

namespace ADMonitoring.Storage.Postgres;

public sealed class PostgresMaintenanceStore(NpgsqlDataSource main, NpgsqlDataSource archive) : IMaintenanceStore
{
    private const long Lock = 280382164814;
    static PostgresMaintenanceStore() => DapperSetup.Apply();

    public async Task InitializeAsync(bool fourEyes, RetentionPolicy policy, CancellationToken ct)
    {
        var from = await Migrate(main, "postgres/0", SchemaVersion.Main, ct);
        await Migrate(archive, "postgres/archive-", SchemaVersion.Archive, ct);
        await using var c = await main.OpenConnectionAsync(ct);
        // wartość z instalacji: kolejne uruchomienia z inną konfiguracją niczego nie zmienią
        await c.ExecuteAsync("INSERT INTO install_settings (key, value) VALUES ('four_eyes', @v) ON CONFLICT DO NOTHING", new { v = fourEyes ? "on" : "off" });
        if (await c.ExecuteAsync("INSERT INTO retention_policy (id, archive_after_months, delete_after_months, updated_at) VALUES (1, @ArchiveAfterMonths, @DeleteAfterMonths, now()) ON CONFLICT DO NOTHING", policy) > 0)
            await LogAsync("install", $"schemat {from}->{SchemaVersion.Main}, dwóch administratorów: {(fourEyes ? "tak" : "NIE")}, archiwum po {policy.ArchiveAfterMonths?.ToString() ?? "-"} mies., usunięcie po {policy.DeleteAfterMonths?.ToString() ?? "-"} mies.", null, ct);
        else if (from < SchemaVersion.Main) await LogAsync("migrate", $"schemat {from}->{SchemaVersion.Main}", null, ct);
    }

    private static async Task<int> Migrate(NpgsqlDataSource db, string prefix, int target, CancellationToken ct)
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
            await using (var cmd = new NpgsqlCommand(await r.ReadToEndAsync(ct), c)) await cmd.ExecuteNonQueryAsync(ct);
            await c.ExecuteAsync("INSERT INTO schema_version (version) VALUES (@v)", new { v });
        }
        await tx.CommitAsync(ct);
        return current;
    }

    public async Task<bool> FourEyesAsync(CancellationToken ct) { await using var c = await main.OpenConnectionAsync(ct); return await c.ExecuteScalarAsync<string>("SELECT value FROM install_settings WHERE key = 'four_eyes'") != "off"; }

    public async Task EnsurePartitionAsync(DateOnly month, CancellationToken ct)
    {
        await using var cmd = main.CreateCommand("SELECT admon_ensure_partition($1)"); cmd.Parameters.Add(new() { Value = month });
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<RetentionPolicy> PolicyAsync(CancellationToken ct) { await using var c = await main.OpenConnectionAsync(ct); return await c.QuerySingleAsync<RetentionPolicy>("SELECT archive_after_months, delete_after_months FROM retention_policy"); }

    public async Task SetPolicyAsync(RetentionPolicy p, string? requestId, CancellationToken ct)
    {
        await using var c = await main.OpenConnectionAsync(ct);
        await c.ExecuteAsync("UPDATE retention_policy SET archive_after_months = @ArchiveAfterMonths, delete_after_months = @DeleteAfterMonths, updated_at = now(), request_id = @requestId", new { p.ArchiveAfterMonths, p.DeleteAfterMonths, requestId });
    }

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
        await src.ExecuteAsync($"DROP TABLE {part}");
        await stx.CommitAsync(ct);
        return count;
    }

    public async Task<long> DropMonthAsync(DateOnly month, bool inArchive, CancellationToken ct)
    {
        await using var c = await (inArchive ? archive : main).OpenConnectionAsync(ct); await using var tx = await c.BeginTransactionAsync(ct);
        var n = await c.ExecuteScalarAsync<long>($"SELECT count(*) FROM {Part(month)}", commandTimeout: 0);
        await c.ExecuteAsync($"DROP TABLE {Part(month)}"); await tx.CommitAsync(ct);
        return n;
    }

    public async Task<IReadOnlyList<MaintenanceRequest>> ApprovedRequestsAsync(CancellationToken ct) { await using var c = await main.OpenConnectionAsync(ct); return (await c.QueryAsync<MaintenanceRequest>("SELECT * FROM maintenance_requests WHERE status = 'approved' ORDER BY requested_at")).AsList(); }
    public async Task FinishRequestAsync(string id, bool ok, string result, CancellationToken ct) { await using var c = await main.OpenConnectionAsync(ct); await c.ExecuteAsync("UPDATE maintenance_requests SET status = @s, result = @result, finished_at = now() WHERE id = @id AND status = 'approved'", new { id, s = ok ? "executed" : "failed", result }); }
    public async Task<int> ExpireRequestsAsync(CancellationToken ct) { await using var c = await main.OpenConnectionAsync(ct); return await c.ExecuteAsync("UPDATE maintenance_requests SET status = 'expired', finished_at = now() WHERE status = 'pending' AND expires_at < now()"); }

    public async Task LogAsync(string operation, string details, string? requestId, CancellationToken ct)
    {
        await using var c = await main.OpenConnectionAsync(ct); await using var tx = await c.BeginTransactionAsync(ct);
        await c.ExecuteAsync("LOCK TABLE maintenance_log IN EXCLUSIVE MODE");
        var last = await c.QueryFirstOrDefaultAsync<(long Id, string Hash)>("SELECT id, hash FROM maintenance_log ORDER BY id DESC LIMIT 1");
        var now = new DateTime(DateTime.UtcNow.Ticks / 10 * 10, DateTimeKind.Utc);      // baza trzyma mikrosekundy
        var (id, prev) = (last.Id + 1, last.Hash ?? "");
        await c.ExecuteAsync("INSERT INTO maintenance_log (id, time, operation, details, request_id, previous_hash, hash) VALUES (@id, @now, @operation, @details, @requestId, @prev, @hash)",
            new { id, now, operation, details, requestId, prev, hash = LogChain.Hash(id, now, operation, details, requestId, prev) });
        await tx.CommitAsync(ct);
    }
}
