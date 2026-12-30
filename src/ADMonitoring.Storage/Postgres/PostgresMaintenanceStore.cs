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
            await Log(main, "install", $"schemat {from}->{SchemaVersion.Main}, archiwum po {policy.ArchiveAfterMonths?.ToString() ?? "-"} mies., usunięcie po {policy.DeleteAfterMonths?.ToString() ?? "-"} mies.", ct);
        else if (from < SchemaVersion.Main) await Log(main, "migrate", $"schemat {from}->{SchemaVersion.Main}", ct);
    }
    internal static async Task Log(NpgsqlDataSource db, string operation, string details, CancellationToken ct) { await using var c = await db.OpenConnectionAsync(ct); await c.ExecuteAsync("SELECT admon_log(@operation, @details)", new { operation, details }); }
    public async Task<bool> IsReadyAsync(CancellationToken ct) => await Ready(main, SchemaVersion.Main, ct) && await Ready(archive, SchemaVersion.Archive, ct);
    internal static async Task<bool> Ready(NpgsqlDataSource db, int version, CancellationToken ct) { try { await using var c = await db.OpenConnectionAsync(ct); return await c.ExecuteScalarAsync<int>("SELECT coalesce(max(version), 0) FROM schema_version") >= version; } catch (NpgsqlException) { return false; } }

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

    public async Task<long> ArchiveMonthAsync(DateOnly month, CancellationToken ct)
    {
        var next = month.AddMonths(1);
        await using var src = await main.OpenConnectionAsync(ct); await using var stx = await src.BeginTransactionAsync(ct);
        // blokuje miesiąc do końca transakcji; baza odmówi, gdy miesiąc nie podlega jeszcze archiwizacji
        var count = await src.ExecuteScalarAsync<long>("SELECT admon_archive_begin(@month::date)", new { month = month.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) }, commandTimeout: 0);

        await using var dst = await archive.OpenConnectionAsync(ct); await using var dtx = await dst.BeginTransactionAsync(ct);
        await dst.ExecuteAsync("SELECT admon_ensure_partition(@month::date)", new { month = month.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) });
        var cols = string.Join(',', await src.QueryAsync<string>("SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'events' ORDER BY ordinal_position"));
        await dst.ExecuteAsync("CREATE TEMP TABLE incoming (LIKE events INCLUDING DEFAULTS) ON COMMIT DROP");
        await using (var read = await src.BeginRawBinaryCopyAsync($"COPY (SELECT {cols} FROM events WHERE time >= '{month:yyyy-MM-dd} 00:00+00' AND time < '{next:yyyy-MM-dd} 00:00+00') TO STDOUT (FORMAT BINARY)", ct))
        await using (var write = await dst.BeginRawBinaryCopyAsync($"COPY incoming ({cols}) FROM STDIN (FORMAT BINARY)", ct))
            await read.CopyToAsync(write, 1 << 20, ct);
        await dst.ExecuteAsync($"INSERT INTO events ({cols}) SELECT {cols} FROM incoming ON CONFLICT DO NOTHING", commandTimeout: 0);
        // sprawdzamy zawartość, nie tylko liczbę: każdy event musi być w archiwum z identycznym XML
        var ok = await dst.ExecuteScalarAsync<long>("SELECT count(*) FROM incoming i JOIN events e USING (time, computer, channel, record_id) WHERE e.xml = i.xml AND e.data = i.data", commandTimeout: 0);
        if (ok != count) throw new InvalidOperationException($"Archiwizacja {month:yyyy-MM}: w archiwum {ok} z {count} eventów. Nic nie zostało usunięte.");
        await dtx.CommitAsync(ct);          // najpierw trwałe archiwum, potem usunięcie z głównej bazy
        await src.ExecuteAsync("SELECT admon_archive_finish(@month::date, @count)", new { month = month.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), count }, commandTimeout: 0);
        await stx.CommitAsync(ct);
        return count;
    }
}

/// <summary>Polecenie „purge” na roli admon_purge: może tylko policzyć i usunąć całe miesiące oraz zmienić politykę; dziennik prowadzi baza.</summary>
public sealed class PostgresPurgeStore(NpgsqlDataSource main, NpgsqlDataSource? archive) : IPurgeStore
{
    static PostgresPurgeStore() => DapperSetup.Apply();
    // baza plików nie ma archiwum
    private NpgsqlDataSource Db(bool inArchive) => inArchive ? archive! : main;
    private async Task<T?> One<T>(NpgsqlDataSource db, string sql, object? p, CancellationToken ct) { await using var c = await db.OpenConnectionAsync(ct); return await c.QuerySingleAsync<T>(sql, p, commandTimeout: 0); }
    public async Task<string> WhoAsync(CancellationToken ct) => (await One<string>(main, "SELECT admon_person()", null, ct))!;
    public async Task<RetentionPolicy> PolicyAsync(CancellationToken ct) => (await One<RetentionPolicy>(main, "SELECT archive_after_months, delete_after_months FROM retention_policy", null, ct))!;
    public Task SetPolicyAsync(RetentionPolicy p, string reason, CancellationToken ct) => One<object>(main, "SELECT admon_set_policy(@ArchiveAfterMonths, @DeleteAfterMonths, @reason)::text", new { p.ArchiveAfterMonths, p.DeleteAfterMonths, reason }, ct);
    public async Task<IReadOnlyList<MonthCount>> MonthsAsync(bool inArchive, CancellationToken ct) { if (inArchive && archive is null) return []; await using var c = await Db(inArchive).OpenConnectionAsync(ct); return [.. (await c.QueryAsync<(DateTime M, long N)>("SELECT month::timestamp, events FROM admon_purge_months() ORDER BY 1", commandTimeout: 0)).Select(x => new MonthCount(DateOnly.FromDateTime(x.M), x.N))]; }
    public Task<long> DropMonthAsync(DateOnly month, bool inArchive, string reason, CancellationToken ct) => One<long>(Db(inArchive), "SELECT admon_purge_month(@month::date, @reason)", new { month = month.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), reason }, ct);
    public Task NoteAsync(string details, CancellationToken ct) => One<object>(main, "SELECT admon_purge_note(@details)::text", new { details }, ct);
}
