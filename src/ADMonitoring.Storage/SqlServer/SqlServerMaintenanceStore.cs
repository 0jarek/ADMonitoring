using System.Reflection;
using System.Text.RegularExpressions;
using ADMonitoring.Core;
using Dapper;
using Microsoft.Data.SqlClient;

namespace ADMonitoring.Storage.SqlServer;

public sealed partial class SqlServerMaintenanceStore(string main, string archive) : IMaintenanceStore
{
    static SqlServerMaintenanceStore() => DapperSetup.Apply();

    internal static async Task<SqlConnection> Open(string cs, CancellationToken ct) { var c = new SqlConnection(cs); try { await c.OpenAsync(ct); return c; } catch { await c.DisposeAsync(); throw; } }

    public async Task InitializeAsync(RetentionPolicy policy, CancellationToken ct)
    {
        var from = await Migrate(main, "sqlserver/0", SchemaVersion.Main, ct);
        await Migrate(archive, "sqlserver/archive-", SchemaVersion.Archive, ct);
        await using var c = await Open(main, ct);
        if (await c.ExecuteAsync("INSERT INTO retention_policy (id, archive_after_months, delete_after_months, updated_at) SELECT 1, @ArchiveAfterMonths, @DeleteAfterMonths, SYSUTCDATETIME() WHERE NOT EXISTS (SELECT 1 FROM retention_policy)", policy) > 0)
            await LogAsync("install", $"schemat {from}->{SchemaVersion.Main}, archiwum po {policy.ArchiveAfterMonths?.ToString() ?? "-"} mies., usunięcie po {policy.DeleteAfterMonths?.ToString() ?? "-"} mies.", ct);
        else if (from < SchemaVersion.Main) await LogAsync("migrate", $"schemat {from}->{SchemaVersion.Main}", ct);
    }

    [GeneratedRegex(@"^GO\s*$", RegexOptions.Multiline)] private static partial Regex Go();

    internal static async Task<int> Migrate(string cs, string prefix, int target, CancellationToken ct)
    {
        await using var c = await Open(cs, ct); await using var tx = await c.BeginTransactionAsync(ct);
        await c.ExecuteAsync("SET XACT_ABORT ON; EXEC sp_getapplock @Resource = 'admon_schema', @LockMode = 'Exclusive', @LockTimeout = 60000; IF OBJECT_ID('schema_version') IS NULL CREATE TABLE schema_version (version int PRIMARY KEY, applied_at datetime2(6) NOT NULL DEFAULT SYSUTCDATETIME())", transaction: tx);
        var current = await c.ExecuteScalarAsync<int>("SELECT coalesce(max(version), 0) FROM schema_version", transaction: tx);
        var asm = Assembly.GetExecutingAssembly();
        foreach (var n in asm.GetManifestResourceNames().Where(n => n.StartsWith(prefix, StringComparison.Ordinal)).Order(StringComparer.Ordinal))
        {
            var v = int.Parse(Path.GetFileNameWithoutExtension(n).Split('-')[^1]);
            if (v <= current || v > target) continue;
            using var r = new StreamReader(asm.GetManifestResourceStream(n)!);
            foreach (var batch in Go().Split(await r.ReadToEndAsync(ct)).Where(b => !string.IsNullOrWhiteSpace(b))) await c.ExecuteAsync(batch, transaction: tx, commandTimeout: 0);
            await c.ExecuteAsync("INSERT INTO schema_version (version) VALUES (@v)", new { v }, tx);
        }
        await tx.CommitAsync(ct);
        return current;
    }

    public async Task EnsurePartitionAsync(DateOnly month, CancellationToken ct) { await using var c = await Open(main, ct); await Ensure(c, month); }
    private static Task Ensure(SqlConnection c, DateOnly month, SqlTransaction? tx = null) => c.ExecuteAsync("EXEC admon_ensure_partition @month", new { month = month.ToDateTime(default) }, tx, 120);

    public async Task<RetentionPolicy> PolicyAsync(CancellationToken ct) { await using var c = await Open(main, ct); return await c.QuerySingleAsync<RetentionPolicy>("SELECT archive_after_months, delete_after_months FROM retention_policy"); }

    public async Task<IReadOnlyList<DateOnly>> MonthsAsync(bool inArchive, CancellationToken ct)
    {
        await using var c = await Open(inArchive ? archive : main, ct);
        var starts = await c.QueryAsync<DateTime>("""
            SELECT CAST(v.value AS datetime2(6)) FROM sys.partition_range_values v JOIN sys.partition_functions f ON f.function_id = v.function_id AND f.name = 'pf_events'
            JOIN sys.partitions p ON p.object_id = OBJECT_ID('events') AND p.index_id = 1 AND p.partition_number = v.boundary_id + 1 WHERE p.rows > 0 ORDER BY 1
            """);
        return [.. starts.Select(DateOnly.FromDateTime)];
    }

    private const string InMonth = "time >= @from AND time < @to";
    private static object Range(DateOnly m) => new { from = m.ToDateTime(default), to = m.AddMonths(1).ToDateTime(default) };
    // numer partycji liczy baza; granice miesiąca gwarantuje wcześniejsze admon_ensure_partition
    private static Task Truncate(SqlConnection c, SqlTransaction tx, DateOnly m) => c.ExecuteAsync("DECLARE @n int = $PARTITION.pf_events(CAST(@from AS datetime2(6))); TRUNCATE TABLE events WITH (PARTITIONS (@n))", new { from = m.ToDateTime(default) }, tx, 300);

    public async Task<long> ArchiveMonthAsync(DateOnly month, CancellationToken ct)
    {
        await using var src = await Open(main, ct); await Ensure(src, month);
        await using var dst = await Open(archive, ct); await Ensure(dst, month);
        await using var stx = (SqlTransaction)await src.BeginTransactionAsync(ct); await using var dtx = (SqlTransaction)await dst.BeginTransactionAsync(ct);
        // do końca transakcji nikt nie dopisuje (agent trzyma kolejkę u siebie), czytać można
        var count = await src.ExecuteScalarAsync<long>($"SELECT count_big(*) FROM events WITH (TABLOCK, HOLDLOCK) WHERE {InMonth}", Range(month), stx, 0);
        var cols = string.Join(',', await src.QueryAsync<string>("SELECT name FROM sys.columns WHERE object_id = OBJECT_ID('events') ORDER BY column_id", transaction: stx));
        await dst.ExecuteAsync($"SELECT TOP 0 {cols} INTO #incoming FROM events", transaction: dtx);
        await using (var cmd = new SqlCommand($"SELECT {cols} FROM events WHERE {InMonth}", src, stx) { CommandTimeout = 0 })
        {
            cmd.Parameters.Add("@from", System.Data.SqlDbType.DateTime2).Value = month.ToDateTime(default); cmd.Parameters.Add("@to", System.Data.SqlDbType.DateTime2).Value = month.AddMonths(1).ToDateTime(default);
            await using var read = await cmd.ExecuteReaderAsync(System.Data.CommandBehavior.SequentialAccess, ct);
            using var bulk = new SqlBulkCopy(dst, SqlBulkCopyOptions.Default, dtx) { DestinationTableName = "#incoming", BulkCopyTimeout = 0, EnableStreaming = true };
            await bulk.WriteToServerAsync(read, ct);
        }
        await dst.ExecuteAsync($"INSERT INTO events ({cols}) SELECT {cols} FROM #incoming", transaction: dtx, commandTimeout: 0);
        // sprawdzamy zawartość, nie tylko liczbę: każdy event musi być w archiwum z identycznym XML
        var ok = await dst.ExecuteScalarAsync<long>("SELECT count_big(*) FROM #incoming i JOIN events e ON e.time = i.time AND e.computer = i.computer AND e.channel = i.channel AND e.record_id = i.record_id WHERE e.xml COLLATE Latin1_General_BIN2 = i.xml COLLATE Latin1_General_BIN2 AND e.data COLLATE Latin1_General_BIN2 = i.data COLLATE Latin1_General_BIN2", transaction: dtx, commandTimeout: 0);
        if (ok != count) throw new InvalidOperationException($"Archiwizacja {month:yyyy-MM}: w archiwum {ok} z {count} eventów. Nic nie zostało usunięte.");
        await dtx.CommitAsync(ct);          // najpierw trwałe archiwum, potem usunięcie z głównej bazy
        await Truncate(src, stx, month); await src.ExecuteAsync("DELETE FROM event_hourly WHERE hour >= @from AND hour < @to", Range(month), stx, 0);
        await stx.CommitAsync(ct);
        return count;
    }

    public Task LogAsync(string operation, string details, CancellationToken ct) => WriteLogAsync(main, operation, details, ct);

    internal static async Task WriteLogAsync(string cs, string operation, string details, CancellationToken ct, Func<SqlConnection, System.Data.Common.DbTransaction, Task>? change = null)
    {
        await using var c = await Open(cs, ct); await using var tx = await c.BeginTransactionAsync(ct);
        if (change is not null) await change(c, tx);
        var last = await c.QueryFirstOrDefaultAsync<(long Id, string Hash)>("SELECT TOP 1 id, hash FROM maintenance_log WITH (TABLOCKX, HOLDLOCK) ORDER BY id DESC", transaction: tx);
        var now = new DateTime(DateTime.UtcNow.Ticks / 10 * 10, DateTimeKind.Utc);      // baza trzyma mikrosekundy
        var (id, prev) = (last.Id + 1, last.Hash ?? "");
        await c.ExecuteAsync("INSERT INTO maintenance_log (id, time, operation, details, previous_hash, hash) VALUES (@id, @now, @operation, @details, @prev, @hash)",
            new { id, now, operation, details, prev, hash = LogChain.Hash(id, now, operation, details, null, prev) }, tx);
        await tx.CommitAsync(ct);
    }
}

/// <summary>Polecenie „purge” na koncie z rolą admon_purge: może tylko policzyć i usunąć całe miesiące, zmienić politykę i dopisać do dziennika.</summary>
public sealed class SqlServerPurgeStore(string main, string? archive) : IPurgeStore
{
    static SqlServerPurgeStore() => DapperSetup.Apply();
    private Task<SqlConnection> Open(bool inArchive, CancellationToken ct) => SqlServerMaintenanceStore.Open(inArchive ? archive! : main, ct);
    public async Task<RetentionPolicy> PolicyAsync(CancellationToken ct) { await using var c = await Open(false, ct); return await c.QuerySingleAsync<RetentionPolicy>("SELECT archive_after_months, delete_after_months FROM retention_policy"); }
    public Task SetPolicyAsync(RetentionPolicy p, string operation, string details, CancellationToken ct) => SqlServerMaintenanceStore.WriteLogAsync(main, operation, details, ct, (c, tx) => c.ExecuteAsync("EXEC admon_set_policy @ArchiveAfterMonths, @DeleteAfterMonths", p, tx));
    public async Task<IReadOnlyList<MonthCount>> MonthsAsync(bool inArchive, CancellationToken ct) { if (inArchive && archive is null) return []; await using var c = await Open(inArchive, ct); return [.. (await c.QueryAsync<(DateTime M, long N)>("EXEC admon_purge_months")).Select(x => new MonthCount(DateOnly.FromDateTime(x.M), x.N))]; }
    public async Task<long> DropMonthAsync(DateOnly month, bool inArchive, CancellationToken ct) { await using var c = await Open(inArchive, ct); return await c.ExecuteScalarAsync<long>("EXEC admon_purge_month @month", new { month = month.ToDateTime(default) }, commandTimeout: 0); }
    public Task LogAsync(string operation, string details, CancellationToken ct) => SqlServerMaintenanceStore.WriteLogAsync(main, operation, details, ct);
}
