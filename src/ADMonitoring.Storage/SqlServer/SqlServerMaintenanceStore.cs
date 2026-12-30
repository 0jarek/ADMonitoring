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
            await Log(main, "install", $"schemat {from}->{SchemaVersion.Main}, archiwum po {policy.ArchiveAfterMonths?.ToString() ?? "-"} mies., usunięcie po {policy.DeleteAfterMonths?.ToString() ?? "-"} mies.", ct);
        else if (from < SchemaVersion.Main) await Log(main, "migrate", $"schemat {from}->{SchemaVersion.Main}", ct);
    }

    internal static async Task Log(string cs, string operation, string details, CancellationToken ct) { await using var c = await Open(cs, ct); await c.ExecuteAsync("EXEC admon_log @operation, @details", new { operation, details }); }
    public async Task<bool> IsReadyAsync(CancellationToken ct) => await Ready(main, SchemaVersion.Main, ct) && await Ready(archive, SchemaVersion.Archive, ct);
    internal static async Task<bool> Ready(string cs, int version, CancellationToken ct) { try { await using var c = await Open(cs, ct); return await c.ExecuteScalarAsync<int>("SELECT coalesce(max(version), 0) FROM schema_version") >= version; } catch (SqlException) { return false; } }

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
        return [.. (await c.QueryAsync<(DateTime M, long N)>("EXEC admon_purge_months", commandTimeout: 0)).Select(x => DateOnly.FromDateTime(x.M))];
    }

    private const string InMonth = "time >= @from AND time < @to";

    public async Task<long> ArchiveMonthAsync(DateOnly month, CancellationToken ct)
    {
        await using var src = await Open(main, ct); await Ensure(src, month);
        await using var dst = await Open(archive, ct); await Ensure(dst, month);
        await using var stx = (SqlTransaction)await src.BeginTransactionAsync(ct); await using var dtx = (SqlTransaction)await dst.BeginTransactionAsync(ct);
        // blokuje dopisywanie do końca transakcji; baza odmówi, gdy miesiąc nie podlega jeszcze archiwizacji
        var count = await src.ExecuteScalarAsync<long>("EXEC admon_archive_begin @month", new { month = month.ToDateTime(default) }, stx, 0);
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
        await src.ExecuteAsync("EXEC admon_archive_finish @month, @count", new { month = month.ToDateTime(default), count }, stx, 0);
        await stx.CommitAsync(ct);
        return count;
    }
}

/// <summary>Polecenie „purge” na koncie Windows osoby z rolą admon_purge: może tylko policzyć i usunąć całe miesiące oraz zmienić politykę; dziennik prowadzi baza.</summary>
public sealed class SqlServerPurgeStore(string main, string? archive) : IPurgeStore
{
    static SqlServerPurgeStore() => DapperSetup.Apply();
    private Task<SqlConnection> Open(bool inArchive, CancellationToken ct) => SqlServerMaintenanceStore.Open(inArchive ? archive! : main, ct);
    private async Task Run(string sql, object p, CancellationToken ct) { await using var c = await Open(false, ct); await c.ExecuteAsync(sql, p); }
    public async Task<string> WhoAsync(CancellationToken ct) { await using var c = await Open(false, ct); return (await c.ExecuteScalarAsync<string>("DECLARE @w nvarchar(256); EXEC admon_person @w OUTPUT; SELECT @w"))!; }
    public async Task<RetentionPolicy> PolicyAsync(CancellationToken ct) { await using var c = await Open(false, ct); return await c.QuerySingleAsync<RetentionPolicy>("SELECT archive_after_months, delete_after_months FROM retention_policy"); }
    public Task SetPolicyAsync(RetentionPolicy p, string reason, CancellationToken ct) => Run("EXEC admon_set_policy @ArchiveAfterMonths, @DeleteAfterMonths, @reason", new { p.ArchiveAfterMonths, p.DeleteAfterMonths, reason }, ct);
    public async Task<IReadOnlyList<MonthCount>> MonthsAsync(bool inArchive, CancellationToken ct) { if (inArchive && archive is null) return []; await using var c = await Open(inArchive, ct); return [.. (await c.QueryAsync<(DateTime M, long N)>("EXEC admon_purge_months")).Select(x => new MonthCount(DateOnly.FromDateTime(x.M), x.N))]; }
    public async Task<long> DropMonthAsync(DateOnly month, bool inArchive, string reason, CancellationToken ct) { await using var c = await Open(inArchive, ct); return await c.ExecuteScalarAsync<long>("EXEC admon_purge_month @month, @reason", new { month = month.ToDateTime(default), reason }, commandTimeout: 0); }
    public Task NoteAsync(string details, CancellationToken ct) => Run("EXEC admon_purge_note @details", new { details }, ct);
}
