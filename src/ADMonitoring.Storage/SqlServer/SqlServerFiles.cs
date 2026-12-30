using System.Collections.Concurrent;
using System.Data;
using ADMonitoring.Core;
using Dapper;
using Microsoft.Data.SqlClient;

namespace ADMonitoring.Storage.SqlServer;

public sealed class SqlServerFileIngestStore(string cs) : IFileIngestStore
{
    private readonly ConcurrentDictionary<DateOnly, bool> _partitions = new();
    static SqlServerFileIngestStore() => DapperSetup.Apply();

    private static string Sql(string name, Type t) => t == typeof(DateTime) ? "datetime2(6)" : t == typeof(long) ? "bigint" : t == typeof(int) ? "int" : t == typeof(short) ? "smallint" : t == typeof(bool) ? "bit" : t == typeof(byte[]) ? "binary(16)"
        : $"nvarchar({name switch { "path" or "target" => "4000", "process" => "512", "detail" => "max", _ => "256" }}) COLLATE DATABASE_DEFAULT";
    private static readonly string Temp = "CREATE TABLE #batch (" + string.Join(',', FileRows.Columns.Select(c => $"{c.Name} {Sql(c.Name, c.Type)}")) + ")";

    public async Task<bool> IsReadyAsync(CancellationToken ct)
    {
        try { await using var c = await SqlServerMaintenanceStore.Open(cs, ct); return await c.ExecuteScalarAsync<int>("SELECT coalesce(max(version), 0) FROM schema_version") >= SchemaVersion.Files; } catch (SqlException) { return false; }
    }

    public async Task<IngestResult> InsertAsync(IReadOnlyList<FileOp> all, CancellationToken ct)
    {
        var ops = FileRows.Fit(all, DateTime.UtcNow); if (ops.Count == 0) return new(all.Count, 0);
        await using var c = await SqlServerMaintenanceStore.Open(cs, ct);
        foreach (var m in ops.Select(e => new DateOnly(e.Time.Year, e.Time.Month, 1)).Distinct().Where(m => !_partitions.ContainsKey(m)))
        {
            await c.ExecuteAsync(new CommandDefinition("EXEC admon_ensure_partition @month", new { month = m.ToDateTime(default) }, commandTimeout: 120, cancellationToken: ct)); _partitions[m] = true;
        }
        var t = new DataTable(); foreach (var x in FileRows.Columns) t.Columns.Add(x.Name, x.Type);
        foreach (var o in ops) t.Rows.Add([.. FileRows.Columns.Select(x => x.Get(o) ?? DBNull.Value)]);
        await using var tx = (SqlTransaction)await c.BeginTransactionAsync(ct);
        await c.ExecuteAsync(new CommandDefinition("DECLARE @r int; EXEC @r = sp_getapplock @Resource = 'admon_files_ingest', @LockMode = 'Exclusive', @LockTimeout = 100000; IF @r < 0 THROW 51001, 'ADMonitoring: zapis zajęty', 1;", null, tx, 120, cancellationToken: ct));
        await c.ExecuteAsync(Temp, transaction: tx);
        using (var bulk = new SqlBulkCopy(c, SqlBulkCopyOptions.Default, tx) { DestinationTableName = "#batch", BulkCopyTimeout = 300 }) await bulk.WriteToServerAsync(t, ct);
        var n = await c.ExecuteScalarAsync<int>(new CommandDefinition("""
            SET NOCOUNT ON;
            UPDATE s SET last_seen = SYSUTCDATETIME(), last_event_time = CASE WHEN b.t > s.last_event_time THEN b.t ELSE s.last_event_time END FROM file_servers s JOIN (SELECT server, max(time) AS t FROM #batch GROUP BY server) b ON b.server = s.name;
            INSERT INTO file_servers (name, domain, last_seen, last_event_time) SELECT server, max(domain), SYSUTCDATETIME(), max(time) FROM #batch b WHERE NOT EXISTS (SELECT 1 FROM file_servers s WHERE s.name = b.server) GROUP BY server;
            INSERT INTO file_paths (hash, path) SELECT h, max(p) FROM (SELECT path_hash AS h, path AS p FROM #batch UNION ALL SELECT target_hash, target FROM #batch WHERE target_hash IS NOT NULL) x WHERE NOT EXISTS (SELECT 1 FROM file_paths f WHERE f.hash = x.h) GROUP BY h;
            INSERT INTO file_actors (sid, name, domain) SELECT DISTINCT sid, name, actor_domain FROM #batch b WHERE sid IS NOT NULL AND NOT EXISTS (SELECT 1 FROM file_actors a WHERE a.sid = b.sid AND a.name = b.name AND a.domain = b.actor_domain);
            INSERT INTO file_events (time, record_id, path_id, target_id, last_time, server_id, actor_id, repeats, action, success, source_ip, share, process, detail)
            SELECT b.time, b.record_id, p.id, t.id, b.last_time, s.id, a.id, b.repeats, b.action, b.success, b.source_ip, b.share, b.process, b.detail
            FROM #batch b JOIN file_servers s ON s.name = b.server JOIN file_paths p ON p.hash = b.path_hash LEFT JOIN file_paths t ON t.hash = b.target_hash LEFT JOIN file_actors a ON a.sid = b.sid AND a.name = b.name AND a.domain = b.actor_domain
            ORDER BY b.time, b.record_id;
            SELECT @@ROWCOUNT;
            """, null, tx, 300, cancellationToken: ct));
        await c.ExecuteAsync("DROP TABLE #batch", transaction: tx);
        await tx.CommitAsync(ct);
        return new(all.Count, n);
    }

    public async Task SaveStatusAsync(AgentStatus s, CancellationToken ct)
    {
        await using var c = await SqlServerMaintenanceStore.Open(cs, ct);
        await c.ExecuteAsync(new CommandDefinition("""
            MERGE agent_status WITH (HOLDLOCK) AS a USING (SELECT @Agent AS agent) AS n ON a.agent = n.agent
            WHEN MATCHED THEN UPDATE SET version = @Version, sent_at = @SentAt, position = @Position, last_event_time = @LastEventTime, queued_batches = @QueuedBatches, queued_bytes = @QueuedBytes, missing_events = @MissingEvents, rejected_events = @RejectedEvents, certificate_expires = @CertificateExpires
            WHEN NOT MATCHED THEN INSERT (agent, version, sent_at, position, last_event_time, queued_batches, queued_bytes, missing_events, rejected_events, certificate_expires)
                VALUES (@Agent, @Version, @SentAt, @Position, @LastEventTime, @QueuedBatches, @QueuedBytes, @MissingEvents, @RejectedEvents, @CertificateExpires);
            """, s, cancellationToken: ct));
    }
}

public sealed class SqlServerFileMaintenanceStore(string cs) : IFileMaintenanceStore
{
    static SqlServerFileMaintenanceStore() => DapperSetup.Apply();
    public async Task InitializeAsync(RetentionPolicy policy, CancellationToken ct)
    {
        var from = await SqlServerMaintenanceStore.Migrate(cs, "sqlserver/files-", SchemaVersion.Files, ct);
        await using var c = await SqlServerMaintenanceStore.Open(cs, ct);
        if (await c.ExecuteAsync("INSERT INTO retention_policy (id, delete_after_months, updated_at) SELECT 1, @DeleteAfterMonths, SYSUTCDATETIME() WHERE NOT EXISTS (SELECT 1 FROM retention_policy)", policy) > 0)
            await SqlServerMaintenanceStore.Log(cs, "install", $"baza plików, schemat {from}->{SchemaVersion.Files}, usunięcie po {policy.DeleteAfterMonths?.ToString() ?? "-"} mies.", ct);
        else if (from < SchemaVersion.Files) await SqlServerMaintenanceStore.Log(cs, "migrate", $"baza plików, schemat {from}->{SchemaVersion.Files}", ct);
    }
    public Task<bool> IsReadyAsync(CancellationToken ct) => SqlServerMaintenanceStore.Ready(cs, SchemaVersion.Files, ct);
    public async Task EnsurePartitionAsync(DateOnly month, CancellationToken ct) { await using var c = await SqlServerMaintenanceStore.Open(cs, ct); await c.ExecuteAsync("EXEC admon_ensure_partition @month", new { month = month.ToDateTime(default) }, commandTimeout: 120); }
}
