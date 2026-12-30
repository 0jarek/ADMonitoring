using System.Collections.Concurrent;
using ADMonitoring.Core;
using Dapper;
using Npgsql;
using NpgsqlTypes;

namespace ADMonitoring.Storage.Postgres;

public sealed class PostgresFileIngestStore(NpgsqlDataSource db) : IFileIngestStore
{
    public const long InsertLock = 280382164817;
    private readonly ConcurrentDictionary<DateOnly, bool> _partitions = new();
    static PostgresFileIngestStore() => DapperSetup.Apply();

    private static NpgsqlDbType Type(Type t) => t == typeof(DateTime) ? NpgsqlDbType.TimestampTz : t == typeof(long) ? NpgsqlDbType.Bigint : t == typeof(int) ? NpgsqlDbType.Integer : t == typeof(short) ? NpgsqlDbType.Smallint : t == typeof(bool) ? NpgsqlDbType.Boolean : t == typeof(byte[]) ? NpgsqlDbType.Bytea : NpgsqlDbType.Text;
    private static string Sql(NpgsqlDbType t) => t switch { NpgsqlDbType.TimestampTz => "timestamptz", _ => t.ToString().ToLowerInvariant() };
    private static readonly string Temp = "CREATE TEMP TABLE batch (" + string.Join(',', FileRows.Columns.Select(c => $"{c.Name} {Sql(Type(c.Type))}")) + ") ON COMMIT DROP";

    public async Task<bool> IsReadyAsync(CancellationToken ct)
    {
        try { await using var c = db.CreateCommand("SELECT coalesce(max(version), 0) FROM schema_version"); return (int)(await c.ExecuteScalarAsync(ct))! >= SchemaVersion.Files; } catch (NpgsqlException) { return false; }
    }

    public async Task<IngestResult> InsertAsync(IReadOnlyList<FileOp> all, CancellationToken ct)
    {
        var ops = FileRows.Fit(all, DateTime.UtcNow); if (ops.Count == 0) return new(all.Count, 0);
        try { return new(all.Count, await Insert(ops, ct)); }
        // miesiąc usunięto w międzyczasie poleceniem purge; zakładamy go ponownie
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.CheckViolation) { _partitions.Clear(); return new(all.Count, await Insert(ops, ct)); }
    }

    private async Task<int> Insert(List<FileOp> ops, CancellationToken ct)
    {
        foreach (var m in ops.Select(e => new DateOnly(e.Time.Year, e.Time.Month, 1)).Distinct().Where(m => !_partitions.ContainsKey(m)))
        {
            await using var cmd = db.CreateCommand("SELECT admon_ensure_partition($1)"); cmd.Parameters.Add(new() { Value = m }); await cmd.ExecuteNonQueryAsync(ct); _partitions[m] = true;
        }
        await using var c = await db.OpenConnectionAsync(ct); await using var tx = await c.BeginTransactionAsync(ct);
        await c.ExecuteAsync(new CommandDefinition(Temp, null, tx, cancellationToken: ct));
        await using (var w = await c.BeginBinaryImportAsync($"COPY batch ({string.Join(',', FileRows.Columns.Select(x => x.Name))}) FROM STDIN (FORMAT BINARY)", ct))
        {
            foreach (var o in ops) { await w.StartRowAsync(ct); foreach (var (_, t, get) in FileRows.Columns) if (get(o) is { } v) await w.WriteAsync(v is string s ? s.Replace("\0", "") : v, Type(t), ct); else await w.WriteNullAsync(ct); }
            await w.CompleteAsync(ct);
        }
        // zapisy idą po kolei: panel czyta według id, a słowniki nie mogą się zakleszczyć
        await c.ExecuteAsync(new CommandDefinition($"SELECT pg_advisory_xact_lock({InsertLock})", null, tx, 100, cancellationToken: ct));
        var n = await c.ExecuteScalarAsync<long>(new CommandDefinition("""
            ANALYZE batch;
            INSERT INTO file_servers (name, domain, last_seen, last_event_time) SELECT server, max(domain), now(), max(time) FROM batch GROUP BY server
                ON CONFLICT (name) DO UPDATE SET last_seen = now(), last_event_time = greatest(file_servers.last_event_time, excluded.last_event_time);
            INSERT INTO file_paths (hash, path) SELECT DISTINCT ON (h) h, p FROM (SELECT path_hash AS h, path AS p FROM batch UNION ALL SELECT target_hash, target FROM batch WHERE target_hash IS NOT NULL) x
                WHERE NOT EXISTS (SELECT 1 FROM file_paths f WHERE f.hash = x.h) ORDER BY h ON CONFLICT DO NOTHING;
            INSERT INTO file_actors (sid, name, domain) SELECT DISTINCT sid, name, actor_domain FROM batch b WHERE sid IS NOT NULL AND NOT EXISTS (SELECT 1 FROM file_actors a WHERE a.sid = b.sid AND a.name = b.name AND a.domain = b.actor_domain) ON CONFLICT DO NOTHING;
            """, null, tx, 300, cancellationToken: ct));
        n = await c.ExecuteAsync(new CommandDefinition("""
            INSERT INTO file_events (time, record_id, path_id, target_id, last_time, server_id, actor_id, repeats, action, success, source_ip, share, process, detail)
            SELECT b.time, b.record_id, p.id, t.id, b.last_time, s.id, a.id, b.repeats, b.action, b.success, b.source_ip, b.share, b.process, b.detail
            FROM batch b JOIN file_servers s ON s.name = b.server JOIN file_paths p ON p.hash = b.path_hash LEFT JOIN file_paths t ON t.hash = b.target_hash LEFT JOIN file_actors a ON a.sid = b.sid AND a.name = b.name AND a.domain = b.actor_domain
            ORDER BY b.time, b.record_id ON CONFLICT DO NOTHING
            """, null, tx, 300, cancellationToken: ct));
        await tx.CommitAsync(ct);
        return (int)n;
    }

    public async Task SaveStatusAsync(AgentStatus s, CancellationToken ct)
    {
        await using var c = await db.OpenConnectionAsync(ct);
        await c.ExecuteAsync(new CommandDefinition("""
            INSERT INTO agent_status (agent, version, sent_at, position, last_event_time, queued_batches, queued_bytes, missing_events, rejected_events, certificate_expires)
            VALUES (@Agent, @Version, @SentAt, @Position, @LastEventTime, @QueuedBatches, @QueuedBytes, @MissingEvents, @RejectedEvents, @CertificateExpires)
            ON CONFLICT (agent) DO UPDATE SET version = excluded.version, sent_at = excluded.sent_at, position = excluded.position, last_event_time = excluded.last_event_time, queued_batches = excluded.queued_batches,
                queued_bytes = excluded.queued_bytes, missing_events = excluded.missing_events, rejected_events = excluded.rejected_events, certificate_expires = excluded.certificate_expires
            """, s, cancellationToken: ct));
    }
}

public sealed class PostgresFileMaintenanceStore(NpgsqlDataSource db) : IFileMaintenanceStore
{
    static PostgresFileMaintenanceStore() => DapperSetup.Apply();
    public async Task InitializeAsync(RetentionPolicy policy, CancellationToken ct)
    {
        var from = await PostgresMaintenanceStore.Migrate(db, "postgres/files-", SchemaVersion.Files, ct);
        await using var c = await db.OpenConnectionAsync(ct);
        if (await c.ExecuteAsync("INSERT INTO retention_policy (id, delete_after_months, updated_at) VALUES (1, @DeleteAfterMonths, now()) ON CONFLICT DO NOTHING", policy) > 0)
            await PostgresMaintenanceStore.Log(db, "install", $"baza plików, schemat {from}->{SchemaVersion.Files}, usunięcie po {policy.DeleteAfterMonths?.ToString() ?? "-"} mies.", ct);
        else if (from < SchemaVersion.Files) await PostgresMaintenanceStore.Log(db, "migrate", $"baza plików, schemat {from}->{SchemaVersion.Files}", ct);
    }
    public Task<bool> IsReadyAsync(CancellationToken ct) => PostgresMaintenanceStore.Ready(db, SchemaVersion.Files, ct);
    public async Task EnsurePartitionAsync(DateOnly month, CancellationToken ct) { await using var cmd = db.CreateCommand("SELECT admon_ensure_partition($1)"); cmd.Parameters.Add(new() { Value = month }); await cmd.ExecuteNonQueryAsync(ct); }
}
