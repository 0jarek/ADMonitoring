using System.Collections.Concurrent;
using System.Text.Json;
using ADMonitoring.Core;
using Dapper;
using Npgsql;
using NpgsqlTypes;

namespace ADMonitoring.Storage.Postgres;

public sealed class PostgresIngestStore(NpgsqlDataSource db) : IIngestStore
{
    private static readonly (string Name, NpgsqlDbType Type, Func<AuditEvent, object?> Get)[] Columns =
    [
        ("time", NpgsqlDbType.TimestampTz, e => e.Time), ("computer", NpgsqlDbType.Text, e => e.Computer), ("channel", NpgsqlDbType.Text, e => e.Channel),
        ("record_id", NpgsqlDbType.Bigint, e => e.RecordId), ("domain", NpgsqlDbType.Text, e => e.Domain), ("event_id", NpgsqlDbType.Integer, e => e.EventId),
        ("provider", NpgsqlDbType.Text, e => e.Provider), ("category", NpgsqlDbType.Text, e => e.Category), ("action", NpgsqlDbType.Text, e => e.Action),
        ("success", NpgsqlDbType.Boolean, e => e.Success), ("actor_sid", NpgsqlDbType.Text, e => e.ActorSid), ("actor_sid_source", NpgsqlDbType.Text, e => e.ActorSidSource), ("actor_name", NpgsqlDbType.Text, e => e.ActorName),
        ("actor_domain", NpgsqlDbType.Text, e => e.ActorDomain), ("actor_logon_id", NpgsqlDbType.Text, e => e.ActorLogonId), ("target_sid", NpgsqlDbType.Text, e => e.TargetSid),
        ("target_name", NpgsqlDbType.Text, e => e.TargetName), ("target_domain", NpgsqlDbType.Text, e => e.TargetDomain), ("member_sid", NpgsqlDbType.Text, e => e.MemberSid),
        ("member_name", NpgsqlDbType.Text, e => e.MemberName), ("object_dn", NpgsqlDbType.Text, e => e.ObjectDn), ("object_class", NpgsqlDbType.Text, e => e.ObjectClass),
        ("object_guid", NpgsqlDbType.Text, e => e.ObjectGuid), ("attribute", NpgsqlDbType.Text, e => e.Attribute), ("attribute_value", NpgsqlDbType.Text, e => e.AttributeValue),
        ("value_change", NpgsqlDbType.Text, e => e.ValueChange), ("correlation_id", NpgsqlDbType.Text, e => e.CorrelationId), ("source_ip", NpgsqlDbType.Text, e => e.SourceIp),
        ("source_host", NpgsqlDbType.Text, e => e.SourceHost), ("logon_type", NpgsqlDbType.Integer, e => e.LogonType), ("status", NpgsqlDbType.Text, e => e.Status),
        ("data", NpgsqlDbType.Jsonb, e => JsonSerializer.Serialize(e.Data, Json.Options)), ("xml", NpgsqlDbType.Text, e => e.Xml),
    ];
    private static readonly string ColumnList = string.Join(',', Columns.Select(c => c.Name));

    public const long InsertLock = 280382164815;
    private readonly ConcurrentDictionary<DateOnly, bool> _partitions = new();
    static PostgresIngestStore() => DapperSetup.Apply();

    /// <summary>Tabela tymczasowa z tymi samymi typami; konto odbioru nie ma prawa SELECT na events, więc nie może użyć CREATE TABLE AS.</summary>
    private static readonly string TempTable = "CREATE TEMP TABLE batch (" + string.Join(',', Columns.Select(c => $"{c.Name} {c.Type switch { NpgsqlDbType.TimestampTz => "timestamptz", NpgsqlDbType.Bigint => "bigint", NpgsqlDbType.Integer => "integer", NpgsqlDbType.Boolean => "boolean", NpgsqlDbType.Jsonb => "jsonb", _ => "text" }}")) + ") ON COMMIT DROP";

    public async Task<bool> IsReadyAsync(CancellationToken ct)
    {
        try { await using var c = db.CreateCommand("SELECT coalesce(max(version), 0) FROM schema_version"); return (int)(await c.ExecuteScalarAsync(ct))! >= SchemaVersion.Main; }
        catch (NpgsqlException) { return false; }
    }

    public async Task<IngestResult> InsertAsync(IReadOnlyList<AuditEvent> events, CancellationToken ct)
    {
        if (events.Count == 0) return new(0, 0);
        events = EventLimits.Fit(events, DateTime.UtcNow);
        try { return await InsertOnceAsync(events, ct); }
        // miesiąc został w międzyczasie zarchiwizowany i jego partycji już nie ma; zakładamy ją ponownie
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.CheckViolation) { _partitions.Clear(); return await InsertOnceAsync(events, ct); }
    }

    private async Task<IngestResult> InsertOnceAsync(IReadOnlyList<AuditEvent> events, CancellationToken ct)
    {
        foreach (var m in events.Select(e => new DateOnly(e.Time.Year, e.Time.Month, 1)).Distinct()) await EnsurePartition(m, ct);

        await using var c = await db.OpenConnectionAsync(ct);
        await using var tx = await c.BeginTransactionAsync(ct);
        await Exec(c, TempTable, ct);
        await using (var w = await c.BeginBinaryImportAsync($"COPY batch ({ColumnList}) FROM STDIN (FORMAT BINARY)", ct))
        {
            foreach (var e in events)
            {
                await w.StartRowAsync(ct);
                foreach (var (name, type, get) in Columns)
                    if (EventLimits.Clip(name, get(e)) is { } v) await w.WriteAsync(v, type, ct); else await w.WriteNullAsync(ct);
            }
            await w.CompleteAsync(ct);
        }
        // Zapisy idą po kolei: panel czyta eventy według id, więc mniejszy numer nie może pojawić się po większym.
        await using (var l = new NpgsqlCommand($"SELECT pg_advisory_xact_lock({InsertLock})", c) { CommandTimeout = 100 }) await l.ExecuteNonQueryAsync(ct);
        await using var ins = new NpgsqlCommand($"INSERT INTO events ({ColumnList}) SELECT {ColumnList} FROM batch ORDER BY time, record_id ON CONFLICT DO NOTHING", c);
        var n = await ins.ExecuteNonQueryAsync(ct);
        await Exec(c, """
            INSERT INTO source_status SELECT computer, now(), max(time) FROM batch GROUP BY computer
            ON CONFLICT (computer) DO UPDATE SET last_seen = now(), last_event_time = greatest(source_status.last_event_time, excluded.last_event_time)
            """, ct);
        await tx.CommitAsync(ct);
        return new(events.Count, n);
    }

    public async Task SaveStatusAsync(AgentStatus s, CancellationToken ct)
    {
        await using var c = await db.OpenConnectionAsync(ct);
        await c.ExecuteAsync(new CommandDefinition("""
            INSERT INTO agent_status (agent, version, sent_at, position, last_event_time, queued_batches, queued_bytes, missing_events, rejected_events, certificate_expires, certificate, certificates)
            VALUES (@Agent, @Version, @SentAt, @Position, @LastEventTime, @QueuedBatches, @QueuedBytes, @MissingEvents, @RejectedEvents, @CertificateExpires, @Certificate, @Certificates)
            ON CONFLICT (agent) DO UPDATE SET version = excluded.version, sent_at = excluded.sent_at, position = excluded.position, last_event_time = excluded.last_event_time, queued_batches = excluded.queued_batches,
                queued_bytes = excluded.queued_bytes, missing_events = excluded.missing_events, rejected_events = excluded.rejected_events, certificate_expires = excluded.certificate_expires, certificate = coalesce(excluded.certificate, agent_status.certificate), certificates = coalesce(excluded.certificates, agent_status.certificates)
            """, s, cancellationToken: ct));
    }

    public async Task SaveDirectoryAsync(DirectoryChunk k, CancellationToken ct)
    {
        await using var c = await db.OpenConnectionAsync(ct); await using var tx = await c.BeginTransactionAsync(ct);
        var p = new { json = JsonSerializer.Serialize(k.Objects, SnakeCase), k.Domain, k.SnapshotId };
        await c.ExecuteAsync(new CommandDefinition("""
            INSERT INTO directory_objects (guid, domain, type, sid, sam_name, name, upn, dn, enabled, uac, admin_count, created_at, changed_at, password_set_at, last_logon_at, expires_at, primary_group_sid, data, snapshot_id, first_seen, last_seen)
            SELECT guid, @Domain, type, sid, sam_name, name, upn, dn, enabled, uac, coalesce(admin_count, false), created_at, changed_at, password_set_at, last_logon_at, expires_at, primary_group_sid, data, @SnapshotId, now(), now()
            FROM jsonb_to_recordset(CAST(@json AS jsonb)) AS x(guid text, type text, sid text, sam_name text, name text, upn text, dn text, enabled boolean, uac integer, admin_count boolean, created_at timestamptz, changed_at timestamptz,
                password_set_at timestamptz, last_logon_at timestamptz, expires_at timestamptz, primary_group_sid text, data jsonb)
            ON CONFLICT (guid) DO UPDATE SET domain = excluded.domain, type = excluded.type, sid = excluded.sid, sam_name = excluded.sam_name, name = excluded.name, upn = excluded.upn, dn = excluded.dn, enabled = excluded.enabled, uac = excluded.uac,
                admin_count = excluded.admin_count, created_at = excluded.created_at, changed_at = excluded.changed_at, password_set_at = excluded.password_set_at, last_logon_at = excluded.last_logon_at, expires_at = excluded.expires_at,
                primary_group_sid = excluded.primary_group_sid, data = excluded.data, snapshot_id = excluded.snapshot_id, last_seen = now(), deleted_at = NULL
            """, p, tx, cancellationToken: ct));
        await c.ExecuteAsync(new CommandDefinition("""
            INSERT INTO directory_members (group_guid, member_dn, domain, snapshot_id)
            SELECT DISTINCT x.guid, m, @Domain, @SnapshotId FROM jsonb_to_recordset(CAST(@json AS jsonb)) AS x(guid text, members jsonb), jsonb_array_elements_text(x.members) m WHERE x.members IS NOT NULL AND jsonb_typeof(x.members) = 'array'
            ON CONFLICT (group_guid, md5(member_dn)) DO UPDATE SET snapshot_id = excluded.snapshot_id, domain = excluded.domain
            """, p, tx, cancellationToken: ct));
        await tx.CommitAsync(ct);
    }

    public async Task<bool> CompleteDirectoryAsync(DirectoryComplete x, CancellationToken ct)
    {
        await using var c = await db.OpenConnectionAsync(ct); await using var tx = await c.BeginTransactionAsync(ct);
        var n = await c.ExecuteScalarAsync<int>(new CommandDefinition("SELECT count(*) FROM directory_objects WHERE domain = @Domain AND snapshot_id = @SnapshotId", x, tx, cancellationToken: ct));
        if (n == 0 || n != x.ObjectCount) return false;
        await c.ExecuteAsync(new CommandDefinition("""
            UPDATE directory_objects SET deleted_at = now() WHERE domain = @Domain AND snapshot_id <> @SnapshotId AND deleted_at IS NULL;
            DELETE FROM directory_members WHERE domain = @Domain AND snapshot_id <> @SnapshotId;
            INSERT INTO directory_domains (domain, netbios, sid, synced_at, object_count, data) VALUES (@Domain, @NetBios, @Sid, now(), @ObjectCount, CAST(@data AS jsonb))
            ON CONFLICT (domain) DO UPDATE SET netbios = excluded.netbios, sid = excluded.sid, synced_at = now(), object_count = excluded.object_count, data = excluded.data;
            """, new { x.Domain, x.SnapshotId, x.NetBios, x.Sid, x.ObjectCount, data = JsonSerializer.Serialize(x.Data, Json.Options) }, tx, cancellationToken: ct));
        await tx.CommitAsync(ct);
        return true;
    }

    public async Task<IReadOnlyList<Identity>> IdentitiesAsync(CancellationToken ct)
    {
        await using var c = await db.OpenConnectionAsync(ct);
        return (await c.QueryAsync<Identity>(new CommandDefinition("SELECT o.domain, d.netbios AS net_bios, o.sam_name, o.upn, o.sid FROM directory_objects o JOIN directory_domains d ON d.domain = o.domain WHERE o.sid IS NOT NULL AND o.sam_name IS NOT NULL AND o.deleted_at IS NULL AND o.type IN ('user','computer','gmsa')", cancellationToken: ct))).AsList();
    }

    public async Task<string?> DirectoryConfigAsync(CancellationToken ct)
    {
        await using var c = await db.OpenConnectionAsync(ct);
        return await c.QuerySingleOrDefaultAsync<string>(new CommandDefinition("SELECT value FROM agent_settings WHERE key = 'directory'", cancellationToken: ct));
    }

    /// <summary>Partycja na miesiąc (UTC): dzięki temu retencja i archiwum działają całymi miesiącami.</summary>
    private async Task EnsurePartition(DateOnly month, CancellationToken ct)
    {
        if (_partitions.ContainsKey(month)) return;
        await using var cmd = db.CreateCommand("SELECT admon_ensure_partition($1)"); cmd.Parameters.Add(new() { Value = month });
        await cmd.ExecuteNonQueryAsync(ct);
        _partitions[month] = true;
    }

    private static readonly JsonSerializerOptions SnakeCase = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower, Encoder = Json.Options.Encoder };

    private static async Task Exec(NpgsqlConnection c, string sql, CancellationToken ct)
    {
        await using var cmd = new NpgsqlCommand(sql, c);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
