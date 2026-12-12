using System.Collections.Concurrent;
using System.Data;
using System.Text.Json;
using ADMonitoring.Core;
using Dapper;
using Microsoft.Data.SqlClient;

namespace ADMonitoring.Storage.SqlServer;

public sealed class SqlServerIngestStore(string connectionString) : IIngestStore
{
    /// <summary>Len to długość kolumny; dłuższy tekst jest przycinany, a pełna wartość zostaje w data i xml. 0 = nvarchar(max).</summary>
    private static readonly (string Name, string Type, int Len, Func<AuditEvent, object?> Get)[] Columns =
    [
        ("time", "datetime2(6)", -1, e => e.Time), ("computer", "", 255, e => e.Computer), ("channel", "", 128, e => e.Channel), ("record_id", "bigint", -1, e => e.RecordId), ("domain", "", 255, e => e.Domain), ("event_id", "int", -1, e => e.EventId),
        ("provider", "", 256, e => e.Provider), ("category", "", 64, e => e.Category), ("action", "", 64, e => e.Action), ("success", "bit", -1, e => e.Success), ("actor_sid", "", 190, e => e.ActorSid), ("actor_sid_source", "", 16, e => e.ActorSidSource),
        ("actor_name", "", 256, e => e.ActorName), ("actor_domain", "", 256, e => e.ActorDomain), ("actor_logon_id", "", 64, e => e.ActorLogonId), ("target_sid", "", 190, e => e.TargetSid), ("target_name", "", 256, e => e.TargetName), ("target_domain", "", 256, e => e.TargetDomain),
        ("member_sid", "", 190, e => e.MemberSid), ("member_name", "", 4000, e => e.MemberName), ("object_dn", "", 4000, e => e.ObjectDn), ("object_class", "", 256, e => e.ObjectClass), ("object_guid", "", 64, e => e.ObjectGuid), ("attribute", "", 256, e => e.Attribute),
        ("attribute_value", "", 0, e => e.AttributeValue), ("value_change", "", 64, e => e.ValueChange), ("correlation_id", "", 64, e => e.CorrelationId), ("source_ip", "", 64, e => e.SourceIp), ("source_host", "", 256, e => e.SourceHost), ("logon_type", "int", -1, e => e.LogonType),
        ("status", "", 64, e => e.Status), ("data", "", 0, e => JsonSerializer.Serialize(e.Data, Json.Options)), ("xml", "", 0, e => e.Xml),
    ];
    private static readonly string ColumnList = string.Join(',', Columns.Select(c => c.Name));
    private static readonly string TempTable = "CREATE TABLE #batch (" + string.Join(',', Columns.Select(c => c.Name + " " + (c.Len < 0 ? c.Type : $"nvarchar({(c.Len == 0 ? "max" : c.Len)}) COLLATE DATABASE_DEFAULT"))) + ")";

    private readonly ConcurrentDictionary<DateOnly, bool> _partitions = new();
    static SqlServerIngestStore() => DapperSetup.Apply();

    private async Task<SqlConnection> Open(CancellationToken ct) { var c = new SqlConnection(connectionString); try { await c.OpenAsync(ct); return c; } catch { await c.DisposeAsync(); throw; } }

    public async Task<bool> IsReadyAsync(CancellationToken ct)
    {
        try { await using var c = await Open(ct); return await c.ExecuteScalarAsync<int>("SELECT coalesce(max(version), 0) FROM schema_version") >= SchemaVersion.Main; }
        catch (SqlException) { return false; }
    }

    private static DataTable Table(IReadOnlyList<AuditEvent> events)
    {
        var t = new DataTable();
        foreach (var c in Columns) t.Columns.Add(c.Name, c.Type switch { "datetime2(6)" => typeof(DateTime), "bigint" => typeof(long), "int" => typeof(int), "bit" => typeof(bool), _ => typeof(string) });
        foreach (var e in events) t.Rows.Add([.. Columns.Select(c => c.Get(e) switch { null => DBNull.Value, string s when c.Len > 0 && s.Length > c.Len => s[..c.Len], var v => v })]);
        return t;
    }

    public async Task<IngestResult> InsertAsync(IReadOnlyList<AuditEvent> events, CancellationToken ct)
    {
        if (events.Count == 0) return new(0, 0);
        await using var c = await Open(ct);
        foreach (var m in events.Select(e => new DateOnly(e.Time.Year, e.Time.Month, 1)).Distinct().Where(m => !_partitions.ContainsKey(m)))
        {
            await c.ExecuteAsync(new CommandDefinition("EXEC admon_ensure_partition @month", new { month = m.ToDateTime(default) }, commandTimeout: 120, cancellationToken: ct));
            _partitions[m] = true;      // granice partycji zostają także po archiwizacji miesiąca
        }
        await using var tx = (SqlTransaction)await c.BeginTransactionAsync(ct);
        // zapisy idą pojedynczo, żeby równoległe paczki nie zakleszczały się na kluczu
        await c.ExecuteAsync(new CommandDefinition("DECLARE @r int; EXEC @r = sp_getapplock @Resource = 'admon_ingest', @LockMode = 'Exclusive', @LockTimeout = 100000; IF @r < 0 THROW 51001, 'ADMonitoring: zapis zajęty', 1;", null, tx, 120, cancellationToken: ct));
        await c.ExecuteAsync(TempTable, transaction: tx);
        using (var bulk = new SqlBulkCopy(c, SqlBulkCopyOptions.Default, tx) { DestinationTableName = "#batch", BulkCopyTimeout = 300 }) await bulk.WriteToServerAsync(Table(events), ct);
        // dubli nie przepuszcza klucz główny z IGNORE_DUP_KEY; konto nie musi (i nie może) czytać tabeli events
        var n = await c.ExecuteScalarAsync<int>(new CommandDefinition($"SET NOCOUNT ON; INSERT INTO events ({ColumnList}) SELECT {ColumnList} FROM #batch ORDER BY time, computer, channel, record_id; SELECT @@ROWCOUNT", null, tx, 300, cancellationToken: ct));
        await c.ExecuteAsync(new CommandDefinition("""
            MERGE source_status WITH (HOLDLOCK) AS s USING (SELECT computer, max(time) AS t FROM #batch GROUP BY computer) AS b ON s.computer = b.computer
            WHEN MATCHED THEN UPDATE SET last_seen = SYSUTCDATETIME(), last_event_time = CASE WHEN b.t > s.last_event_time THEN b.t ELSE s.last_event_time END
            WHEN NOT MATCHED THEN INSERT (computer, last_seen, last_event_time) VALUES (b.computer, SYSUTCDATETIME(), b.t);
            DROP TABLE #batch;
            """, null, tx, cancellationToken: ct));
        await tx.CommitAsync(ct);
        return new(events.Count, n);
    }

    public async Task SaveStatusAsync(AgentStatus s, CancellationToken ct)
    {
        await using var c = await Open(ct);
        await c.ExecuteAsync(new CommandDefinition("""
            MERGE agent_status WITH (HOLDLOCK) AS a USING (SELECT @Agent AS agent) AS n ON a.agent = n.agent
            WHEN MATCHED THEN UPDATE SET version = @Version, sent_at = @SentAt, position = @Position, last_event_time = @LastEventTime, queued_batches = @QueuedBatches, queued_bytes = @QueuedBytes, missing_events = @MissingEvents, rejected_events = @RejectedEvents, certificate_expires = @CertificateExpires, certificate = coalesce(@Certificate, a.certificate), certificates = coalesce(@Certificates, a.certificates)
            WHEN NOT MATCHED THEN INSERT (agent, version, sent_at, position, last_event_time, queued_batches, queued_bytes, missing_events, rejected_events, certificate_expires, certificate, certificates)
                VALUES (@Agent, @Version, @SentAt, @Position, @LastEventTime, @QueuedBatches, @QueuedBytes, @MissingEvents, @RejectedEvents, @CertificateExpires, @Certificate, @Certificates);
            """, s, cancellationToken: ct));
    }

    private const string ObjectColumns = "domain, type, sid, sam_name, name, upn, dn, enabled, uac, admin_count, created_at, changed_at, password_set_at, last_logon_at, expires_at, primary_group_sid, data, snapshot_id, last_seen, deleted_at";

    public async Task SaveDirectoryAsync(DirectoryChunk k, CancellationToken ct)
    {
        await using var c = await Open(ct); await using var tx = await c.BeginTransactionAsync(ct);
        await c.ExecuteAsync(new CommandDefinition($"""
            MERGE directory_objects WITH (HOLDLOCK) AS o USING (
                SELECT guid, @Domain AS domain, type, sid, sam_name, name, upn, dn, enabled, uac, coalesce(admin_count, 0) AS admin_count, created_at, changed_at, password_set_at, last_logon_at, expires_at, primary_group_sid, data, @SnapshotId AS snapshot_id, SYSUTCDATETIME() AS last_seen, CAST(NULL AS datetime2(6)) AS deleted_at
                FROM OPENJSON(@json) WITH (guid nvarchar(64), type nvarchar(32), sid nvarchar(190), sam_name nvarchar(256), name nvarchar(1024), upn nvarchar(1024), dn nvarchar(4000), enabled bit, uac int, admin_count bit, created_at datetimeoffset, changed_at datetimeoffset,
                    password_set_at datetimeoffset, last_logon_at datetimeoffset, expires_at datetimeoffset, primary_group_sid nvarchar(190), data nvarchar(max) AS JSON)) AS n ON o.guid = n.guid
            WHEN MATCHED THEN UPDATE SET {string.Join(", ", ObjectColumns.Split(", ").Select(x => $"{x} = n.{x}"))}
            WHEN NOT MATCHED THEN INSERT (guid, first_seen, {ObjectColumns}) VALUES (n.guid, SYSUTCDATETIME(), {string.Join(", ", ObjectColumns.Split(", ").Select(x => "n." + x))});
            MERGE directory_members WITH (HOLDLOCK) AS m USING (
                SELECT x.guid, MIN(v.value) AS member_dn, CONVERT(binary(32), HASHBYTES('SHA2_256', LOWER(CAST(v.value AS nvarchar(4000))))) AS h
                FROM OPENJSON(@json) WITH (guid nvarchar(64), members nvarchar(max) AS JSON) x CROSS APPLY OPENJSON(x.members) v
                GROUP BY x.guid, CONVERT(binary(32), HASHBYTES('SHA2_256', LOWER(CAST(v.value AS nvarchar(4000)))))) AS n ON m.group_guid = n.guid AND m.member_hash = n.h
            WHEN MATCHED THEN UPDATE SET snapshot_id = @SnapshotId, domain = @Domain
            WHEN NOT MATCHED THEN INSERT (group_guid, member_dn, domain, snapshot_id) VALUES (n.guid, n.member_dn, @Domain, @SnapshotId);
            """, new { json = JsonSerializer.Serialize(k.Objects, SnakeCase), k.Domain, k.SnapshotId }, tx, 300, cancellationToken: ct));
        await tx.CommitAsync(ct);
    }

    public async Task<bool> CompleteDirectoryAsync(DirectoryComplete x, CancellationToken ct)
    {
        await using var c = await Open(ct); await using var tx = await c.BeginTransactionAsync(ct);
        var n = await c.ExecuteScalarAsync<int>(new CommandDefinition("SELECT count(*) FROM directory_objects WHERE domain = @Domain AND snapshot_id = @SnapshotId", new { x.Domain, x.SnapshotId }, tx, cancellationToken: ct));
        if (n == 0 || n != x.ObjectCount) return false;
        await c.ExecuteAsync(new CommandDefinition("""
            UPDATE directory_objects SET deleted_at = SYSUTCDATETIME() WHERE domain = @Domain AND snapshot_id <> @SnapshotId AND deleted_at IS NULL;
            DELETE FROM directory_members WHERE domain = @Domain AND snapshot_id <> @SnapshotId;
            MERGE directory_domains WITH (HOLDLOCK) AS d USING (SELECT @Domain AS domain) AS n ON d.domain = n.domain
            WHEN MATCHED THEN UPDATE SET netbios = @NetBios, sid = @Sid, synced_at = SYSUTCDATETIME(), object_count = @ObjectCount, data = @data
            WHEN NOT MATCHED THEN INSERT (domain, netbios, sid, synced_at, object_count, data) VALUES (@Domain, @NetBios, @Sid, SYSUTCDATETIME(), @ObjectCount, @data);
            """, new { x.Domain, x.SnapshotId, x.NetBios, x.Sid, x.ObjectCount, data = JsonSerializer.Serialize(x.Data, Json.Options) }, tx, 300, cancellationToken: ct));
        await tx.CommitAsync(ct);
        return true;
    }

    public async Task<string?> DirectoryConfigAsync(CancellationToken ct)
    {
        await using var c = await Open(ct);
        return await c.QuerySingleOrDefaultAsync<string>(new CommandDefinition("SELECT value FROM agent_settings WHERE [key] = 'directory'", cancellationToken: ct));
    }

    public async Task<IReadOnlyList<Identity>> IdentitiesAsync(CancellationToken ct)
    {
        await using var c = await Open(ct);
        return (await c.QueryAsync<Identity>(new CommandDefinition("SELECT o.domain, d.netbios AS net_bios, o.sam_name, o.upn, o.sid FROM directory_objects o JOIN directory_domains d ON d.domain = o.domain WHERE o.sid IS NOT NULL AND o.sam_name IS NOT NULL AND o.deleted_at IS NULL AND o.type IN ('user','computer','gmsa')", cancellationToken: ct))).AsList();
    }

    private static readonly JsonSerializerOptions SnakeCase = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower, Encoder = Json.Options.Encoder };
}
