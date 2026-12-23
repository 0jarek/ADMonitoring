using System.Data.Common;
using System.Text;
using ADMonitoring.Core;
using Dapper;

namespace ADMonitoring.Storage;

/// <summary>Zapytania panelu do bazy plików. Najpierw słowniki (ścieżki, konta, serwery), potem operacje po numerach z indeksu.</summary>
public sealed class SqlFileStore(DbDataSource db, ISqlDialect d) : IFileStore
{
    /// <summary>Tyle ścieżek lub kont podajemy bazie jako listę; przy większej liczbie taniej filtrować w trakcie czytania od najnowszych.</summary>
    private const int MaxIds = 2000;
    static SqlFileStore() => DapperSetup.Apply();

    private const string From = " FROM file_events e JOIN file_servers s ON s.id = e.server_id JOIN file_paths p ON p.id = e.path_id LEFT JOIN file_paths t ON t.id = e.target_id LEFT JOIN file_actors a ON a.id = e.actor_id ";
    private const string Columns = "e.id, e.time, s.name AS server, s.domain, e.record_id, e.action AS code, e.success, p.path, t.path AS target, a.sid AS actor_sid, a.name AS actor_name, a.domain AS actor_domain, e.source_ip, e.share, e.process, e.repeats, e.last_time, e.detail";

    private sealed record Raw
    {
        public long Id { get; init; } public DateTime Time { get; init; } public string Server { get; init; } = ""; public string Domain { get; init; } = ""; public long RecordId { get; init; } public short Code { get; init; } public bool Success { get; init; }
        public string Path { get; init; } = ""; public string? Target { get; init; } public string? ActorSid { get; init; } public string? ActorName { get; init; } public string? ActorDomain { get; init; }
        public string? SourceIp { get; init; } public string? Share { get; init; } public string? Process { get; init; } public int Repeats { get; init; } public DateTime LastTime { get; init; } public string? Detail { get; init; }
        public FileRow Row() => new()
        {
            Id = Id, Time = Time, Server = Server, Domain = Domain, RecordId = RecordId, Action = FileActions.Name(Code), Success = Success, Path = Path, Target = Target, ActorSid = N(ActorSid), ActorName = N(ActorName), ActorDomain = N(ActorDomain),
            SourceIp = SourceIp, Share = Share, Process = Process, Count = Repeats, LastTime = LastTime, Detail = Detail,
        };
        private static string? N(string? s) => string.IsNullOrEmpty(s) ? null : s;
    }

    private async Task<List<T>> Q<T>(string sql, object? p, CancellationToken ct)
    {
        await using var c = await db.OpenConnectionAsync(ct);
        return (await c.QueryAsync<T>(new CommandDefinition(sql, p, cancellationToken: ct, commandTimeout: 60))).AsList();
    }

    public async Task<bool> IsReadyAsync(CancellationToken ct) { try { return (await Q<int>("SELECT max(version) FROM schema_version", null, ct))[0] >= SchemaVersion.Files; } catch (DbException) { return false; } }

    private static string Esc(string v) => v.Replace("!", "!!").Replace("%", "!%").Replace("_", "!_").Replace("[", "![");

    /// <summary>Warunek albo null, gdy słownik mówi, że nic nie pasuje.</summary>
    private async Task<(string Sql, DynamicParameters P)?> Where(FileQuery q, CancellationToken ct)
    {
        var w = new StringBuilder("1=1"); var p = new DynamicParameters();
        void And(string sql, string name, object value) { w.Append(" AND ").Append(sql); p.Add(name, value); }

        if (q.Domains.Count == 0) return null;
        var servers = (await Q<(int Id, string Name, string Domain)>("SELECT id, name, domain FROM file_servers", null, ct)).Where(x => q.Domains.Contains(x.Domain, StringComparer.OrdinalIgnoreCase)
            && (string.IsNullOrWhiteSpace(q.Server) || x.Name.Equals(q.Server.Trim(), StringComparison.OrdinalIgnoreCase) || x.Name.StartsWith(q.Server.Trim() + ".", StringComparison.OrdinalIgnoreCase))).Select(x => x.Id).ToList();
        if (servers.Count == 0) return null;
        // numery pochodzą z bazy, więc mogą być wprost w zapytaniu, a plan widzi ich liczbę
        w.Append($" AND e.server_id IN ({string.Join(',', servers)})");
        if (q.From is { } f) And("e.time >= @from", "from", f.ToUniversalTime());
        if (q.To is { } to) And("e.time < @to", "to", to.ToUniversalTime());
        if (q.Actions.Length > 0) { var codes = q.Actions.Select(FileActions.Code).OfType<short>().ToList(); if (codes.Count == 0) return null; w.Append($" AND e.action IN ({string.Join(',', codes)})"); }
        if (!string.IsNullOrWhiteSpace(q.Ip)) And("e.source_ip = @ip", "ip", q.Ip.Trim());

        if (!string.IsNullOrWhiteSpace(q.ActorSid) || !string.IsNullOrWhiteSpace(q.Actor))
        {
            var a = new DynamicParameters(); string sql;
            if (!string.IsNullOrWhiteSpace(q.ActorSid)) { sql = "sid = @v"; a.Add("v", q.ActorSid.Trim()); }
            else
            {
                var v = q.Actor!.Trim().ToLowerInvariant(); var parts = v.Split('\\', 2); v = parts[^1];
                if (v.Contains('*')) { sql = d.LikeCi("name", "@v"); a.Add("v", Esc(v).Replace("*", "%")); } else { sql = d.EqualsCi("name", "@v"); a.Add("v", v); }
                if (parts.Length == 2) { sql += " AND " + d.EqualsCi("domain", "@dom"); a.Add("dom", parts[0]); }
            }
            var ids = await Q<int>($"SELECT id FROM file_actors WHERE {sql}", a, ct); if (ids.Count == 0) return null;
            w.Append($" AND e.actor_id IN ({string.Join(',', ids)})");
        }
        if (q.ExcludeMachineActors) w.Append(" AND (a.name IS NULL OR a.name NOT LIKE '%$') AND (a.sid IS NULL OR a.sid NOT IN ('S-1-5-18','S-1-5-19','S-1-5-20'))");

        foreach (var (kind, value) in new[] { ("exact", q.Exact), ("folder", q.Folder), ("path", q.Path) })
        {
            if (string.IsNullOrWhiteSpace(value)) continue;
            var v = value.Trim().TrimEnd('\\'); List<long> ids; string like;
            if (kind == "exact") { ids = await Q<long>("SELECT id FROM file_paths WHERE hash = @h", new { h = FileRows.Hash(v) }, ct); like = Esc(v.ToLowerInvariant()); }
            else
            {
                like = kind == "folder" ? Esc(v.ToLowerInvariant()) + "\\%" : (v.StartsWith('*') ? "" : "%") + Esc(v.ToLowerInvariant()).Replace("*", "%") + (v.EndsWith('*') ? "" : "%");
                ids = await Q<long>($"SELECT id FROM file_paths WHERE {d.LikeCi("path", "@v")}{(kind == "folder" ? $" OR hash = @h" : "")} ORDER BY id OFFSET 0 ROWS FETCH NEXT {MaxIds + 1} ROWS ONLY", new { v = like, h = FileRows.Hash(v) }, ct);
            }
            if (ids.Count == 0) return null;
            if (ids.Count <= MaxIds) { var list = string.Join(',', ids); w.Append($" AND (e.path_id IN ({list}) OR e.target_id IN ({list}))"); }
            else And($"({d.LikeCi("p.path", "@" + kind)} OR {d.LikeCi("t.path", "@" + kind)}{(kind == "folder" ? $" OR p.hash = @{kind}H OR t.hash = @{kind}H" : "")})", kind, like);
            if (ids.Count > MaxIds && kind == "folder") p.Add(kind + "H", FileRows.Hash(v));
        }
        return (w.ToString(), p);
    }

    public async Task<IReadOnlyList<FileRow>> FilesAsync(FileQuery q, Cursor? after, int limit, CancellationToken ct)
    {
        if (await Where(q, ct) is not var (w, p)) return [];
        if (after is not null) { w += " AND (e.time < @cTime OR (e.time = @cTime AND e.id < @cId))"; p.Add("cTime", after.Time.ToUniversalTime()); p.Add("cId", after.Id); }
        p.Add("limit", limit);
        return [.. (await Q<Raw>($"SELECT {Columns}{From}WHERE {w} ORDER BY e.time DESC, e.id DESC OFFSET 0 ROWS FETCH NEXT @limit ROWS ONLY", p, ct)).Select(r => r.Row())];
    }

    public async Task<FileRow?> FileAsync(long id, DateTime time, IReadOnlyCollection<string> domains, CancellationToken ct)
    {
        var t = time.ToUniversalTime();     // JavaScript zna tylko milisekundy, stąd margines
        var r = (await Q<Raw>($"SELECT {Columns}{From}WHERE e.id = @id AND e.time BETWEEN @a AND @b", new { id, a = t.AddSeconds(-1), b = t.AddSeconds(1) }, ct)).FirstOrDefault()?.Row();
        return r is not null && domains.Contains(r.Domain, StringComparer.OrdinalIgnoreCase) ? r : null;
    }

    public async Task<IReadOnlyList<FileCount>> CountsAsync(FileQuery q, bool daily, CancellationToken ct)
    {
        if (await Where(q, ct) is not var (w, p)) return [];
        static bool Whole(DateTime? t) => t is not { } x || x.Ticks % TimeSpan.TicksPerHour == 0;
        // bez filtra osoby, ścieżki i adresu wystarczą sumy godzinowe; niepełną godzinę na początku liczymy całą, na wykresie i tak jest jednym słupkiem
        var plain = string.IsNullOrWhiteSpace(q.Path + q.Exact + q.Folder + q.Actor + q.ActorSid + q.Ip) && !q.ExcludeMachineActors;
        if (plain)
        {
            if (!Whole(q.From)) p.Add("from", new DateTime(q.From!.Value.ToUniversalTime().Ticks / TimeSpan.TicksPerHour * TimeSpan.TicksPerHour, DateTimeKind.Utc));
            var h = w.Replace("e.time", "e.hour"); var b = d.Bucket("e.hour", daily);
            return [.. (await Q<(DateTime T, short A, long N)>($"SELECT {b} AS t, e.action, CAST(sum(e.events) AS bigint) AS n FROM file_hourly e WHERE {h} GROUP BY {b}, e.action ORDER BY 1", p, ct)).Select(x => new FileCount(DateTime.SpecifyKind(x.T, DateTimeKind.Utc), FileActions.Name(x.A), x.N))];
        }
        var k = d.Bucket("e.time", daily);
        return [.. (await Q<(DateTime T, short A, long N)>($"SELECT {k} AS t, e.action, CAST(count(*) AS bigint) AS n{From}WHERE {w} GROUP BY {k}, e.action ORDER BY 1", p, ct)).Select(x => new FileCount(DateTime.SpecifyKind(x.T, DateTimeKind.Utc), FileActions.Name(x.A), x.N))];
    }

    public async Task<IReadOnlyList<FileTop>> TopAsync(FileQuery q, string by, int limit, CancellationToken ct)
    {
        if (await Where(q, ct) is not var (w, p)) return [];
        p.Add("limit", limit);
        var (key, name, extra) = by switch { "actor" => ("a.sid", "min(CASE WHEN a.domain = '' THEN a.name ELSE a.domain + '\\' + a.name END)", " AND e.actor_id IS NOT NULL"), "path" => ("p.path", "min(s.name)", ""), "ip" => ("e.source_ip", "min(e.source_ip)", " AND e.source_ip IS NOT NULL"), _ => throw new ArgumentException(by) };
        if (d.Concat != "+") name = name.Replace(" + ", $" {d.Concat} ");
        var rows = await Q<(string Key, string? Name, long Count, long Files, DateTime Last)>($"SELECT {key} AS k, {name} AS n, CAST(sum(CAST(e.repeats AS bigint)) AS bigint) AS c, CAST(count(DISTINCT e.path_id) AS bigint) AS f, max(e.last_time) AS l{From}WHERE {w}{extra} GROUP BY {key} ORDER BY f DESC, c DESC, k OFFSET 0 ROWS FETCH NEXT @limit ROWS ONLY", p, ct);
        return [.. rows.Select(r => new FileTop(r.Key, r.Name, r.Count, r.Files, DateTime.SpecifyKind(r.Last, DateTimeKind.Utc)))];
    }

    public async Task<IReadOnlyList<FileRow>> NewAsync(long afterId, int limit, CancellationToken ct) =>
        [.. (await Q<Raw>($"SELECT {Columns}{From}WHERE e.id > @afterId ORDER BY e.id OFFSET 0 ROWS FETCH NEXT @limit ROWS ONLY", new { afterId, limit }, ct)).Select(r => r.Row())];

    public async Task<IReadOnlyList<FileServer>> ServersAsync(CancellationToken ct) => await Q<FileServer>("SELECT name, domain, last_seen, last_event_time FROM file_servers ORDER BY name", null, ct);
    public async Task<IReadOnlyList<AgentStatus>> StatusAsync(CancellationToken ct) => await Q<AgentStatus>("SELECT * FROM agent_status ORDER BY agent", null, ct);
    public async Task<IReadOnlyList<MaintenanceLogEntry>> MaintenanceLogAsync(CancellationToken ct) => await Q<MaintenanceLogEntry>("SELECT id, time, operation, details, request_id, previous_hash, hash FROM maintenance_log ORDER BY id", null, ct);
    public async Task<RetentionPolicy> PolicyAsync(CancellationToken ct) => (await Q<RetentionPolicy>("SELECT archive_after_months, delete_after_months FROM retention_policy", null, ct)).Single();
}
