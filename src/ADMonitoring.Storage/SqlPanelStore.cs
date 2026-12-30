using System.Data.Common;
using System.Text;
using ADMonitoring.Core;
using Dapper;

namespace ADMonitoring.Storage;

/// <summary>Różnice składni między silnikami, potrzebne w zapytaniach panelu.</summary>
public interface ISqlDialect
{
    /// <summary>Porównanie bez względu na wielkość liter (parametr jest już małymi literami).</summary>
    string EqualsCi(string column, string parameter);
    string LikeCi(string column, string parameter);
    /// <summary>Kolumna ma jedną z wartości listy (parametr przygotowany przez List).</summary>
    string In(string column, string parameter);
    /// <summary>Lista jako jeden parametr.</summary>
    object List<T>(IReadOnlyCollection<T> values);
    string Bucket(string column, bool daily);
    string Bool(bool value);
    /// <summary>Operator łączenia tekstów.</summary>
    string Concat { get; }
}

/// <summary>Zapytania panelu, wspólne dla wszystkich silników. Wartości idą zawsze jako parametry, nazwy kolumn z zamkniętych list.</summary>
public sealed class SqlPanelStore(DbDataSource main, DbDataSource? archive, ISqlDialect d) : IPanelStore
{
    static SqlPanelStore() => DapperSetup.Apply();

    private const string RowColumns = "id, time, computer, domain, channel, record_id, event_id, category, action, success, actor_sid, actor_sid_source, actor_name, actor_domain, actor_logon_id, target_sid, target_name, target_domain, member_sid, member_name, object_dn, object_class, object_guid, attribute, attribute_value, value_change, correlation_id, source_ip, source_host, logon_type, status";
    private const string DirColumns = "guid, domain, type, sid, sam_name, name, upn, dn, enabled, uac, admin_count, created_at, changed_at, password_set_at, last_logon_at, expires_at, primary_group_sid, first_seen, deleted_at, data";
    private const string Page = " OFFSET @offset ROWS FETCH NEXT @limit ROWS ONLY";

    private async Task<IReadOnlyList<T>> Q<T>(string sql, object? p, CancellationToken ct, DbDataSource? db = null)
    {
        await using var c = await (db ?? main).OpenConnectionAsync(ct);
        return (await c.QueryAsync<T>(new CommandDefinition(sql, p, cancellationToken: ct, commandTimeout: 60))).AsList();
    }
    private async Task<int> X(string sql, object p, CancellationToken ct)
    {
        await using var c = await main.OpenConnectionAsync(ct);
        return await c.ExecuteAsync(new CommandDefinition(sql, p, cancellationToken: ct));
    }

    public async Task<bool> IsReadyAsync(CancellationToken ct) { try { return (await Q<int>("SELECT max(version) FROM schema_version", null, ct))[0] >= SchemaVersion.Main; } catch (DbException) { return false; } }

    // ---------- eventy

    private (string Where, DynamicParameters P) Where(EventQuery q)
    {
        var w = new StringBuilder("1=1"); var p = new DynamicParameters();
        void And(string sql, string name, object value) { w.Append(" AND ").Append(sql); p.Add(name, value); }
        void Eq(string col, string name, string? v) { if (!string.IsNullOrWhiteSpace(v)) And($"{col} = @{name}", name, v.Trim()); }
        void EqCi(string col, string name, string? v) { if (!string.IsNullOrWhiteSpace(v)) And(d.EqualsCi(col, "@" + name), name, v.Trim().ToLowerInvariant()); }
        // nazwa dokładna albo z gwiazdką
        void Name(string col, string name, string? v)
        {
            if (string.IsNullOrWhiteSpace(v)) return;
            v = v.Trim().ToLowerInvariant();
            if (v.Contains('*')) And(d.LikeCi(col, "@" + name), name, Like(v).Replace("*", "%")); else And(d.EqualsCi(col, "@" + name), name, v);
        }

        if (q.Domains.Count == 0) w.Append(" AND 1=0"); else And(d.In("domain", "@domains"), "domains", d.List(q.Domains));
        if (q.From is { } f) And("time >= @from", "from", f.ToUniversalTime());
        if (q.To is { } t) And("time < @to", "to", t.ToUniversalTime());
        if (q.Categories.Length > 0) And(d.In("category", "@categories"), "categories", d.List(q.Categories));
        if (q.Actions.Length > 0) And(d.In("action", "@actions"), "actions", d.List(q.Actions));
        if (q.EventIds.Length > 0) And(d.In("event_id", "@eventIds"), "eventIds", d.List(q.EventIds));
        if (q.Success is { } s) w.Append($" AND success = {d.Bool(s)}");      // stała, a nie parametr: tylko wtedy baza użyje indeksu nieudanych zdarzeń
        if (!string.IsNullOrWhiteSpace(q.Sid)) And("(actor_sid = @sid OR target_sid = @sid OR member_sid = @sid)", "sid", q.Sid.Trim());
        Eq("actor_sid", "actorSid", q.ActorSid);
        Name("actor_name", "actor", q.Actor);
        if (!string.IsNullOrWhiteSpace(q.Target))
        {
            var v = Like(q.Target.Trim().ToLowerInvariant()).Replace("*", "%");
            var wild = q.Target.Contains('*');
            And(wild ? $"({d.LikeCi("target_name", "@target")} OR {d.LikeCi("member_name", "@target")} OR {d.LikeCi("object_dn", "@target")})"
                     : $"({d.EqualsCi("target_name", "@target")} OR {d.LikeCi("member_name", "@targetRdn")} OR {d.LikeCi("object_dn", "@targetRdn")})", "target", wild ? v : q.Target.Trim().ToLowerInvariant());
            if (!wild) p.Add("targetRdn", $"%={v},%");
        }
        if (q.TargetSids.Length > 0) And(d.In("target_sid", "@targetSids"), "targetSids", d.List(q.TargetSids));
        Name("computer", "computer", q.Computer);
        Eq("source_ip", "ip", q.Ip);
        Name("source_host", "host", q.Host);
        Eq("actor_logon_id", "logonId", q.LogonId);
        Eq("correlation_id", "correlationId", q.CorrelationId);
        Eq("object_guid", "objectGuid", q.ObjectGuid);
        EqCi("object_dn", "objectDn", q.ObjectDn);
        if (q.Attributes.Length > 0) And(d.In("attribute", "@attributes"), "attributes", d.List(q.Attributes));
        if (q.Statuses.Length > 0) And(d.In("status", "@statuses"), "statuses", d.List(q.Statuses));
        if (q.LogonTypes.Length > 0) And(d.In("logon_type", "@logonTypes"), "logonTypes", d.List(q.LogonTypes));
        if (q.ExcludeMachineActors) w.Append(" AND (actor_name IS NULL OR actor_name NOT LIKE '%$')").Append(" AND (actor_sid IS NULL OR actor_sid NOT IN ('S-1-5-18','S-1-5-19','S-1-5-20'))");
        if (q.DataField is { } df)
        {
            // jsonb oddaje tekst ze spacją po dwukropku, SQL Server trzyma go tak, jak zapisano
            And($"(CAST(data AS {TextType}) LIKE @dataField ESCAPE '!' OR CAST(data AS {TextType}) LIKE @dataField2 ESCAPE '!')", "dataField", $"%\"{Like(df.Key)}\":\"{Like(df.Value)}\"%");
            p.Add("dataField2", $"%\"{Like(df.Key)}\": \"{Like(df.Value)}\"%");
        }
        if (!string.IsNullOrWhiteSpace(q.Text))
        {
            string[] cols = ["actor_name", "target_name", "member_name", "object_dn", "attribute", "attribute_value", "source_ip", "source_host", "computer", "actor_sid", "target_sid", "member_sid"];
            And("(" + string.Join(" OR ", cols.Select(c => d.LikeCi(c, "@text"))) + ")", "text", $"%{Like(q.Text.Trim().ToLowerInvariant())}%");
        }
        return (w.ToString(), p);
    }

    /// <summary>Znaki specjalne LIKE trafiają do wzorca dosłownie (ESCAPE '!').</summary>
    private static string Like(string v) => v.Replace("!", "!!").Replace("%", "!%").Replace("_", "!_").Replace("[", "![");

    public async Task<IReadOnlyList<EventRow>> EventsAsync(EventQuery q, Cursor? after, int limit, bool includeArchive, CancellationToken ct)
    {
        var (w, p) = Where(q);
        if (after is not null) { w += " AND (time < @cTime OR (time = @cTime AND id < @cId))"; p.Add("cTime", after.Time.ToUniversalTime()); p.Add("cId", after.Id); }
        p.Add("offset", 0); p.Add("limit", limit);
        var sql = $"SELECT {RowColumns} FROM events WHERE {w} ORDER BY time DESC, id DESC{Page}";
        var rows = await Q<EventRow>(sql, p, ct);
        if (!includeArchive || archive is null) return rows;
        var old = await Q<EventRow>(sql, p, ct, archive);
        return [.. rows.Concat(old).OrderByDescending(r => r.Time).ThenByDescending(r => r.Id).Take(limit)];
    }

    public async Task<EventFull?> EventAsync(long id, DateTime time, IReadOnlyCollection<string> domains, CancellationToken ct)
    {
        if (domains.Count == 0) return null;
        // czas zawęża do jednej partycji; margines, bo JavaScript zna tylko milisekundy
        var p = new { id, a = time.ToUniversalTime().AddSeconds(-1), b = time.ToUniversalTime().AddSeconds(1), domains = d.List(domains) };
        var sql = $"SELECT {RowColumns}, data, xml, received_at FROM events WHERE id = @id AND time BETWEEN @a AND @b AND {d.In("domain", "@domains")}";
        return (await Q<EventFull>(sql, p, ct)).FirstOrDefault() ?? (archive is null ? null : (await Q<EventFull>(sql, p, ct, archive)).FirstOrDefault());
    }

    public async Task<IReadOnlyList<SessionOrigin>> OriginsAsync(IReadOnlyCollection<(string Computer, string LogonId, DateTime Before)> sessions, CancellationToken ct)
    {
        if (sessions.Count == 0) return [];
        var p = new DynamicParameters(); var parts = new List<string>(); var i = 0;
        foreach (var g in sessions.GroupBy(s => (s.Computer, s.LogonId)))
        {
            parts.Add($"(computer = @c{i} AND actor_logon_id = @l{i} AND time <= @b{i} AND time > @a{i})");
            var before = g.Max(x => x.Before).ToUniversalTime();
            p.Add($"c{i}", g.Key.Computer); p.Add($"l{i}", g.Key.LogonId); p.Add($"b{i}", before.AddSeconds(5)); p.Add($"a{i}", before.AddDays(-30)); i++;
        }
        return await Q<SessionOrigin>($"SELECT computer, actor_logon_id AS logon_id, time, source_ip AS ip, source_host AS host, logon_type, id FROM events WHERE event_id = 4624 AND ({string.Join(" OR ", parts)}) ORDER BY time", p, ct);
    }

    /// <summary>Pełne godziny zakresu, gdy pytanie da się policzyć z event_hourly; null = trzeba czytać eventy.</summary>
    private static (DateTime? From, DateTime? To)? Hours(EventQuery q)
    {
        static DateTime Floor(DateTime t) => new(t.Ticks - t.Ticks % TimeSpan.TicksPerHour, DateTimeKind.Utc);
        // każdy inny filtr, także dodany w przyszłości, wyklucza sumy
        if (q.TargetSids.Length + q.Attributes.Length + q.Statuses.Length + q.LogonTypes.Length > 0) return null;
        var plain = new EventQuery { Domains = q.Domains, From = q.From, To = q.To, Categories = q.Categories, Actions = q.Actions, EventIds = q.EventIds, Success = q.Success, ExcludeMachineActors = q.ExcludeMachineActors, TargetSids = q.TargetSids, Attributes = q.Attributes, Statuses = q.Statuses, LogonTypes = q.LogonTypes };
        if (q != plain || q.Domains.Count == 0) return null;
        DateTime? from = q.From is { } f ? Floor(f.ToUniversalTime().AddTicks(TimeSpan.TicksPerHour - 1)) : null, to = q.To is { } t ? Floor(t.ToUniversalTime()) : null;
        return from >= to ? null : (from, to);
    }
    /// <summary>Pełne godziny z event_hourly, a niepełne brzegi zakresu z samych eventów. Kolumna n to liczba eventów.</summary>
    private DynamicParameters Summed(EventQuery q, (DateTime? From, DateTime? To) h, out string from, params string[] columns)
    {
        var cols = string.Join(", ", columns.Distinct()); var (w, p) = Where(q with { From = null, To = null, ExcludeMachineActors = false }); var raw = Where(q with { From = null, To = null }).Where; var s = new StringBuilder($"SELECT {cols.Replace("time", "hour AS time")}, events AS n FROM event_hourly WHERE {w}");
        if (q.ExcludeMachineActors) s.Append($" AND machine = {d.Bool(false)}");
        if (h.From is { } a) { s.Append(" AND hour >= @h0"); p.Add("h0", a); } if (h.To is { } b) { s.Append(" AND hour < @h1"); p.Add("h1", b); }
        if (q.From is { } f && f.ToUniversalTime() < h.From) { s.Append($" UNION ALL SELECT {cols}, 1 FROM events WHERE {raw} AND time >= @from AND time < @h0"); p.Add("from", f.ToUniversalTime()); }
        if (q.To is { } t && t.ToUniversalTime() > h.To) { s.Append($" UNION ALL SELECT {cols}, 1 FROM events WHERE {raw} AND time >= @h1 AND time < @to"); p.Add("to", t.ToUniversalTime()); }
        from = s.ToString(); return p;
    }

    private static readonly Dictionary<string, string> TimelineKeys = new() { ["category"] = "category", ["action"] = "action", ["domain"] = "domain", ["success"] = "CASE WHEN success = @yes THEN 'success' ELSE 'failure' END" };

    public Task<IReadOnlyList<Bucket>> TimelineAsync(EventQuery q, string by, bool daily, CancellationToken ct)
    {
        var key = TimelineKeys[by];
        if (Hours(q) is { } h)
        {
            var hp = Summed(q, h, out var from, "time", by); hp.Add("yes", true); var hb = d.Bucket("time", daily);
            return Q<Bucket>($"SELECT {hb} AS time, {key} AS \"key\", CAST(sum(n) AS bigint) AS count FROM ({from}) x GROUP BY {hb}, {key} ORDER BY 1", hp, ct);
        }
        var (w, p) = Where(q); var b = d.Bucket("time", daily); p.Add("yes", true);
        return Q<Bucket>($"SELECT {b} AS time, {key} AS \"key\", CAST(count(*) AS bigint) AS count FROM events WHERE {w} GROUP BY {b}, {key} ORDER BY 1", p, ct);
    }

    private static readonly Dictionary<string, (string Key, string Label)> TopKeys = new()
    {
        ["actor"] = ("coalesce(actor_sid, lower(actor_name))", "max(actor_name)"), ["target"] = ("coalesce(target_sid, lower(target_name))", "max(target_name)"), ["member"] = ("member_sid", "max(member_name)"),
        ["ip"] = ("source_ip", "max(source_ip)"), ["host"] = ("lower(source_host)", "max(source_host)"), ["computer"] = ("computer", "max(computer)"), ["status"] = ("status", "max(status)"),
        ["action"] = ("action", "max(action)"), ["category"] = ("category", "max(category)"), ["domain"] = ("domain", "max(domain)"), ["object"] = ("object_guid", "max(object_dn)"), ["attribute"] = ("attribute", "max(attribute)"),
        ["eventId"] = ("event_id", "max(action)"), ["logonType"] = ("logon_type", "max(logon_type)"),
    };
    public static bool IsTopKey(string by) => TopKeys.ContainsKey(by);
    public static bool IsTimelineKey(string by) => TimelineKeys.ContainsKey(by);

    public Task<IReadOnlyList<GroupCount>> TopAsync(EventQuery q, string by, int limit, CancellationToken ct)
    {
        var (w, p) = Where(q); var (key, label) = TopKeys[by]; p.Add("offset", 0); p.Add("limit", limit);
        static string Text(string x) => $"CAST({x} AS varchar(2000))";
        return Q<GroupCount>($"SELECT {Text(key)} AS \"key\", {Text(label)} AS label, CAST(count(*) AS bigint) AS count, min(time) AS first, max(time) AS last FROM events WHERE {w} AND {key} IS NOT NULL GROUP BY {key} ORDER BY count(*) DESC, max(time) DESC{Page}", p, ct);
    }

    public async Task<long> CountAsync(EventQuery q, CancellationToken ct)
    {
        if (Hours(q) is { } h) { var hp = Summed(q, h, out var from, "domain"); return (await Q<long>($"SELECT CAST(coalesce(sum(n), 0) AS bigint) FROM ({from}) x", hp, ct))[0]; }
        var (w, p) = Where(q); return (await Q<long>($"SELECT CAST(count(*) AS bigint) FROM events WHERE {w}", p, ct))[0];
    }

    public Task<IReadOnlyList<NameUse>> NamesOfSidAsync(string sid, IReadOnlyCollection<string> domains, CancellationToken ct) => domains.Count == 0 ? Task.FromResult<IReadOnlyList<NameUse>>([]) : Q<NameUse>($"""
        SELECT name, max(dom) AS domain, min(time) AS first, max(time) AS last, CAST(count(*) AS bigint) AS count FROM (
            SELECT lower(actor_name) AS name, actor_domain AS dom, time FROM events WHERE actor_sid = @sid AND actor_sid_source = 'event' AND actor_name IS NOT NULL AND {d.In("domain", "@domains")}
            UNION ALL SELECT lower(target_name), target_domain, time FROM events WHERE target_sid = @sid AND target_name IS NOT NULL AND {d.In("domain", "@domains")}) x
        GROUP BY name ORDER BY max(time) DESC
        """, new { sid, domains = d.List(domains) }, ct);

    public Task<IReadOnlyList<EventFull>> GpoContentAsync(string domain, string dn, DateTime to, int limit, CancellationToken ct) =>
        Q<EventFull>($"SELECT {RowColumns}, data, '' AS xml, received_at FROM events WHERE event_id = 9101 AND domain = @domain AND lower(object_dn) = @dn AND time <= @to ORDER BY time DESC, id DESC{Page}", new { domain, dn = dn.ToLowerInvariant(), to = to.ToUniversalTime(), offset = 0, limit }, ct);
    public Task<IReadOnlyList<EventFull>> NewEventsAsync(long afterId, int limit, CancellationToken ct) =>
        Q<EventFull>($"SELECT {RowColumns}, data, '' AS xml, received_at FROM events WHERE id > @afterId ORDER BY id{Page}", new { afterId, offset = 0, limit }, ct);
    public async Task<long> MaxEventIdAsync(CancellationToken ct) => (await Q<long>("SELECT coalesce(max(id), 0) FROM events", null, ct))[0];

    // ---------- katalog

    public Task<IReadOnlyList<DirectoryRow>> DirectoryAsync(DirectoryQuery q, CancellationToken ct)
    {
        if (q.Domains.Count == 0) return Task.FromResult<IReadOnlyList<DirectoryRow>>([]);
        var w = new StringBuilder(d.In("domain", "@domains")); var p = new DynamicParameters(new { domains = d.List(q.Domains), offset = q.Offset, limit = q.Limit });
        var order = "lower(coalesce(sam_name, name)), guid"; var now = DateTime.UtcNow; p.Add("cut", now.AddDays(-q.Days)); p.Add("now", now); p.Add("yes", true);
        if (q.Types.Length > 0) { w.Append(" AND ").Append(d.In("type", "@types")); p.Add("types", d.List(q.Types)); }
        if (!q.IncludeDeleted && q.Preset != DirectoryPresets.Deleted) w.Append(" AND deleted_at IS NULL");
        if (q.Groups is { } g)
        {
            var or = new List<string> { d.In("sid", "@gsids") }; p.Add("gsids", d.List(g.Sids)); var i = 0;
            foreach (var r in g.Rids) { p.Add($"grid{i}", $"s-1-5-21-%-{r}"); or.Add(d.LikeCi("sid", $"@grid{i++}")); }
            foreach (var n in g.Names) { p.Add($"gname{i}", n.ToLowerInvariant()); or.Add(d.EqualsCi("sam_name", $"@gname{i++}")); }
            w.Append(" AND type = 'group' AND (").Append(string.Join(" OR ", or)).Append(')');
        }
        if (!string.IsNullOrWhiteSpace(q.Text))
        {
            p.Add("text", $"%{Like(q.Text.Trim().ToLowerInvariant())}%");
            w.Append(" AND (").Append(string.Join(" OR ", new[] { "sam_name", "name", "upn", "dn", "sid" }.Select(c => d.LikeCi(c, "@text")))).Append(')');
        }
        const string on = "enabled = @yes"; // raporty o słabych kontach dotyczą tylko włączonych
        w.Append(q.Preset switch
        {
            null or "" => "",
            DirectoryPresets.Disabled => " AND enabled <> @yes",
            DirectoryPresets.Inactive => $" AND {on} AND last_logon_at < @cut",
            DirectoryPresets.NeverLoggedOn => $" AND {on} AND last_logon_at IS NULL",
            DirectoryPresets.PasswordNeverExpires => $" AND {on} AND (uac & 65536) <> 0",
            DirectoryPresets.PasswordNotRequired => $" AND {on} AND (uac & 32) <> 0",
            DirectoryPresets.NoPreauth => $" AND {on} AND (uac & 4194304) <> 0",
            DirectoryPresets.UnconstrainedDelegation => $" AND {on} AND (uac & 524288) <> 0 AND (uac & 8192) = 0",
            DirectoryPresets.Kerberoastable => $" AND {on} AND type = 'user' AND sam_name <> 'krbtgt' AND CAST(data AS {TextType}) LIKE '%\"servicePrincipalName\"%'",
            DirectoryPresets.OldPassword => $" AND {on} AND password_set_at < @cut",
            DirectoryPresets.AdminCount => " AND admin_count = @yes",
            DirectoryPresets.RecentlyCreated => " AND created_at >= @cut",
            DirectoryPresets.Deleted => " AND deleted_at IS NOT NULL",
            // SERVER_TRUST_ACCOUNT albo PARTIAL_SECRETS_ACCOUNT (kontroler tylko do odczytu)
            DirectoryPresets.DomainControllers => " AND type = 'computer' AND ((uac & 8192) <> 0 OR (uac & 67108864) <> 0)",
            DirectoryPresets.Expired => " AND expires_at < @now",
            _ => throw new ArgumentException($"nieznany raport: {q.Preset}"),
        });
        order = q.Preset switch { DirectoryPresets.Inactive => "last_logon_at, guid", DirectoryPresets.OldPassword => "password_set_at, guid", DirectoryPresets.RecentlyCreated => "created_at DESC, guid", DirectoryPresets.Deleted => "deleted_at DESC, guid", _ => order };
        return Q<DirectoryRow>($"SELECT {DirColumns} FROM directory_objects WHERE {w} ORDER BY {order}{Page}", p, ct);
    }
    public required string TextType { get; init; }

    private Task<IReadOnlyList<DirectoryRow>> DirIn(string column, IReadOnlyCollection<string> values, CancellationToken ct) =>
        values.Count == 0 ? Task.FromResult<IReadOnlyList<DirectoryRow>>([]) : Q<DirectoryRow>($"SELECT {DirColumns} FROM directory_objects WHERE {d.In(column, "@values")}", new { values = d.List(values) }, ct);
    public Task<IReadOnlyList<DirectoryRow>> DirectoryBySidAsync(IReadOnlyCollection<string> sids, CancellationToken ct) => DirIn("sid", sids, ct);
    public Task<IReadOnlyList<DirectoryRow>> DirectoryByGuidAsync(IReadOnlyCollection<string> guids, CancellationToken ct) => DirIn("guid", guids, ct);

    // Członek z innego lasu to w grupie obiekt CN=<SID>,CN=ForeignSecurityPrincipals,...; z innej domeny tego samego lasu: zwykły DN
    private const string Foreign = "member_dn LIKE 'CN=S-1-%'";
    private sealed record ForeignMember(string GroupGuid, string MemberDn) { public string Sid => MemberDn.Split(',')[0][3..]; }

    public async Task<IReadOnlyList<DirectoryRow>> MembersAsync(IReadOnlyCollection<string> groupGuids, CancellationToken ct)
    {
        if (groupGuids.Count == 0) return [];
        var p = new { groupGuids = d.List(groupGuids) }; var inGroups = d.In("group_guid", "@groupGuids");
        var rows = new List<DirectoryRow>(await Q<DirectoryRow>($"SELECT {DirColumns} FROM directory_objects WHERE deleted_at IS NULL AND lower(dn) IN (SELECT lower(member_dn) FROM directory_members WHERE {inGroups})", p, ct));
        rows.AddRange(await Q<DirectoryRow>($"SELECT {DirColumns} FROM directory_objects WHERE deleted_at IS NULL AND primary_group_sid IN (SELECT sid FROM directory_objects WHERE {d.In("guid", "@groupGuids")})", p, ct));
        var foreign = await Q<ForeignMember>($"SELECT group_guid, member_dn FROM directory_members WHERE {inGroups} AND {Foreign}", p, ct);
        rows.AddRange((await DirectoryBySidAsync([.. foreign.Select(f => f.Sid).Distinct()], ct)).Where(x => x.DeletedAt is null));
        return [.. rows.DistinctBy(r => r.Guid)];
    }

    public async Task<IReadOnlyList<DirectoryRow>> ParentsAsync(IReadOnlyCollection<DirectoryRow> of, CancellationToken ct)
    {
        if (of.Count == 0) return [];
        var sids = of.Select(o => o.Sid).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        var rows = new List<DirectoryRow>(await Q<DirectoryRow>($"SELECT {DirColumns} FROM directory_objects WHERE deleted_at IS NULL AND guid IN (SELECT group_guid FROM directory_members WHERE {d.In("lower(member_dn)", "@dns")})", new { dns = d.List(of.Select(x => x.Dn.ToLowerInvariant()).ToArray()) }, ct));
        rows.AddRange(await DirectoryBySidAsync([.. of.Select(o => o.PrimaryGroupSid).OfType<string>().Distinct()], ct));
        rows.AddRange(await DirectoryByGuidAsync([.. (await Q<ForeignMember>($"SELECT group_guid, member_dn FROM directory_members WHERE {Foreign}", null, ct)).Where(f => sids.Contains(f.Sid)).Select(f => f.GroupGuid).Distinct()], ct));
        return [.. rows.Where(r => r.DeletedAt is null).DistinctBy(r => r.Guid)];
    }

    public Task<IReadOnlyList<DomainRow>> DomainsAsync(CancellationToken ct) => Q<DomainRow>("SELECT domain, netbios, sid, synced_at, object_count, data FROM directory_domains ORDER BY domain", null, ct);
    public Task<IReadOnlyList<AgentStatus>> AgentsAsync(CancellationToken ct) => Q<AgentStatus>("SELECT * FROM agent_status ORDER BY agent", null, ct);
    public Task<IReadOnlyList<SourceRow>> SourcesAsync(CancellationToken ct) => Q<SourceRow>("SELECT computer, last_seen, last_event_time FROM source_status ORDER BY computer", null, ct);

    // ---------- tabele panelu

    public Task<IReadOnlyList<RoleAssignment>> AssignmentsAsync(CancellationToken ct) => Q<RoleAssignment>("SELECT * FROM role_assignments ORDER BY group_name, role", null, ct);
    public Task AddAssignmentAsync(RoleAssignment a, CancellationToken ct) => X("INSERT INTO role_assignments (id, group_sid, group_name, role, domains, created_by, created_at) VALUES (@Id, @GroupSid, @GroupName, @Role, @Domains, @CreatedBy, @CreatedAt)", a, ct);
    public async Task<bool> DeleteAssignmentAsync(string id, CancellationToken ct) => await X("DELETE FROM role_assignments WHERE id = @id", new { id }, ct) > 0;

    public Task<IReadOnlyList<Setting>> SettingsAsync(CancellationToken ct) => Q<Setting>("SELECT \"key\", value, updated_by, updated_at FROM panel_settings", null, ct);
    private const string UpdateSetting = "UPDATE panel_settings SET value = @Value, updated_by = @UpdatedBy, updated_at = @UpdatedAt WHERE \"key\" = @Key", InsertSetting = "INSERT INTO panel_settings (\"key\", value, updated_by, updated_at) VALUES (@Key, @Value, @UpdatedBy, @UpdatedAt)";
    public async Task SetSettingAsync(Setting s, CancellationToken ct) { if (await X(UpdateSetting, s, ct) == 0) await X(InsertSetting, s, ct); }
    public async Task<bool> SetSettingsAsync(IReadOnlyCollection<SettingChange> changes, IReadOnlyCollection<AuditEntry> audit, CancellationToken ct)
    {
        await using var c = await main.OpenConnectionAsync(ct); await using var tx = await c.BeginTransactionAsync(ct);
        foreach (var x in changes.OrderBy(x => x.New.Key, StringComparer.Ordinal))
        {
            var n = x.Old is null
                ? await c.ExecuteAsync(new CommandDefinition(InsertSetting.Replace("VALUES (@Key, @Value, @UpdatedBy, @UpdatedAt)", "SELECT @Key, @Value, @UpdatedBy, @UpdatedAt WHERE NOT EXISTS (SELECT 1 FROM panel_settings WHERE \"key\" = @Key)"), x.New, tx, cancellationToken: ct))
                : await c.ExecuteAsync(new CommandDefinition(UpdateSetting + " AND updated_at = @was", new { x.New.Key, x.New.Value, x.New.UpdatedBy, x.New.UpdatedAt, was = x.Old.UpdatedAt }, tx, cancellationToken: ct));
            if (n == 0) return false;       // bez zatwierdzenia transakcja się cofa
        }
        foreach (var a in audit) await Audit(c, tx, a, ct);
        await tx.CommitAsync(ct); return true;
    }
    public Task<IReadOnlyList<SavedSearch>> SavedSearchesAsync(string ownerSid, CancellationToken ct) => Q<SavedSearch>("SELECT * FROM saved_searches WHERE owner_sid = @ownerSid OR shared = @yes ORDER BY name", new { ownerSid, yes = true }, ct);
    public Task AddSavedSearchAsync(SavedSearch s, CancellationToken ct) => X("INSERT INTO saved_searches (id, owner_sid, name, query, shared, created_at) VALUES (@Id, @OwnerSid, @Name, @Query, @Shared, @CreatedAt)", s, ct);
    public async Task<bool> DeleteSavedSearchAsync(string id, string ownerSid, CancellationToken ct) => await X("DELETE FROM saved_searches WHERE id = @id AND owner_sid = @ownerSid", new { id, ownerSid }, ct) > 0;

    private string AlertWhere(string? status, DateTime? from, string? severity, string? rule) => $"{d.In("domain", "@domains")}{(status is null ? "" : " AND status = @status")}{(from is null ? "" : " AND last_event >= @from")}{(severity is null ? "" : " AND severity = @severity")}{(rule is null ? "" : " AND \"rule\" = @rule")}";
    public Task<IReadOnlyList<Alert>> AlertsAsync(IReadOnlyCollection<string> domains, string? status, DateTime? from, int limit, CancellationToken ct, string? severity = null, string? rule = null, int offset = 0) => domains.Count == 0 ? Task.FromResult<IReadOnlyList<Alert>>([]) :
        Q<Alert>($"SELECT * FROM alerts WHERE {AlertWhere(status, from, severity, rule)} ORDER BY last_event DESC, id{Page}", new { domains = d.List(domains), status, from = from?.ToUniversalTime(), severity, rule, offset, limit }, ct);
    public Task<IReadOnlyList<AlertCount>> AlertCountsAsync(IReadOnlyCollection<string> domains, string? status, DateTime? from, CancellationToken ct) => domains.Count == 0 ? Task.FromResult<IReadOnlyList<AlertCount>>([]) :
        Q<AlertCount>($"SELECT \"rule\", severity, CAST(count(*) AS bigint) AS count FROM alerts WHERE {AlertWhere(status, from, null, null)} GROUP BY \"rule\", severity", new { domains = d.List(domains), status, from = from?.ToUniversalTime() }, ct);
    public async Task<Alert?> AlertAsync(string id, CancellationToken ct) => (await Q<Alert>("SELECT * FROM alerts WHERE id = @id", new { id }, ct)).FirstOrDefault();

    private sealed record AlertState { public string Id { get; init; } = ""; public string Status { get; init; } = ""; public DateTime LastEvent { get; init; } public int EventCount { get; init; } }

    public async Task<bool> RaiseAlertAsync(Alert a, CancellationToken ct, bool reopen = true)
    {
        const string upd = "UPDATE alerts SET last_event = CASE WHEN last_event < @LastEvent THEN @LastEvent ELSE last_event END, event_count = CASE WHEN event_count < @EventCount THEN @EventCount ELSE event_count END, title = @Title, details = @Details, title_en = @TitleEn, details_en = @DetailsEn, updated_at = @UpdatedAt WHERE dedupe_key = @DedupeKey AND (event_count < @EventCount OR last_event < @LastEvent)";
        if ((await Q<AlertState>("SELECT id, status, last_event, event_count FROM alerts WHERE dedupe_key = @DedupeKey", a, ct)).FirstOrDefault() is { } old)
        {
            await X(upd, a, ct);
            // atak trwa dalej po zamknięciu alertu albo doszły spóźnione zdarzenia: bez tego nikt by się o tym nie dowiedział; oznaczonych jako fałszywe nie ruszamy
            if (reopen && old.Status == "closed" && (old.LastEvent < a.LastEvent || old.EventCount < a.EventCount))
            {
                await X("UPDATE alerts SET status = 'open', opened_at = @now WHERE id = @id AND status = 'closed'", new { id = old.Id, now = a.UpdatedAt }, ct);
                await X("INSERT INTO alert_notes (id, alert_id, author, status, note, created_at) VALUES (@id, @alert, 'ADMonitoring', 'open', @note, @now)", new { id = Guid.NewGuid().ToString("N"), alert = old.Id, note = "Nowe zdarzenia po zamknięciu alertu. / New events after the alert was closed.", now = a.UpdatedAt }, ct);
            }
            return false;
        }
        await X("INSERT INTO alerts (id, dedupe_key, \"rule\", severity, domain, title, details, title_en, details_en, subject_sid, subject_name, first_event, last_event, event_count, query, status, assigned_to, created_at, updated_at, opened_at) VALUES (@Id, @DedupeKey, @Rule, @Severity, @Domain, @Title, @Details, @TitleEn, @DetailsEn, @SubjectSid, @SubjectName, @FirstEvent, @LastEvent, @EventCount, @Query, @Status, @AssignedTo, @CreatedAt, @UpdatedAt, @CreatedAt)", a, ct);
        return true;
    }
    public async Task<IReadOnlyList<Alert>> AlertsByIdAsync(IReadOnlyCollection<string> ids, CancellationToken ct) => ids.Count == 0 ? [] : await Q<Alert>($"SELECT * FROM alerts WHERE {d.In("id", "@ids")}", new { ids = d.List(ids) }, ct);
    public async Task<IReadOnlyList<Alert>> UpdateAlertsAsync(IReadOnlyCollection<AlertChange> seen, string status, string author, string note, DateTime now, Func<IReadOnlyList<Alert>, AuditEntry> audit, CancellationToken ct)
    {
        await using var c = await main.OpenConnectionAsync(ct); await using var tx = await c.BeginTransactionAsync(ct); var done = new List<Alert>();
        foreach (var (a, same) in seen.OrderBy(x => x.Alert.Id, StringComparer.Ordinal))      // stała kolejność: dwie osoby naraz nie zablokują się nawzajem
        {
            // przejście do „W toku” przypisuje osobie, która klika; notatka i zamknięcie zostawiają dotychczasową
            var who = status == "open" ? "NULL" : status == "in_progress" && a.Status != status ? "@author" : "COALESCE(assigned_to, @author)";
            if (await c.ExecuteAsync(new CommandDefinition($"UPDATE alerts SET status = @status, assigned_to = {who}, updated_at = @now WHERE id = @id AND status = @was{(same ? " AND last_event = @last AND event_count = @count" : "")}", new { id = a.Id, status, author, now, was = a.Status, last = a.LastEvent, count = a.EventCount }, tx, cancellationToken: ct)) == 0) continue;
            await c.ExecuteAsync(new CommandDefinition("INSERT INTO alert_notes (id, alert_id, author, status, note, created_at) VALUES (@id, @alert, @author, @status, @note, @now)", new { id = Guid.NewGuid().ToString("N"), alert = a.Id, author, status, note, now }, tx, cancellationToken: ct));
            done.Add(a);
        }
        if (done.Count > 0) await Audit(c, tx, audit(done), ct);
        await tx.CommitAsync(ct); return done;
    }
    public Task<IReadOnlyList<AlertNote>> AlertNotesAsync(string alertId, CancellationToken ct) => Q<AlertNote>("SELECT * FROM alert_notes WHERE alert_id = @alertId ORDER BY created_at", new { alertId }, ct);

    public Task<IReadOnlyList<Alert>> AlertsToNotifyAsync(string channel, DateTime since, string[] severities, string[] rules, string[] domains, int limit, CancellationToken ct) =>
        Q<Alert>($"SELECT a.* FROM alerts a WHERE a.opened_at >= @since AND a.status = 'open' AND {d.In("a.severity", "@severities")}{(rules.Length > 0 ? " AND " + d.In("a.\"rule\"", "@rules") : "")}{(domains.Length > 0 ? " AND " + d.In("a.domain", "@domains") : "")} AND NOT EXISTS (SELECT 1 FROM notifications n WHERE n.channel = @channel AND n.alert_id = a.id AND n.opened_at = a.opened_at AND n.status <> 'pending') ORDER BY a.opened_at, a.id{Page}",
            new { channel, since = since.ToUniversalTime(), severities = d.List(severities), rules = d.List(rules), domains = d.List(domains), offset = 0, limit }, ct);
    public async Task SaveNotificationsAsync(IReadOnlyCollection<Alert> alerts, string channel, string status, string? error, DateTime now, CancellationToken ct)
    {
        await using var c = await main.OpenConnectionAsync(ct); await using var tx = await c.BeginTransactionAsync(ct);
        foreach (var a in alerts)
        {
            var p = new { id = a.Id, channel, opened = a.OpenedAt, status, error, now };
            if (await c.ExecuteAsync(new CommandDefinition("UPDATE notifications SET status = @status, error = @error, attempts = attempts + 1, updated_at = @now WHERE channel = @channel AND alert_id = @id AND opened_at = @opened", p, tx, cancellationToken: ct)) == 0)
                await c.ExecuteAsync(new CommandDefinition("INSERT INTO notifications (alert_id, channel, opened_at, status, attempts, error, updated_at) VALUES (@id, @channel, @opened, @status, 1, @error, @now)", p, tx, cancellationToken: ct));
        }
        await tx.CommitAsync(ct);
    }
    public Task ExpireNotificationsAsync(DateTime before, DateTime now, CancellationToken ct) => X("UPDATE notifications SET status = 'failed', updated_at = @now WHERE status = 'pending' AND opened_at < @before", new { before = before.ToUniversalTime(), now }, ct);
    public Task<IReadOnlyList<ChannelState>> NotificationStateAsync(CancellationToken ct) => Q<ChannelState>("SELECT channel, status, CAST(count(*) AS bigint) AS count, max(updated_at) AS last, max(error) AS error FROM notifications GROUP BY channel, status", null, ct);

    private const string RunColumns = "id, definition_id, name, pack, domains, period_from, period_to, created_at, created_by, language, summary, sha256";
    public async Task<bool> AddReportAsync(ReportRun r, ReportFiles f, CancellationToken ct, ReportDelivery? delivery = null)
    {
        if (r.DefinitionId is not null && (await ReportPeriodsAsync(r.DefinitionId, ct)).Contains(r.PeriodFrom)) return false;
        await using var c = await main.OpenConnectionAsync(ct); await using var tx = await c.BeginTransactionAsync(ct);
        await c.ExecuteAsync(new CommandDefinition($"INSERT INTO report_runs ({RunColumns}, html, csv) VALUES (@Id, @DefinitionId, @Name, @Pack, @Domains, @PeriodFrom, @PeriodTo, @CreatedAt, @CreatedBy, @Language, @Summary, @Sha256, @Html, @Csv)",
            new { r.Id, r.DefinitionId, r.Name, r.Pack, r.Domains, r.PeriodFrom, r.PeriodTo, r.CreatedAt, r.CreatedBy, r.Language, r.Summary, r.Sha256, f.Html, f.Csv }, tx, cancellationToken: ct));
        if (delivery is not null) await c.ExecuteAsync(new CommandDefinition(InsertDelivery, delivery, tx, cancellationToken: ct));
        await tx.CommitAsync(ct); return true;
    }
    public Task<IReadOnlyList<ReportRun>> ReportsAsync(int limit, CancellationToken ct) => Q<ReportRun>($"SELECT {RunColumns} FROM report_runs ORDER BY created_at DESC{Page}", new { offset = 0, limit }, ct);
    public async Task<ReportRun?> ReportAsync(string id, CancellationToken ct) => (await Q<ReportRun>($"SELECT {RunColumns} FROM report_runs WHERE id = @id", new { id }, ct)).FirstOrDefault();
    public async Task<ReportFiles?> ReportFilesAsync(string id, CancellationToken ct) => (await Q<ReportFiles>("SELECT html, csv FROM report_runs WHERE id = @id", new { id }, ct)).FirstOrDefault();
    public Task<IReadOnlyList<DateTime>> ReportPeriodsAsync(string definitionId, CancellationToken ct) => Q<DateTime>("SELECT period_from FROM report_runs WHERE definition_id = @definitionId", new { definitionId }, ct);
    public Task AddSignoffAsync(ReportSignoff s, CancellationToken ct) => X("INSERT INTO report_signoffs (id, run_id, signed_at, user_sid, user_name, decision, note, sha256) VALUES (@Id, @RunId, @SignedAt, @UserSid, @UserName, @Decision, @Note, @Sha256)", s, ct);
    public async Task<IReadOnlyList<ReportSignoff>> SignoffsAsync(IReadOnlyCollection<string> runIds, CancellationToken ct) => runIds.Count == 0 ? [] : await Q<ReportSignoff>($"SELECT * FROM report_signoffs WHERE {d.In("run_id", "@ids")} ORDER BY signed_at", new { ids = d.List(runIds) }, ct);
    private const string InsertDelivery = "INSERT INTO report_deliveries (run_id, status, attempts, error, updated_at) VALUES (@RunId, @Status, @Attempts, @Error, @UpdatedAt)";
    public Task<IReadOnlyList<ReportDelivery>> PendingDeliveriesAsync(CancellationToken ct) => Q<ReportDelivery>("SELECT * FROM report_deliveries WHERE status = 'pending' ORDER BY updated_at", null, ct);
    public async Task SaveDeliveryAsync(ReportDelivery v, CancellationToken ct)
    {
        await using var c = await main.OpenConnectionAsync(ct);
        if (await c.ExecuteAsync(new CommandDefinition("UPDATE report_deliveries SET status = @Status, attempts = @Attempts, error = @Error, updated_at = @UpdatedAt WHERE run_id = @RunId", v, cancellationToken: ct)) == 0)
            await c.ExecuteAsync(new CommandDefinition(InsertDelivery, v, cancellationToken: ct));
    }
    public async Task<IReadOnlyList<ReportDelivery>> DeliveriesAsync(IReadOnlyCollection<string> runIds, CancellationToken ct) => runIds.Count == 0 ? [] : await Q<ReportDelivery>($"SELECT * FROM report_deliveries WHERE {d.In("run_id", "@ids")}", new { ids = d.List(runIds) }, ct);

    public Task AuditAsync(string? userSid, string userName, string? ip, string action, string details, CancellationToken ct) =>
        X(InsertAudit, new { now = DateTime.UtcNow, userSid, userName, ip, action, details }, ct);
    private const string InsertAudit = "INSERT INTO panel_audit (time, user_sid, user_name, ip, action, details) VALUES (@now, @userSid, @userName, @ip, @action, @details)";
    private static Task Audit(DbConnection c, DbTransaction tx, AuditEntry a, CancellationToken ct) => c.ExecuteAsync(new CommandDefinition(InsertAudit, new { now = DateTime.UtcNow, userSid = a.UserSid, userName = a.UserName, ip = a.Ip, action = a.Action, details = a.Details }, tx, cancellationToken: ct));
    public Task<IReadOnlyList<PanelAuditRow>> PanelAuditAsync(long? beforeId, int limit, CancellationToken ct) =>
        Q<PanelAuditRow>($"SELECT * FROM panel_audit{(beforeId is null ? "" : " WHERE id < @beforeId")} ORDER BY id DESC{Page}", new { beforeId, offset = 0, limit }, ct);

    // ---------- retencja: panel tylko czyta

    public async Task<RetentionPolicy?> PolicyAsync(CancellationToken ct) => (await Q<RetentionPolicy>("SELECT archive_after_months, delete_after_months FROM retention_policy", null, ct)).FirstOrDefault();
    public async Task<DateTime?> OldestEventAsync(CancellationToken ct)
    {
        async Task<DateTime?> First(DbDataSource db) { var r = await Q<DateTime>($"SELECT time FROM events ORDER BY time{Page}", new { offset = 0, limit = 1 }, ct, db); return r.Count > 0 ? r[0] : null; }
        var a = await First(main); var b = archive is null ? null : await First(archive);
        return a is null || b < a ? b : a;
    }
    public Task<IReadOnlyList<MaintenanceLogEntry>> MaintenanceLogAsync(CancellationToken ct) => Q<MaintenanceLogEntry>(LogSql, null, ct);
    public async Task<IReadOnlyList<MaintenanceLogEntry>> ArchiveLogAsync(CancellationToken ct) => archive is null ? [] : await Q<MaintenanceLogEntry>(LogSql, null, ct, archive);
    internal const string LogSql = "SELECT id, time, operation, details, request_id, previous_hash, hash, login FROM maintenance_log ORDER BY id";
}
