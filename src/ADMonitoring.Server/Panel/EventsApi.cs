using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ADMonitoring.Core;
using ADMonitoring.Storage;

namespace ADMonitoring.Server;

/// <summary>Filtr z adresu URL. Domeny są przycinane do tych, do których użytkownik ma prawo.</summary>
public sealed class EventFilter
{
    public DateTime? From { get; set; }
    public DateTime? To { get; set; }
    public string[]? Domain { get; set; }
    public string[]? Category { get; set; }
    public string[]? Action { get; set; }
    public int[]? EventId { get; set; }
    public bool? Success { get; set; }
    public string? Sid { get; set; }
    public string? ActorSid { get; set; }
    public string? Actor { get; set; }
    public string? Target { get; set; }
    public string[]? TargetSid { get; set; }
    public string? Computer { get; set; }
    public string? Ip { get; set; }
    public string? Host { get; set; }
    public string? LogonId { get; set; }
    public string? CorrelationId { get; set; }
    public string? ObjectGuid { get; set; }
    public string? ObjectDn { get; set; }
    public string[]? Attribute { get; set; }
    public string[]? Status { get; set; }
    public int[]? LogonType { get; set; }
    public string? Text { get; set; }
    public bool? NoMachines { get; set; }
    /// <summary>Szablon, z którego wydano certyfikat (dokładna nazwa).</summary>
    public string? Template { get; set; }
    /// <summary>Tylko zmiany w grupach uprzywilejowanych.</summary>
    public bool? Privileged { get; set; }

    public EventQuery ToQuery(UserAccess a, int level = 1)
    {
        var mine = a.Domains(level);
        return new()
        {
            From = From, To = To, Domains = Domain is { Length: > 0 } d ? [.. mine.Intersect(d, StringComparer.OrdinalIgnoreCase)] : mine, Categories = Category ?? [], Actions = Action ?? [], EventIds = EventId ?? [], Success = Success,
            Sid = Sid, ActorSid = ActorSid, Actor = Actor, Target = Target, TargetSids = TargetSid ?? [], Computer = Computer, Ip = Ip, Host = Host, LogonId = LogonId, CorrelationId = CorrelationId, ObjectGuid = ObjectGuid, ObjectDn = ObjectDn,
            Attributes = Attribute ?? [], Statuses = Status ?? [], LogonTypes = LogonType ?? [], Text = Text, ExcludeMachineActors = NoMachines ?? false, DataField = Template is { Length: > 0 } t ? new("CertificateTemplate", t) : null,
        };
    }
}

public sealed record NameInfo(string Name, string? Domain, string? Type, string? Guid, bool Deleted);

/// <summary>Zamienia SID-y, GUID-y GPO i DN-y z eventów na nazwy z katalogu.</summary>
public sealed partial class NameResolver(IPanelStore store, IHttpContextAccessor? http = null)
{
    [GeneratedRegex(@"\{[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}")] private static partial Regex GuidRegex();

    public async Task<Dictionary<string, NameInfo>> ForSidsAsync(IEnumerable<string?> sids, CancellationToken ct)
    {
        var ids = sids.Where(s => s is not null).Select(s => s!).Distinct().ToList(); var r = new Dictionary<string, NameInfo>();
        foreach (var part in ids.Chunk(900))
            foreach (var o in (await store.DirectoryBySidAsync(part, ct)).OrderBy(o => o.DeletedAt is null ? 1 : 0))
                r[o.Sid!] = new(o.SamName ?? o.Name, o.Domain, o.Type, o.Guid, o.DeletedAt is not null);
        foreach (var s in ids) if (WellKnownSids.Name(s, http?.HttpContext?.En() == true) is { } n) r[s] = new(n, null, "builtin", null, false);
        return r;
    }

    /// <summary>GUID GPO (z DN lub gPLink) -> nazwa.</summary>
    public async Task<Dictionary<string, NameInfo>> ForGposAsync(IEnumerable<string?> texts, CancellationToken ct)
    {
        var ids = texts.Where(t => t is not null).SelectMany(t => GuidRegex().Matches(t!).Select(m => m.Value.ToUpperInvariant())).Distinct().ToHashSet();
        return ids.Count == 0 ? [] : (await AllGposAsync(ct)).Where(g => ids.Contains(g.Key)).ToDictionary();
    }

    private (DateTime Until, Dictionary<string, NameInfo> Map) _gpos;
    /// <summary>Wszystkie znane GPO. Nazwy tych, które usunięto przed pierwszą synchronizacją, bierzemy z eventów (atrybut displayName).</summary>
    public async Task<Dictionary<string, NameInfo>> AllGposAsync(CancellationToken ct)
    {
        if (_gpos.Until > DateTime.UtcNow) return _gpos.Map;
        var domains = await AllDomains(ct); var r = new Dictionary<string, NameInfo>();
        foreach (var e in await store.EventsAsync(new() { Domains = domains, EventIds = [5136], Attributes = ["displayName"], Categories = [Categories.Gpo] }, null, 2000, false, ct))
            if (e.ValueChange == "added" && GpoId(e.ObjectDn) is { } id) r.TryAdd(id, new(e.AttributeValue ?? id, e.Domain, DirectoryTypes.Gpo, e.ObjectGuid, true));
        foreach (var g in await store.DirectoryAsync(new() { Domains = domains, Types = [DirectoryTypes.Gpo], IncludeDeleted = true, Limit = 5000 }, ct))
            if (GpoId(g.Dn) is { } id) r[id] = new(g.Name, g.Domain, g.Type, g.Guid, g.DeletedAt is not null);
        _gpos = (DateTime.UtcNow.AddSeconds(30), r);
        return r;
    }
    /// <summary>{GUID} GPO z DN samego GPO albo jego podkontenera.</summary>
    public static string? GpoId(string? dn) => dn is not null && dn.Contains("CN=Policies,", StringComparison.OrdinalIgnoreCase) && GuidRegex().Match(dn) is { Success: true } m ? m.Value.ToUpperInvariant() : null;
    private async Task<IReadOnlyCollection<string>> AllDomains(CancellationToken ct) => [.. (await store.DomainsAsync(ct)).Select(d => d.Domain)];
}

public static class EventsApi
{
    public const int MaxExport = 100_000;

    public static void MapEvents(this RouteGroupBuilder g)
    {
        g.MapGet("/events", async (EventFilterBinder f, HttpContext http, IPanelStore store, NameResolver names, string? cursor, int? limit, bool? archive, CancellationToken ct) =>
        {
            var a = http.Access(); var n = Math.Clamp(limit ?? 100, 1, 500); var q = await Expand(f.Value, a, store, ct);
            var rows = await store.EventsAsync(q, ParseCursor(cursor), n, archive ?? false, ct);
            return Results.Ok(await Page(rows, rows.Count == n ? $"{rows[^1].Time:O}|{rows[^1].Id}" : null, store, names, ct));
        });

        g.MapGet("/events/count", async (EventFilterBinder f, HttpContext http, IPanelStore store, CancellationToken ct) => Results.Ok(new { count = await store.CountAsync(await Expand(f.Value, http.Access(), store, ct), ct) }));

        g.MapGet("/events/{id:long}", async (long id, DateTime time, HttpContext http, IPanelStore store, NameResolver names, CancellationToken ct) =>
        {
            var a = http.Access();
            if (await store.EventAsync(id, time, a.Domains(1), ct) is not { } e) return Results.NotFound();
            var raw = a.Can(e.Domain, 2);
            // zmiana w AD to zwykle kilka eventów o tym samym numerze operacji: stara wartość, nowa wartość, kolejne atrybuty
            var related = e.CorrelationId is null ? [] : await store.EventsAsync(new() { Domains = [e.Domain], CorrelationId = e.CorrelationId, From = e.Time.AddMinutes(-5), To = e.Time.AddMinutes(5) }, null, 100, e.Time < DateTime.UtcNow.AddDays(-27), ct);     // archiwum ma tylko pełne, starsze miesiące
            var changes = Changes(related.Count > 0 ? related : [e]);
            var acl = new List<AceChange>(); var domainSid = (await store.DomainsAsync(ct)).FirstOrDefault(d => d.Domain == e.Domain)?.Sid;
            foreach (var c in changes.Where(c => string.Equals(c.Attribute, "nTSecurityDescriptor", StringComparison.OrdinalIgnoreCase))) acl.AddRange(Sddl.Diff(c.Before.FirstOrDefault(), c.After.FirstOrDefault(), domainSid, http.En()));
            var sids = related.Append(e).SelectMany(x => new[] { x.ActorSid, x.TargetSid, x.MemberSid }).Concat(acl.Select(x => x.Trustee));
            return Results.Ok(new
            {
                Event = e with { Xml = raw ? e.Xml : "", Data = e.EventId == GpoContent.EventId ? GpoContent.StripData(e.Data) : e.Data }, CanSeeRaw = raw, Message = Message(e.Xml), Related = related.Where(x => x.Id != e.Id), Changes = changes, Acl = acl,
                Origin = (await Origins([e], store, ct)).FirstOrDefault(), Names = await names.ForSidsAsync(sids, ct),
                Gpos = await names.ForGposAsync(related.Append(e).SelectMany(x => new[] { x.ObjectDn, x.AttributeValue }), ct),
            });
        });

        // kopia bez danych organizacji; XML tylko dla tych, którzy widzą surowy event
        g.MapGet("/events/{id:long}/anonymized", async (long id, DateTime time, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var a = http.Access();
            if (await store.EventAsync(id, time, a.Domains(1), ct) is not { } e) return Results.NotFound();
            var (xml, message) = (await Anonymizer.CreateAsync(store, ct)).Anonymize(e.EventId == GpoContent.EventId ? GpoContent.StripXml(e.Xml, true) : e.Xml, e.EventId == GpoContent.EventId ? null : Message(e.Xml));
            return Results.Ok(new { Xml = a.Can(e.Domain, 2) ? xml : null, Message = message });
        });

        g.MapGet("/events/export", async (EventFilterBinder f, HttpContext http, IPanelStore store, bool? archive, CancellationToken ct) =>
        {
            var a = http.Access(); var q = await Expand(f.Value, a, store, ct, level: 2);
            if (q.Domains.Count == 0) return Results.StatusCode(403);
            await store.AuditAsync(a.Sid, a.Name, http.Ip(), "export", http.Request.QueryString.Value ?? "", ct);
            return Results.Stream(async s =>
            {
                await using var w = new StreamWriter(s, new UTF8Encoding(true));
                var en = http.En();
                await w.WriteLineAsync(en ? "Time (UTC);Domain;Computer;ID;Category;Action;Result;Actor;Actor SID;Target;Target SID;Member;Member SID;Object;Attribute;Value;Change;IP address;Host;Logon type;Status;Log;Record number"
                    : "Czas (UTC);Domena;Komputer;ID;Kategoria;Działanie;Wynik;Wykonawca;SID wykonawcy;Cel;SID celu;Członek;SID członka;Obiekt;Atrybut;Wartość;Zmiana;Adres IP;Host;Typ logowania;Status;Dziennik;Nr rekordu");
                Cursor? c = null; var total = 0;
                while (total < MaxExport)
                {
                    var rows = await store.EventsAsync(q, c, 500, archive ?? false, ct); if (rows.Count == 0) break;
                    foreach (var r in rows)
                        await w.WriteLineAsync(string.Join(';', new object?[] { r.Time.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture), r.Domain, r.Computer, r.EventId, r.Category, r.Action, r.Success ? (en ? "success" : "sukces") : (en ? "failure" : "niepowodzenie"), Join(r.ActorDomain, r.ActorName), r.ActorSid, Join(r.TargetDomain, r.TargetName), r.TargetSid, r.MemberName, r.MemberSid, r.ObjectDn, r.Attribute, r.AttributeValue, r.ValueChange, r.SourceIp, r.SourceHost, r.LogonType, r.Status, r.Channel, r.RecordId }.Select(Csv)));
                    total += rows.Count; c = new(rows[^1].Time, rows[^1].Id); if (rows.Count < 500) break;
                }
            }, "text/csv; charset=utf-8", $"admonitoring-{DateTime.UtcNow:yyyyMMdd-HHmmss}.csv");
        });

        g.MapGet("/timeline", async (EventFilterBinder f, string? by, bool? daily, HttpContext http, IPanelStore store, CancellationToken ct) =>
            SqlPanelStore.IsTimelineKey(by ?? "category") ? Results.Ok(await store.TimelineAsync(await Expand(f.Value, http.Access(), store, ct), by ?? "category", daily ?? false, ct)) : Results.BadRequest());

        g.MapGet("/top", async (EventFilterBinder f, string by, int? limit, HttpContext http, IPanelStore store, NameResolver names, CancellationToken ct) =>
        {
            if (!SqlPanelStore.IsTopKey(by)) return Results.BadRequest();
            var rows = await store.TopAsync(await Expand(f.Value, http.Access(), store, ct), by, Math.Clamp(limit ?? 10, 1, 200), ct);
            return Results.Ok(new { Rows = rows, Names = by is "actor" or "target" or "member" ? await names.ForSidsAsync(rows.Select(r => r.Key).Where(k => k?.StartsWith("S-1-", StringComparison.Ordinal) == true), ct) : [], Gpos = by == "object" ? await names.ForGposAsync(rows.Select(r => r.Label), ct) : [] });
        });
    }

    internal static async Task<object> Page(IReadOnlyList<EventRow> rows, string? next, IPanelStore store, NameResolver names, CancellationToken ct) => new
    {
        Rows = rows, Next = next, Names = await names.ForSidsAsync(rows.SelectMany(r => new[] { r.ActorSid, r.TargetSid, r.MemberSid }), ct),
        Gpos = await names.ForGposAsync(rows.SelectMany(r => new[] { r.ObjectDn, r.Attribute == "gPLink" ? r.AttributeValue : null }), ct), Origins = await Origins(rows, store, ct),
    };

    internal static async Task<EventQuery> Expand(EventFilter f, UserAccess a, IPanelStore store, CancellationToken ct, int level = 1)
    {
        var q = f.ToQuery(a, level);
        if (f.Privileged == true)
        {
            var groups = await store.DirectoryAsync(new() { Domains = q.Domains, Types = [DirectoryTypes.Group], IncludeDeleted = true, Limit = 20_000 }, ct);
            q = q with { TargetSids = [.. groups.Where(g => WellKnownSids.IsPrivilegedGroup(g.Sid, g.SamName)).Select(g => g.Sid!).Concat(["S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"]).Distinct()] };
        }
        return q;
    }

    internal static Cursor? ParseCursor(string? c) =>
        c?.Split('|') is [var t, var i] && DateTime.TryParse(t, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var time) && long.TryParse(i, out var id) ? new(time, id) : null;

    /// <summary>Dla zmian (nie logowań): sesja, z której je wykonano, a w niej adres źródłowy.</summary>
    internal static async Task<IReadOnlyList<object>> Origins(IEnumerable<EventRow> rows, IPanelStore store, CancellationToken ct)
    {
        var want = rows.Where(r => r.Category != Categories.Logon && r.ActorLogonId is not null and not "0x3e7" and not "0x3e4" and not "0x3e5").ToList();
        if (want.Count == 0) return [];
        var found = new List<SessionOrigin>();
        foreach (var part in want.Select(r => (r.Computer, r.ActorLogonId!, r.Time)).GroupBy(x => (x.Computer, x.Item2)).Chunk(100)) found.AddRange(await store.OriginsAsync([.. part.SelectMany(p => p)], ct));
        return [.. want.Select(r => (r, o: found.Where(o => o.Computer == r.Computer && o.LogonId == r.ActorLogonId && o.Time <= r.Time.AddSeconds(5)).MaxBy(o => o.Time))).Where(x => x.o is not null)
            .Select(x => (object)new { EventId = x.r.Id, x.o!.Ip, x.o.Host, x.o.LogonType, x.o.Time, LogonEventId = x.o.Id })];
    }

    public sealed record Change(string Attribute, string? ObjectDn, IReadOnlyList<string> Before, IReadOnlyList<string> After);
    internal static IReadOnlyList<Change> Changes(IEnumerable<EventRow> rows) =>
        [.. rows.Where(r => r.EventId == 5136 && r.Attribute is not null).GroupBy(r => (r.ObjectGuid, r.Attribute))
            .Select(g => new Change(g.Key.Attribute!, g.First().ObjectDn, [.. g.Where(r => r.ValueChange == "deleted").Select(r => r.AttributeValue ?? "")], [.. g.Where(r => r.ValueChange == "added").Select(r => r.AttributeValue ?? "")]))];

    private static string? Message(string xml)
    {
        var a = xml.IndexOf("<Message>", StringComparison.Ordinal); var b = xml.IndexOf("</Message>", StringComparison.Ordinal);
        return a < 0 || b < a ? null : System.Net.WebUtility.HtmlDecode(xml[(a + 9)..b]).Trim();
    }
    private static string? Join(string? d, string? n) => n is null ? null : string.IsNullOrEmpty(d) ? n : $"{d}\\{n}";
    /// <summary>Wartości zaczynające się od =, +, -, @ Excel uznałby za formułę, a pochodzą z eventów, czyli także od atakującego.</summary>
    internal static string Csv(object? v)
    {
        var s = v?.ToString() ?? ""; if (s.Length > 0 && "=+-@\t\r".Contains(s[0]) && v is string) s = "'" + s;
        return s.AsSpan().IndexOfAny(";\"\r\n") >= 0 ? $"\"{s.Replace("\"", "\"\"")}\"" : s;
    }
}

/// <summary>Minimal API nie wiąże złożonych typów z query, więc robimy to raz, tutaj.</summary>
public sealed class EventFilterBinder
{
    public EventFilter Value { get; private init; } = new();
    public EventFilterBinder(HttpContext http)
    {
        var q = http.Request.Query; var f = new EventFilter();
        foreach (var p in typeof(EventFilter).GetProperties())
        {
            if (!q.TryGetValue(p.Name, out var v) || v.Count == 0 || string.IsNullOrEmpty(v[0])) continue;
            object? x; var s = v[0]!;
            if (p.PropertyType == typeof(string)) x = s.Length > 500 ? throw new BadHttpRequestException($"za długa wartość: {p.Name}") : s;
            else if (p.PropertyType == typeof(string[])) x = v.SelectMany(i => i!.Split(',')).Where(i => i.Length > 0).Take(200).ToArray();
            else if (p.PropertyType == typeof(int[])) x = v.SelectMany(i => i!.Split(',')).Select(i => int.TryParse(i, out var k) ? k : throw new BadHttpRequestException($"błędna wartość: {p.Name}")).Take(200).ToArray();
            else if (p.PropertyType == typeof(bool?)) x = bool.TryParse(s, out var b) ? b : throw new BadHttpRequestException($"błędna wartość: {p.Name}");
            else x = DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d) ? d : throw new BadHttpRequestException($"błędna data: {p.Name}");
            p.SetValue(f, x);
        }
        Value = f;
    }
    public static ValueTask<EventFilterBinder?> BindAsync(HttpContext http) => ValueTask.FromResult<EventFilterBinder?>(new(http));
}
