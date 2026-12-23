using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

public sealed record Membership(string Guid, string Name, string? Sid, string Domain, bool Privileged, bool Direct);

/// <summary>Konto z prawami grupy uprzywilejowanej. Via: grupy pośrednie, pusty = członek bezpośredni.</summary>
public sealed record PrivilegedMember(DirectoryRow Group, DirectoryRow Member, string Via);

public static class DirectoryApi
{
    /// <summary>Wszyscy, którzy mają dziś uprawnienia administracyjne, także przez grupy zagnieżdżone.</summary>
    public static async Task<List<PrivilegedMember>> PrivilegedAsync(IPanelStore store, IReadOnlyCollection<string> doms, CancellationToken ct)
    {
        var groups = (await store.DirectoryAsync(new() { Domains = doms, Types = [DirectoryTypes.Group], Limit = 20_000 }, ct)).Where(x => WellKnownSids.IsPrivilegedGroup(x.Sid, x.SamName) && !(x.Sid ?? "").EndsWith("-516") && !(x.Sid ?? "").EndsWith("-517"));
        var result = new List<PrivilegedMember>();
        foreach (var top in groups)
        {
            var seen = new HashSet<string> { top.Guid }; var level = new List<(DirectoryRow G, string Via)> { (top, "") };
            for (var depth = 0; level.Count > 0 && depth < 15; depth++)
            {
                var next = new List<(DirectoryRow, string)>();
                foreach (var (grp, via) in level)
                    foreach (var m in await store.MembersAsync([grp.Guid], ct))
                    {
                        if (!seen.Add(m.Guid)) continue;
                        var path = via.Length == 0 ? "" : via;
                        if (m.Type == DirectoryTypes.Group) next.Add((m, path.Length == 0 ? m.SamName ?? m.Name : $"{path} → {m.SamName ?? m.Name}"));
                        else result.Add(new(top, m, path));
                    }
                level = next;
            }
        }
        return result;
    }

    public static void MapDirectory(this RouteGroupBuilder g)
    {
        g.MapGet("/domains", async (HttpContext http, IPanelStore store, CancellationToken ct) => { var mine = http.Access().Domains(1); return Results.Ok((await store.DomainsAsync(ct)).Where(d => mine.Contains(d.Domain))); });

        g.MapGet("/directory", async (HttpContext http, IPanelStore store, string? domain, string? type, string? text, string? preset, int? days, bool? deleted, int? offset, int? limit, CancellationToken ct) =>
        {
            var mine = http.Access().Domains(1);
            var q = new DirectoryQuery { Domains = string.IsNullOrEmpty(domain) ? mine : [.. mine.Intersect(domain.Split(','), StringComparer.OrdinalIgnoreCase)], Types = string.IsNullOrEmpty(type) ? [] : type.Split(','), Text = text, Preset = preset, Days = Math.Clamp(days ?? 90, 1, 3650), IncludeDeleted = deleted ?? false, Offset = Math.Max(0, offset ?? 0), Limit = Math.Clamp(limit ?? 100, 1, 1000) };
            try { return Results.Ok(await store.DirectoryAsync(q, ct)); } catch (ArgumentException ex) { return Results.BadRequest(new { error = ex.Message }); }
        });

        // obiekt po GUID-zie albo SID-zie; historia nazw z eventów działa także dla kont, których już nie ma
        g.MapGet("/identity/{id}", async (string id, HttpContext http, IPanelStore store, NameResolver names, CancellationToken ct) =>
        {
            var a = http.Access(); var mine = a.Domains(1);
            var o = (id.StartsWith('{') ? await store.DirectoryByGuidAsync([id.ToLowerInvariant()], ct) : await store.DirectoryBySidAsync([id], ct)).OrderBy(x => x.DeletedAt is null ? 0 : 1).FirstOrDefault(x => mine.Contains(x.Domain));
            var sid = o?.Sid ?? (id.StartsWith('{') ? null : id);
            var known = sid is null ? [] : await store.NamesOfSidAsync(sid, mine, ct);
            if (o is null && known.Count == 0 && (sid is null || WellKnownSids.Name(sid) is null)) return Results.NotFound();
            var groups = o is null ? [] : await Parents(store, o, ct);
            DirectoryRow[] members = o?.Type == DirectoryTypes.Group ? [.. (await store.MembersAsync([o.Guid], ct)).Select(m => Visible(m, mine))] : [];
            return Results.Ok(new { Object = o, Sid = sid, WellKnown = sid is null ? null : WellKnownSids.Name(sid, http.En()), Names = known, Groups = groups, Members = members, Risks = o is null ? [] : Risks(o, groups), Privileged = groups.Any(x => x.Privileged) || WellKnownSids.IsPrivilegedGroup(sid, o?.SamName) });
        });

        // wszyscy, którzy mają dziś uprawnienia administracyjne, także przez grupy zagnieżdżone
        g.MapGet("/privileged", async (HttpContext http, IPanelStore store, string? domain, CancellationToken ct) =>
        {
            var mine = http.Access().Domains(1); var doms = string.IsNullOrEmpty(domain) ? mine : [.. mine.Intersect(domain.Split(','), StringComparer.OrdinalIgnoreCase)];
            return Results.Ok((await PrivilegedAsync(store, doms, ct)).Select(x => new { Group = x.Group.SamName ?? x.Group.Name, GroupSid = x.Group.Sid, GroupGuid = x.Group.Guid, x.Group.Domain, Member = Visible(x.Member, mine), x.Via }));
        });

        g.MapGet("/gpos", async (HttpContext http, IPanelStore store, string? domain, bool? deleted, CancellationToken ct) =>
        {
            var mine = http.Access().Domains(1); IReadOnlyCollection<string> doms = string.IsNullOrEmpty(domain) ? mine : [.. mine.Intersect(domain.Split(','), StringComparer.OrdinalIgnoreCase)];
            var gpos = await store.DirectoryAsync(new() { Domains = doms, Types = [DirectoryTypes.Gpo], IncludeDeleted = deleted ?? false, Limit = 5000 }, ct);
            var links = (await store.DirectoryAsync(new() { Domains = doms, Types = [DirectoryTypes.Ou, DirectoryTypes.Domain], Limit = 50_000 }, ct)).Select(o => (o, link: JsonDocument.Parse(o.Data).RootElement.TryGetProperty("gPLink", out var l) ? l.GetString() : null)).Where(x => x.link is not null).ToList();
            return Results.Ok(gpos.Select(x =>
            {
                // po całym DN, bo domyślne GPO mają ten sam GUID w każdej domenie
                return new { Gpo = x, Links = links.Where(l => l.link!.Contains(x.Dn, StringComparison.OrdinalIgnoreCase)).Select(l => new { l.o.Dn, l.o.Name, IsDomain = l.o.Type == DirectoryTypes.Domain, Options = LinkOptions(l.link!, x.Dn) }) };
            }));
        });

        // co zmieniło się w ustawieniach GPO i kto w tym czasie podniósł jego wersję
        g.MapGet("/gpos/{domain}/{id}/content", async (string domain, string id, HttpContext http, IPanelStore store, NameResolver names, CancellationToken ct) =>
        {
            if (!http.Access().Can(domain, 1)) return Results.StatusCode(403); if (!Guid.TryParse(id, out var guid)) return Results.BadRequest();
            domain = domain.ToLowerInvariant(); var gpo = guid.ToString("B").ToUpperInvariant();
            var dcs = await DomainControllers.NamesAsync(store, await store.DomainsAsync(ct), ct);
            var all = GpoContent.Snapshots((await store.GpoContentAsync(domain, GpoHistory.Dn(domain, gpo), DateTime.UtcNow.AddMinutes(10), 300, ct)).Where(e => GpoHistory.Trusted(e, dcs)));
            if (all.Count == 0) return Results.Ok(new { Last = (DateTime?)null, Settings = Array.Empty<object>(), Changes = Array.Empty<object>() });
            var changes = GpoContent.Changes(all).Take(30).ToList(); var who = await GpoHistory.WhoAsync(store, domain, gpo, changes, ct);
            var last = GpoContent.Settings(all[^1]); var text = await GpoHistory.SidNamesAsync(names, changes.SelectMany(c => c.Diffs).SelectMany(d => new[] { d.Before, d.After, d.Name }).Concat(last.SelectMany(s => new[] { s.Value, s.Name })), ct);
            return Results.Ok(new
            {
                Last = (DateTime?)all[^1].Time, Settings = last.Take(3000).Select(s => s with { Name = text(s.Name)!, Value = text(s.Value)! }),
                Changes = changes.Select(c => new { c.Id, c.Time, c.Since, c.Reason, c.Bypass, Who = who[c.Id], Total = c.Diffs.Count, Diffs = c.Diffs.Take(500).Select(d => d with { Name = text(d.Name)!, Before = text(d.Before), After = text(d.After) }) }),
            });
        });

        // wyszukiwarka u góry strony: nazwy, SID-y i DN-y z katalogu
        g.MapGet("/find", async (string q, HttpContext http, IPanelStore store, CancellationToken ct) =>
            q.Trim().Length < 2 ? Results.Ok(Array.Empty<object>()) : Results.Ok(await store.DirectoryAsync(new() { Domains = http.Access().Domains(1), Text = q, IncludeDeleted = true, Limit = 12 }, ct)));
    }

    /// <summary>Członek z domeny, do której użytkownik nie ma prawa: widać, kto jest w grupie, ale bez szczegółów konta.</summary>
    internal static DirectoryRow Visible(DirectoryRow m, IReadOnlyCollection<string> mine) => mine.Contains(m.Domain, StringComparer.OrdinalIgnoreCase) ? m : m with { Data = "{}", Upn = null };

    private static int LinkOptions(string link, string id)
    {
        var i = link.IndexOf(id, StringComparison.OrdinalIgnoreCase); var semi = link.IndexOf(';', i); var end = link.IndexOf(']', i);
        return semi > 0 && end > semi && int.TryParse(link[(semi + 1)..end], out var o) ? o : 0;
    }

    internal static async Task<List<Membership>> Parents(IPanelStore store, DirectoryRow o, CancellationToken ct)
    {
        var r = new List<Membership>(); var seen = new HashSet<string>(); var level = (await store.ParentsAsync([o], ct)).ToList();
        for (var depth = 0; level.Count > 0 && depth < 15; depth++)
        {
            var add = level.Where(x => seen.Add(x.Guid)).ToList();
            r.AddRange(add.Select(x => new Membership(x.Guid, x.SamName ?? x.Name, x.Sid, x.Domain, WellKnownSids.IsPrivilegedGroup(x.Sid, x.SamName), depth == 0)));
            level = [.. await store.ParentsAsync(add, ct)];
        }
        return r;
    }

    /// <summary>Znane słabości konfiguracji konta; kody tłumaczy panel.</summary>
    internal static List<string> Risks(DirectoryRow o, IReadOnlyCollection<Membership> groups)
    {
        var r = new List<string>(); if (o.Enabled != true || o.Uac is not { } u) return r;
        var spn = o.Data.Contains("\"servicePrincipalName\"") && o.Type == DirectoryTypes.User; var priv = groups.Any(x => x.Privileged);
        if ((u & 0x20) != 0) r.Add("password_not_required");
        if ((u & 0x400000) != 0) r.Add("no_preauth");
        if ((u & 0x80000) != 0 && (u & 0x2000) == 0) r.Add("unconstrained_delegation");
        if (spn) r.Add(priv ? "kerberoastable_privileged" : "kerberoastable");
        if ((u & 0x10000) != 0 && o.Type == DirectoryTypes.User) r.Add("password_never_expires");
        if (o.Type == DirectoryTypes.User && o.PasswordSetAt is { } p && p < DateTime.UtcNow.AddYears(-1)) r.Add("old_password");
        if (o.LastLogonAt is { } l && l < DateTime.UtcNow.AddDays(-90)) r.Add("inactive");
        if (o.Data.Contains("\"sIDHistory\"")) r.Add("sid_history");
        if (o.AdminCount && !priv) r.Add("orphaned_admin_count");
        return r;
    }
}
