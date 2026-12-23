using ADMonitoring.Core;

namespace ADMonitoring.Server;

public static class Roles
{
    public const string Viewer = "viewer", Auditor = "auditor", Operator = "operator", Admin = "admin";
    /// <summary>Każda rola zawiera prawa poprzednich. Viewer: dane i wyszukiwanie. Auditor: surowy event i eksport. Operator: obsługa alertów. Admin: konfiguracja.</summary>
    public static int Level(string role) => role switch { Viewer => 1, Auditor => 2, Operator => 3, Admin => 4, _ => 0 };
}

/// <summary>Prawa jednego użytkownika, liczone osobno dla każdej domeny; przy wielu grupach obowiązuje najwyższa rola w danej domenie.</summary>
public sealed class UserAccess
{
    public required string Sid { get; init; }
    public required string Name { get; init; }
    public required string DisplayName { get; init; }
    /// <summary>Członek AdminGroup w AD. Tylko on zmienia synchronizację katalogu i powiadomienia.</summary>
    public required bool IsRootAdmin { get; init; }
    public required IReadOnlyDictionary<string, int> Levels { get; init; }
    public bool IsAdmin => IsRootAdmin || Levels.Values.Contains(4) && Levels.Values.All(v => v == 4);

    public IReadOnlyCollection<string> Domains(int level) => [.. Levels.Where(x => x.Value >= level).Select(x => x.Key)];
    public bool Can(string domain, int level) => Levels.GetValueOrDefault(domain) >= level;

    public static UserAccess? Create(AdUser u, string? userGroupSid, string? adminGroupSid, IEnumerable<RoleAssignment> assignments, IEnumerable<string> domains)
    {
        if (!u.Active) return null;
        var root = adminGroupSid is not null && u.Groups.Contains(adminGroupSid);
        if (!root && (userGroupSid is null || !u.Groups.Contains(userGroupSid))) return null;
        var mine = assignments.Where(a => u.Groups.Contains(a.GroupSid)).ToList();
        var levels = domains.ToDictionary(d => d, d => root ? 4 : mine.Where(a => a.Domains == "*" || a.Domains.Split(',').Contains(d, StringComparer.OrdinalIgnoreCase)).Select(a => Roles.Level(a.Role)).DefaultIfEmpty(0).Max(), StringComparer.OrdinalIgnoreCase);
        return new() { Sid = u.Sid, Name = u.SamName, DisplayName = u.DisplayName, IsRootAdmin = root, Levels = levels };
    }
}

/// <summary>Liczy prawa na podstawie aktualnego stanu AD i przydziałów. Wynik żyje najwyżej 2 minuty, więc odebranie grupy działa bez wylogowania.</summary>
public sealed class AccessService(AdLookup ad, IPanelStore store, AccessOptions o, MonitoredDomains domains)
{
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (DateTime Until, UserAccess? Access)> _cache = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte> _refreshing = new();
    private (DateTime Until, string? User, string? Admin) _groups;

    public void Invalidate() => _cache.Clear();

    public async Task<UserAccess?> ForSidAsync(string sid, CancellationToken ct)
    {
        if (_cache.TryGetValue(sid, out var c) && c.Until > DateTime.UtcNow)
        {
            // po połowie czasu życia odświeżamy w tle, żeby aktywny użytkownik nie czekał na AD
            if (c.Until < DateTime.UtcNow.AddMinutes(1) && _refreshing.TryAdd(sid, 0)) _ = Task.Run(async () => { try { await LoadAsync(sid, default); } catch { /* zostaje stary wpis, po wygaśnięciu odczyt będzie wprost */ } finally { _refreshing.TryRemove(sid, out _); } }, CancellationToken.None);
            return c.Access;
        }
        return await LoadAsync(sid, ct);
    }

    private async Task<UserAccess?> LoadAsync(string sid, CancellationToken ct)
    {
        var u = await Task.Run(() => ad.Find(sid), ct);
        if (_groups.Until < DateTime.UtcNow) _groups = (DateTime.UtcNow.AddMinutes(10), await Task.Run(() => ad.GroupSid(o.UserGroup), ct), await Task.Run(() => ad.GroupSid(o.AdminGroup), ct));
        var a = u is null ? null : UserAccess.Create(u, _groups.User, _groups.Admin, await store.AssignmentsAsync(ct), await domains.AllAsync(ct));
        _cache[sid] = (DateTime.UtcNow.AddMinutes(2), a);
        return a;
    }
}

/// <summary>Domeny znane systemowi: z synchronizacji katalogu oraz z listy w konfiguracji.</summary>
public sealed class MonitoredDomains(IPanelStore store, IConfiguration config)
{
    /// <summary>Także domeny komputerów, które już przysyłają eventy: bez synchronizacji katalogu panel byłby pusty mimo danych w bazie.</summary>
    public async Task<IReadOnlyCollection<string>> AllAsync(CancellationToken ct) =>
        [.. (await store.DomainsAsync(ct)).Select(d => d.Domain).Concat((await store.SourcesAsync(ct)).Select(s => s.Computer).Concat((await store.AgentsAsync(ct)).Select(a => a.Agent)).Where(h => h.IndexOf('.') is > 0 and var i && i < h.Length - 1).Select(h => h[(h.IndexOf('.') + 1)..].ToLowerInvariant())).Concat(config.GetSection("Panel:Domains").Get<string[]>() ?? []).Distinct(StringComparer.OrdinalIgnoreCase).Order()];
}
