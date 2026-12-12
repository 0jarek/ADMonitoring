using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>
/// Dopisuje SID tam, gdzie Windows go nie podaje (błędne logowania 4625, 4771, 4776), na podstawie nazwy konta i katalogu AD.
/// Taki SID ma źródło "directory", żeby w panelu było widać, że to dopasowanie, a nie treść eventu.
/// </summary>
public sealed class Enricher(IIngestStore store, ILogger<Enricher> log) : BackgroundService
{
    private volatile Dictionary<string, string> _sids = [];

    public async Task ReloadAsync(CancellationToken ct)
    {
        var m = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); var ambiguous = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(string key, string sid) { if (!m.TryAdd(key, sid) && m[key] != sid) ambiguous.Add(key); }
        foreach (var i in await store.IdentitiesAsync(ct))
        {
            Add($"{i.Domain}\\{i.SamName}", i.Sid); Add($"{i.NetBios}\\{i.SamName}", i.Sid);
            if (i.Upn is not null) Add(i.Upn, i.Sid);
        }
        foreach (var a in ambiguous) m.Remove(a);       // dwie domeny o tej samej nazwie NetBIOS: lepiej nie zgadywać
        _sids = m;
    }

    public AuditEvent Enrich(AuditEvent e)
    {
        if (e.ActorSid is not null || e.ActorName is null) return e;
        var sid = Find(e.ActorName, e.ActorDomain, e.Domain);
        return sid is null ? e : e with { ActorSid = sid, ActorSidSource = "directory" };
    }

    private string? Find(string name, string? domain, string eventDomain)
    {
        var m = _sids;
        if (name.Contains('@'))
        {
            if (m.TryGetValue(name, out var s)) return s;
            var at = name.IndexOf('@'); return m.GetValueOrDefault($"{name[(at + 1)..]}\\{name[..at]}");
        }
        // bez domeny w evencie: konto z domeny kontrolera, który go zapisał
        return m.GetValueOrDefault($"{(string.IsNullOrEmpty(domain) ? eventDomain : domain)}\\{name}");
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await ReloadAsync(ct); } catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogWarning("Katalog niedostępny: {Error}", ex.Message); }
            try { await Task.Delay(TimeSpan.FromMinutes(10), ct); } catch (OperationCanceledException) { return; }
        }
    }
}
