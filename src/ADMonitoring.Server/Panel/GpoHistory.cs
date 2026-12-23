using System.Text.RegularExpressions;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Łączy zmiany treści GPO z eventami 5136 i nazwami z katalogu.</summary>
public static partial class GpoHistory
{
    public sealed record Actor(string? Sid, string? Name, string? Domain, DateTime Time);

    public static string Dn(string domain, string gpo) => $"CN={gpo},CN=Policies,CN=System,DC={domain.Replace(".", ",DC=")}";
    /// <summary>Treść przyjmujemy tylko od kontrolerów tej domeny. Bez synchronizacji katalogu ich nie znamy, wtedy decyduje sama domena.</summary>
    public static bool Trusted(EventRow e, ISet<string> dcs) => dcs.Contains(e.Computer) || !dcs.Any(d => d.EndsWith("." + e.Domain, StringComparison.OrdinalIgnoreCase));

    /// <summary>Kto podnosił wersję GPO między dwiema zapisanymi treściami. Sama treść nie mówi kto, bo plików SYSVOL audyt AD nie obejmuje.</summary>
    public static async Task<Dictionary<string, IReadOnlyList<Actor>>> WhoAsync(IPanelStore store, string domain, string gpo, IReadOnlyList<GpoChange> changes, CancellationToken ct)
    {
        var r = new Dictionary<string, IReadOnlyList<Actor>>(); if (changes.Count == 0) return r;
        // Windows zapisuje zdarzenia 5136 kilka, kilkanaście sekund po zmianie
        var late = TimeSpan.FromSeconds(30); DateTime From(GpoChange c) => c.Since + late ?? c.Time.AddHours(-1);
        var rows = await store.EventsAsync(new() { Domains = [domain], EventIds = [5136, 5137, 5141], Categories = [Categories.Gpo], Text = gpo, From = changes.Min(From), To = changes.Max(c => c.Time) + late }, null, 5000, false, ct);
        foreach (var c in changes)
            // bez podniesienia wersji nie wiemy nic o wykonawcy; ostatni edytor zasady byłby fałszywym tropem
            r[c.Id] = c.Bypass ? [] : [.. rows.Where(e => e.Time > From(c) && e.Time <= c.Time + late && (e.EventId != 5136 || e.Attribute is "versionNumber" or "displayName" or "gPCFileSysPath") && e.ActorName is not null)
                .GroupBy(e => e.ActorSid ?? e.ActorName).Select(g => g.MaxBy(e => e.Time)!).OrderByDescending(e => e.Time).Select(e => new Actor(e.ActorSid, e.ActorName, e.ActorDomain, e.Time))];
        return r;
    }

    /// <summary>Podmienia SID-y w tekście na nazwy; nieznane zostają.</summary>
    public static async Task<Func<string?, string?>> SidNamesAsync(NameResolver names, IEnumerable<string?> texts, CancellationToken ct)
    {
        var map = await names.ForSidsAsync(texts.Where(t => t is not null).SelectMany(t => SidPattern().Matches(t!)).Select(m => m.Value).Distinct().Take(2000), ct);
        return t => t is null ? null : SidPattern().Replace(t, m => map.TryGetValue(m.Value, out var n) ? n.Name : WellKnownSids.Name(m.Value, false) ?? m.Value);
    }
    [GeneratedRegex(@"S-1-\d+(-\d+)+")] private static partial Regex SidPattern();
}
