using ADMonitoring.Core;

namespace ADMonitoring.Server;

public static class DomainControllers
{
    /// <summary>Pełne nazwy kontrolerów (także tylko do odczytu) z katalogu. Wybiera je baza, więc rozmiar katalogu nie ma znaczenia.</summary>
    public static async Task<HashSet<string>> NamesAsync(IPanelStore store, IReadOnlyList<DomainRow> domains, CancellationToken ct) =>
        (await store.DirectoryAsync(new() { Domains = [.. domains.Select(d => d.Domain)], Preset = DirectoryPresets.DomainControllers, Limit = 50_000 }, ct))
            .Select(c => $"{(c.SamName ?? c.Name).TrimEnd('$')}.{c.Domain}").ToHashSet(StringComparer.OrdinalIgnoreCase);
}
