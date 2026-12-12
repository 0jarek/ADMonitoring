namespace ADMonitoring.Agent;

/// <summary>Event w dzienniku kolektora. LocalId to kolejny numer na WEC, nie numer z serwera źródłowego.</summary>
public readonly record struct LogEntry(long LocalId, string Channel, int EventId, Func<string> Xml);

public interface IEventLogSource
{
    /// <summary>Eventy po podanym numerze. Uwaga: gdy ten numer jest już w archiwum, Windows bez błędu zaczyna od najstarszego dostępnego.</summary>
    IEnumerable<LogEntry> ReadLive(long afterId);
    long? NewestLiveId();
    /// <summary>Archiwa od najstarszego.</summary>
    IReadOnlyList<string> Archives();
    /// <summary>Numery pierwszego i ostatniego eventu; null dla pustego pliku.</summary>
    (long First, long Last)? ArchiveRange(string archive);
    IEnumerable<LogEntry> ReadArchive(string archive, long firstId, long afterId);
}
