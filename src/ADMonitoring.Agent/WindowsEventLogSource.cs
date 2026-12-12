using System.Diagnostics.Eventing.Reader;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace ADMonitoring.Agent;

/// <summary>
/// Czyta wyłącznie bez filtra. Na Server 2025 filtr XPath na przesłanych eventach wywraca usługę EventLog (docs/odczyt-wec.md),
/// dlatego nie wolno tu dodawać zapytań po EventID, Level, czasie itp.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class WindowsEventLogSource(IOptions<AgentOptions> options) : IEventLogSource
{
    private readonly AgentOptions _o = options.Value;

    public IEnumerable<LogEntry> ReadLive(long afterId)
    {
        var q = new EventLogQuery(_o.LogName, PathType.LogName);
        using var r = afterId > 0 ? new EventLogReader(q, Bookmark(afterId)) : new EventLogReader(q);
        foreach (var e in Read(r)) yield return e;
    }

    public long? NewestLiveId()
    {
        using var r = new EventLogReader(new EventLogQuery(_o.LogName, PathType.LogName) { ReverseDirection = true });
        using var e = r.ReadEvent();
        return e is null ? null : LocalId(e);
    }

    public IReadOnlyList<string> Archives() =>
        [.. new DirectoryInfo(_o.ArchiveDir).EnumerateFiles(_o.ArchivePattern).OrderBy(f => f.LastWriteTimeUtc).Select(f => f.FullName)];

    public (long, long)? ArchiveRange(string archive)
    {
        using var a = new EventLogReader(new EventLogQuery(archive, PathType.FilePath));
        using var first = a.ReadEvent();
        if (first is null) return null;
        using var z = new EventLogReader(new EventLogQuery(archive, PathType.FilePath) { ReverseDirection = true });
        using var last = z.ReadEvent();
        return (LocalId(first), LocalId(last));
    }

    public IEnumerable<LogEntry> ReadArchive(string archive, long firstId, long afterId)
    {
        using var r = new EventLogReader(new EventLogQuery(archive, PathType.FilePath));
        // zakładka z dziennika nie działa na pliku, więc przewijamy o liczbę eventów
        if (afterId >= firstId) r.Seek(SeekOrigin.Begin, afterId - firstId + 1);
        foreach (var e in Read(r)) yield return e;
    }

    private static IEnumerable<LogEntry> Read(EventLogReader r)
    {
        r.BatchSize = 256;
        while (r.ReadEvent() is { } e)
            using (e) yield return new LogEntry(LocalId(e), e.LogName, e.Id, e.ToXml);
    }

    private EventBookmark Bookmark(long id) =>
        new($"<BookmarkList><Bookmark Channel='{_o.LogName}' RecordId='{id}' IsCurrent='true'/></BookmarkList>");

    private static long LocalId(EventRecord e) =>
        RecordIdRegex().Match(e.Bookmark!.BookmarkXml) is { Success: true } m ? long.Parse(m.Groups[1].ValueSpan)
            : throw new FormatException("zakładka bez RecordId");

    [GeneratedRegex("""RecordId=['"](\d+)['"]""")]
    private static partial Regex RecordIdRegex();
}
