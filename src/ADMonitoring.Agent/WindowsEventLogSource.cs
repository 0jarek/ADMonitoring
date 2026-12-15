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

    public IEnumerable<LogEntry> ReadLive(long afterId) =>
        Read(afterId, last => { var q = new EventLogQuery(_o.LogName, PathType.LogName); return last > 0 ? new EventLogReader(q, Bookmark(last)) : new EventLogReader(q); });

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

    public IEnumerable<LogEntry> ReadArchive(string archive, long firstId, long afterId) =>
        Read(afterId, last =>
        {
            var r = new EventLogReader(new EventLogQuery(archive, PathType.FilePath));
            // zakładka z dziennika nie działa na pliku, więc przewijamy o liczbę eventów
            if (last >= firstId) r.Seek(SeekOrigin.Begin, last - firstId + 1);
            return r;
        });

    /// <summary>
    /// Czyta paczkami po 256. Windows potrafi odrzucić paczkę błędem „The array bounds are invalid” (RPC_X_BAD_ARRAY_BOUNDS,
    /// widziane przy archiwach WEC po przewinięciu) i gubi wtedy cały jej zakres. Dlatego po takim błędzie otwieramy dziennik
    /// od ostatniego przeczytanego eventu i dalej czytamy po jednym, co działa.
    /// </summary>
    private static IEnumerable<LogEntry> Read(long afterId, Func<long, EventLogReader> open)
    {
        var batch = 256; var last = afterId;
        while (true)
        {
            using var r = open(last); r.BatchSize = batch;
            var retry = false;
            while (true)
            {
                EventRecord? e;
                try { e = r.ReadEvent(); }
                catch (EventLogException) when (batch > 1) { batch = 1; retry = true; break; }
                if (e is null) break;
                using (e) { var x = new LogEntry(LocalId(e), e.LogName, e.Id, e.ToXml); last = x.LocalId; yield return x; }
            }
            if (!retry) yield break;
        }
    }

    private EventBookmark Bookmark(long id) =>
        new($"<BookmarkList><Bookmark Channel='{_o.LogName}' RecordId='{id}' IsCurrent='true'/></BookmarkList>");

    private static long LocalId(EventRecord e) =>
        RecordIdRegex().Match(e.Bookmark!.BookmarkXml) is { Success: true } m ? long.Parse(m.Groups[1].ValueSpan)
            : throw new FormatException("zakładka bez RecordId");

    [GeneratedRegex("""RecordId=['"](\d+)['"]""")]
    private static partial Regex RecordIdRegex();
}
