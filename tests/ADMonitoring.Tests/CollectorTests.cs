using System.IO.Compression;
using System.Text.Json;
using ADMonitoring.Agent;
using ADMonitoring.Core;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace ADMonitoring.Tests;

public sealed class CollectorTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("admon").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    /// <summary>Udaje Windows: po rotacji stara pozycja po cichu wraca na początek bieżącego dziennika.</summary>
    private sealed class FakeLog : IEventLogSource
    {
        public List<long> Live = []; public List<(string Name, List<long> Ids)> Arch = [];
        public int FailAfter = int.MaxValue;
        private static LogEntry E(long id) => new(id, "Security", 4728, () => System.Text.RegularExpressions.Regex.Replace(ParserTests.Xml(4728), "<EventRecordID>[0-9]+", $"<EventRecordID>{id}"));
        public void Add(int n) { var s = Math.Max(Live.LastOrDefault(), Arch.LastOrDefault().Ids?.Last() ?? 0); for (var i = 1; i <= n; i++) Live.Add(s + i); }
        public void Rotate() { Arch.Add(($"a{Arch.Count}", Live)); Live = []; }
        public IEnumerable<LogEntry> ReadLive(long after)
        {
            var n = 0;
            // jak Windows: gdy numeru z zakładki nie ma w dzienniku, odczyt zaczyna się od najstarszego
            foreach (var i in Live.Where(i => i > after || !Live.Contains(after)).ToList()) { if (++n > FailAfter) throw new IOException("EventLog padł"); yield return E(i); }
        }
        public long? NewestLiveId() => Live.Count == 0 ? null : Live[^1];
        public IReadOnlyList<string> Archives() => [.. Arch.Select(a => a.Name)];
        private List<long> A(string n) => Arch.Single(a => a.Name == n).Ids;
        public (long, long)? ArchiveRange(string a) => (A(a)[0], A(a)[^1]);
        public IEnumerable<LogEntry> ReadArchive(string a, long first, long after) => A(a).Where(i => i > after).Select(E);
    }

    private readonly FakeLog _log = new();
    private Spool NewSpool(long max = long.MaxValue) => new(_dir, max);
    private Collector New(Spool s) => new(_log, s, Options.Create(new AgentOptions { ServerUrl = new("https://x/"), BatchSize = 7 }), NullLogger<Collector>.Instance);
    [Fact]
    public void Recreated_log_with_lower_numbers_is_read_from_the_start()
    {
        _log.Add(100); var c = New(NewSpool()); Drain(c); Assert.Equal(100, c.State.Position);
        _log.Live = [.. Enumerable.Range(1, 30).Select(i => (long)i)]; Drain(c);
        Assert.Equal(30, c.State.Position); Assert.Equal(130, Queued().Count); Assert.Equal(0, c.State.Missing);
    }

    private static void Drain(Collector c) { for (var i = 0; i < 50 && c.RunOnce(default); i++) { } }

    private List<long> Queued()
    {
        var r = new List<long>();
        foreach (var f in Directory.GetFiles(Path.Combine(_dir, "queue")).Order())
        {
            using var g = new GZipStream(File.OpenRead(f), CompressionMode.Decompress);
            r.AddRange(JsonSerializer.Deserialize<EventBatch>(g, Json.Options)!.Events.Select(e => e.RecordId));
        }
        return r;
    }
    private static IEnumerable<long> Range(int a, int b) => Enumerable.Range(a, b - a + 1).Select(i => (long)i);

    [Fact]
    public void Reads_everything_once_across_restarts()
    {
        _log.Add(20); Drain(New(NewSpool()));
        _log.Add(5); Drain(New(NewSpool()));
        Assert.Equal(Range(1, 25), Queued());
    }

    [Fact]
    public void Catches_up_from_archives_after_long_downtime()
    {
        _log.Add(10); Drain(New(NewSpool()));
        _log.Add(5); _log.Rotate(); _log.Add(12); _log.Rotate(); _log.Add(3);
        var c = New(NewSpool()); Drain(c);
        Assert.Equal(Range(1, 30), Queued());
        Assert.Equal(0, c.State.Missing);
    }

    [Fact]
    public void Reports_events_lost_with_a_deleted_archive()
    {
        _log.Add(10); Drain(New(NewSpool()));
        _log.Add(5); _log.Rotate(); _log.Add(3); _log.Arch.Clear();
        var c = New(NewSpool()); Drain(c);
        Assert.Equal([.. Range(1, 10), 16, 17, 18], Queued());
        Assert.Equal(5, c.State.Missing);
    }

    [Fact]
    public void Log_failure_midway_loses_and_repeats_nothing()
    {
        _log.Add(20); _log.FailAfter = 11;
        var c = New(NewSpool());
        Assert.Throws<IOException>(() => c.RunOnce(default));
        _log.FailAfter = int.MaxValue; Drain(c);
        Assert.Equal(Range(1, 20), Queued());
    }

    [Fact]
    public void Full_queue_pauses_reading_and_resumes()
    {
        _log.Add(20);
        var c = New(NewSpool(max: 0)); Drain(c);
        Assert.Empty(Queued());
        Drain(New(NewSpool()));
        Assert.Equal(Range(1, 20), Queued());
    }

    [Fact]
    public void Queue_limit_stops_a_long_read_at_once_and_nothing_is_lost()
    {
        _log.Add(300); _log.Rotate(); _log.Add(300); var spool = NewSpool(max: 3000); var c = New(spool); var seen = new List<long>();
        for (var i = 0; i < 500 && seen.Count < 600; i++)
        {
            Drain(c); var one = Directory.GetFiles(Path.Combine(_dir, "queue")).Max(f => new FileInfo(f).Length); Assert.InRange(spool.Size().Bytes, 1, 3000 + 2 * one);     // najwyżej jedna paczka ponad limit i reszta bufora
            seen.AddRange(Queued()); foreach (var f in Directory.GetFiles(Path.Combine(_dir, "queue"))) if (i % 2 == 0) spool.Complete(f); else File.Delete(f);        // także pliki usunięte z zewnątrz
        }
        Assert.Equal(Range(1, 600), seen); Assert.Equal(0, c.State.Missing);
    }

    [Fact]
    public void Recreated_log_starts_over()
    {
        _log.Add(20); Drain(New(NewSpool()));
        _log.Live = [1, 2, 3];
        var c = New(NewSpool()); Drain(c);
        Assert.Equal([.. Range(1, 20), 1, 2, 3], Queued());
    }
}
