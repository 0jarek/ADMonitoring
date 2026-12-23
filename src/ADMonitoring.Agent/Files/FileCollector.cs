using ADMonitoring.Core;
using Microsoft.Extensions.Options;

namespace ADMonitoring.Agent.Files;

/// <summary>
/// Zdarzenia z serwerów plików: ten sam odczyt dziennika co w zbieraniu z AD, ale do kolejki trafiają złożone operacje.
/// Stan (pozycja i operacje w trakcie składania) zapisujemy co pół minuty, po paczkach. Po awarii czytanie wraca do ostatniego stanu
/// i odtwarza te same operacje, a powtórki odrzuca baza.
/// </summary>
public sealed class FileCollector : Collector
{
    private static readonly int[] Ids = [1102, 4656, 4659, 4660, 4663, 4670, 4907, 5140, 5142, 5143, 5144];
    // subskrypcja wysyła paczki co 5 s; po takiej ciszy nic już nie przyjdzie
    private static readonly TimeSpan Silence = TimeSpan.FromSeconds(20), SaveEvery = TimeSpan.FromSeconds(30);
    private readonly List<FileOp> _ops = [];
    private readonly FileCoalescer _coalescer;
    private readonly int _batch;
    private DateTime _saved = DateTime.UtcNow;
    private bool _dirty;

    public FileCollector(IEventLogSource log, Spool spool, IOptions<AgentOptions> o, ILogger<Collector> logger) : base(log, spool, o, logger)
    {
        _batch = o.Value.BatchSize; _coalescer = new(o.Value.Files, _ops.Add);
        var (state, extra) = spool.LoadFull(); Update(state); SavedPosition = state.Position;
        if (extra is not null) _coalescer.Load(extra);
    }

    protected override void Handle(LogEntry e)
    {
        _dirty = true;
        if (!Ids.Contains(e.EventId)) return;
        var xml = e.Xml();
        try { var f = FileEvent.Parse(xml); _coalescer.Add(f, DateTime.UtcNow); Update(State with { LastEventTime = f.Time }); }
        catch (Exception ex) { Unreadable(e, xml, ex); }
    }

    protected override bool ShouldFlush() => _ops.Count >= _batch;

    protected override void Flush()
    {
        var before = _ops.Count; _coalescer.Idle(DateTime.UtcNow, Silence); if (_ops.Count > before) _dirty = true;
        foreach (var part in _ops.Chunk(_batch)) Queue.Enqueue(new FileBatch(Agent, Guid.NewGuid(), part));
        _ops.Clear();
        if (_dirty && DateTime.UtcNow - _saved >= SaveEvery) Save();
    }

    /// <summary>Zapis stanu; także przy zatrzymaniu usługi.</summary>
    public void Save()
    {
        foreach (var part in _ops.Chunk(_batch)) Queue.Enqueue(new FileBatch(Agent, Guid.NewGuid(), part));
        _ops.Clear();
        Queue.SaveFull(State, _coalescer.Save()); (SavedPosition, _saved, _dirty) = (State.Position, DateTime.UtcNow, false);
    }
}
