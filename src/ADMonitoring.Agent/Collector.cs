using ADMonitoring.Core;
using Microsoft.Extensions.Options;

namespace ADMonitoring.Agent;

/// <summary>Czyta dziennik WEC w kolejności numerów lokalnych, pilnuje ciągłości i odkłada eventy audytowe do kolejki.</summary>
public class Collector
{
    private readonly IEventLogSource _log;
    protected readonly Spool Queue;
    private readonly AgentOptions _o;
    private readonly ILogger<Collector> _logger;
    protected readonly string Agent;
    private readonly List<AuditEvent> _buffer = [];
    private AgentState _state;
    /// <summary>Pozycja zapisana na dysku; od niej czytanie ruszy po restarcie.</summary>
    protected long SavedPosition;

    public Collector(IEventLogSource log, Spool spool, IOptions<AgentOptions> o, ILogger<Collector> logger)
    {
        (_log, Queue, _o, _logger) = (log, spool, o.Value, logger);
        Agent = Net.MachineName();
        _state = spool.LoadState();
        SavedPosition = _state.Position;
    }

    public AgentState State => _state;
    protected void Update(AgentState s) => _state = s;

    /// <summary>Jedno przejście do końca dziennika. Zwraca true, gdy od razu trzeba czytać dalej.</summary>
    public bool RunOnce(CancellationToken ct)
    {
        if (Queue.IsFull) { _logger.LogWarning("Kolejka pełna, czytanie wstrzymane. Eventy czekają w dzienniku WEC."); return false; }
        var advanced = false; var more = false;
        try
        {
            foreach (var e in _log.ReadLive(_state.Position))
            {
                ct.ThrowIfCancellationRequested();
                if (e.LocalId <= _state.Position) continue;
                advanced = true;
                if (e.LocalId != _state.Position + 1)
                {
                    CatchUp(e.LocalId, ct);
                    more = true;
                    break;      // dziennik mógł się w tym czasie zmienić, otwieramy go od nowa
                }
                Process(e);
                if (_state.Position % 50_000 == 0 && Queue.IsFull) break;
            }
            // odtworzony dziennik zwraca eventy, ale z niższymi numerami: liczy się brak nowych, a nie pusty odczyt
            if (!advanced && _log.NewestLiveId() is { } newest && newest < _state.Position)
            {
                _logger.LogWarning("Dziennik zaczął numerację od nowa (najnowszy {Newest}, pozycja {Position}). Czytam od początku.", newest, _state.Position);
                _state = _state with { Position = 0 };
                more = true;
            }
        }
        finally { Flush(); }
        return more;
    }

    /// <summary>Doczytuje z archiwów zakres (pozycja, untilId).</summary>
    private void CatchUp(long untilId, CancellationToken ct)
    {
        var start = _state.Position;
        _logger.LogInformation("Brak ciągłości: pozycja {Position}, w dzienniku od {Until}. Szukam w archiwach.", start, untilId);
        foreach (var a in _log.Archives())
        {
            if (_log.ArchiveRange(a) is not { } r || r.Last <= _state.Position || r.First >= untilId) continue;
            foreach (var e in _log.ReadArchive(a, r.First, _state.Position))
            {
                ct.ThrowIfCancellationRequested();
                if (e.LocalId <= _state.Position) continue;
                if (e.LocalId >= untilId) break;
                if (e.LocalId != _state.Position + 1) Gap(e.LocalId, start == 0 && _state.Position == 0);
                Process(e);
                if (_state.Position % 50_000 == 0 && Queue.IsFull) return;
            }
        }
        if (_state.Position + 1 != untilId) Gap(untilId, start == 0 && _state.Position == 0);
    }

    private void Gap(long nextId, bool firstRun)
    {
        var n = nextId - _state.Position - 1;
        if (firstRun) _logger.LogInformation("Pierwsze uruchomienie: najstarszy dostępny event ma numer {Id}.", nextId);
        else _logger.LogError("Brakuje {Count} eventów ({From}-{To}): nie ma ich w dzienniku ani w archiwach.", n, _state.Position + 1, nextId - 1);
        _state = _state with { Position = nextId - 1, Missing = _state.Missing + (firstRun ? 0 : n) };
    }

    /// <summary>Jeden event. Pozycję przesuwa wywołujący, już po obróbce.</summary>
    protected virtual void Handle(LogEntry e)
    {
        if (EventCatalog.Find(e.Channel, e.EventId) is not null)
        {
            var xml = e.Xml();
            try
            {
                if (EventParser.Parse(xml, _o.Filter) is { } a) { _buffer.Add(a); _state = _state with { LastEventTime = a.Time }; }
            }
            catch (Exception ex) { Unreadable(e, xml, ex); }
        }
    }

    protected void Unreadable(LogEntry e, string xml, Exception ex)
    {
        _logger.LogError(ex, "Event {Id} ({Channel}/{EventId}) nie dał się rozłożyć, oryginał jest w katalogu rejected.", e.LocalId, e.Channel, e.EventId);
        Queue.RejectEvent(e.LocalId, xml);
        _state = _state with { Rejected = _state.Rejected + 1 };
    }

    private void Process(LogEntry e)
    {
        Handle(e);
        _state = _state with { Position = e.LocalId };
        if (ShouldFlush()) Flush();
    }

    protected virtual bool ShouldFlush() => _buffer.Count >= _o.BatchSize || _state.Position - SavedPosition >= 20_000;

    /// <summary>Odkłada gotowe dane do kolejki i dopiero potem zapisuje pozycję.</summary>
    protected virtual void Flush()
    {
        if (_buffer.Count > 0) { Queue.Enqueue(new EventBatch(Agent, Guid.NewGuid(), _buffer)); _buffer.Clear(); }
        if (_state.Position != SavedPosition) { Queue.SaveState(_state); SavedPosition = _state.Position; }
    }
}
