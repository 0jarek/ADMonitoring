using ADMonitoring.Core;
using Microsoft.Extensions.Options;

namespace ADMonitoring.Agent;

/// <summary>Czyta dziennik WEC w kolejności numerów lokalnych, pilnuje ciągłości i odkłada eventy audytowe do kolejki.</summary>
public sealed class Collector
{
    private readonly IEventLogSource _log;
    private readonly Spool _spool;
    private readonly AgentOptions _o;
    private readonly ILogger<Collector> _logger;
    private readonly string _agent;
    private readonly List<AuditEvent> _buffer = [];
    private AgentState _state;
    private long _savedPosition;

    public Collector(IEventLogSource log, Spool spool, IOptions<AgentOptions> o, ILogger<Collector> logger)
    {
        (_log, _spool, _o, _logger) = (log, spool, o.Value, logger);
        _agent = Net.MachineName();
        _state = spool.LoadState();
        _savedPosition = _state.Position;
    }

    public AgentState State => _state;

    /// <summary>Jedno przejście do końca dziennika. Zwraca true, gdy od razu trzeba czytać dalej.</summary>
    public bool RunOnce(CancellationToken ct)
    {
        if (_spool.IsFull) { _logger.LogWarning("Kolejka pełna, czytanie wstrzymane. Eventy czekają w dzienniku WEC."); return false; }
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
                if (_state.Position % 50_000 == 0 && _spool.IsFull) break;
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
                if (_state.Position % 50_000 == 0 && _spool.IsFull) return;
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

    private void Process(LogEntry e)
    {
        if (EventCatalog.Find(e.Channel, e.EventId) is not null)
        {
            var xml = e.Xml();
            try
            {
                if (EventParser.Parse(xml, _o.Filter) is { } a) { _buffer.Add(a); _state = _state with { LastEventTime = a.Time }; }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Event {Id} ({Channel}/{EventId}) nie dał się rozłożyć, oryginał jest w katalogu rejected.", e.LocalId, e.Channel, e.EventId);
                _spool.RejectEvent(e.LocalId, xml);
                _state = _state with { Rejected = _state.Rejected + 1 };
            }
        }
        _state = _state with { Position = e.LocalId };
        if (_buffer.Count >= _o.BatchSize || _state.Position - _savedPosition >= 20_000) Flush();
    }

    private void Flush()
    {
        if (_buffer.Count > 0) { _spool.Enqueue(new EventBatch(_agent, Guid.NewGuid(), _buffer)); _buffer.Clear(); }
        if (_state.Position != _savedPosition) { _spool.SaveState(_state); _savedPosition = _state.Position; }
    }
}
