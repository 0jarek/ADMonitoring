using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Agent;

public sealed record AgentState(long Position, DateTime? LastEventTime, long Missing, long Rejected);

/// <summary>
/// Trwała kolejka na dysku: paczka to jeden plik, usuwany dopiero po potwierdzeniu z serwera.
/// Stan zapisujemy PO paczce, więc awaria pomiędzy daje najwyżej powtórkę, którą odrzuci baza, a nigdy lukę.
/// </summary>
public sealed class Spool
{
    private readonly string _queue, _rejected, _state, _count;
    private readonly long _maxBytes;
    private long _seq, _bytes;

    /// <summary>Ile eventów było w paczkach, których serwer nie przyjął. Zapisane na dysku, więc restart tego nie zeruje.</summary>
    public long RejectedEvents { get; private set; }

    public Spool(string dataDir, long maxBytes)
    {
        _queue = Directory.CreateDirectory(Path.Combine(dataDir, "queue")).FullName;
        _rejected = Directory.CreateDirectory(Path.Combine(dataDir, "rejected")).FullName;
        _state = Path.Combine(dataDir, "state.json");
        _count = Path.Combine(dataDir, "rejected.json");
        _maxBytes = maxBytes;
        if (File.Exists(_count)) RejectedEvents = JsonSerializer.Deserialize<long>(File.ReadAllBytes(_count));
        foreach (var t in Directory.EnumerateFiles(_queue, "*.tmp")) File.Delete(t);
        _seq = Files().Select(f => long.Parse(Path.GetFileName(f).AsSpan(0, 12))).DefaultIfEmpty(0).Max();
        _bytes = Size().Bytes;
    }

    public AgentState LoadState() =>
        File.Exists(_state) ? JsonSerializer.Deserialize<AgentState>(File.ReadAllBytes(_state), Json.Options)! : new(0, null, 0, 0);

    public void SaveState(AgentState s) => WriteAtomic(_state, JsonSerializer.SerializeToUtf8Bytes(s, Json.Options));

    public void Enqueue<T>(T batch) { var b = Json.Pack(batch); WriteAtomic(Path.Combine(_queue, $"{++_seq:D12}.json.gz"), b); Interlocked.Add(ref _bytes, b.Length); }

    /// <summary>Stan z dodatkową treścią (operacje w trakcie składania), zapisany jednym plikiem, żeby zawsze pasował do pozycji.</summary>
    public (AgentState State, byte[]? Extra) LoadFull()
    {
        var p = _state + ".gz"; if (!File.Exists(p)) return (LoadState(), null);
        var x = Json.Unpack<FullState>(File.ReadAllBytes(p))!; return (x.State, x.Extra);
    }
    public void SaveFull(AgentState s, byte[] extra) => WriteAtomic(_state + ".gz", Json.Pack(new FullState(s, extra)));
    private sealed record FullState(AgentState State, byte[] Extra);

    public string? Oldest() => Files().Min(StringComparer.Ordinal);
    public (int Count, long Bytes) Size() { var f = Files().Select(Length).OfType<long>().ToList(); return (f.Count, f.Sum()); }
    // druga pętla mogła właśnie usunąć plik po wysłaniu
    private static long? Length(string f) { try { return new FileInfo(f).Length; } catch (FileNotFoundException) { return null; } }
    /// <summary>Licznik w pamięci, bo pytamy po każdym evencie. Katalog liczymy dopiero, gdy wygląda na pełny: pliki mógł usunąć ktoś z zewnątrz.</summary>
    public bool IsFull
    {
        get
        {
            if (Interlocked.Read(ref _bytes) < _maxBytes) return false;
            var real = Size().Bytes; Interlocked.Exchange(ref _bytes, real); return real >= _maxBytes;
        }
    }

    public void Complete(string file) { var n = Length(file) ?? 0; File.Delete(file); Interlocked.Add(ref _bytes, -n); }
    /// <summary>Paczka, której serwer nie może przyjąć: odkładamy ją, żeby nie blokowała następnych.</summary>
    public void Reject(string file)
    {
        long n; try { n = Json.Unpack<JsonElement>(File.ReadAllBytes(file)).GetProperty("events").GetArrayLength(); } catch (Exception ex) when (ex is JsonException or InvalidDataException or KeyNotFoundException or InvalidOperationException) { n = 1; }
        var size = Length(file) ?? 0; File.Move(file, Unique(Path.GetFileName(file))); Interlocked.Add(ref _bytes, -size);
        RejectedEvents += n; WriteAtomic(_count, JsonSerializer.SerializeToUtf8Bytes(RejectedEvents));
    }
    public void RejectEvent(long localId, string xml) => File.WriteAllText(Unique($"event-{localId}.xml"), xml);

    /// <summary>Numery wracają (pusta kolejka po restarcie, odtworzony dziennik), a odrzuconych oryginałów nie wolno nadpisać.</summary>
    private string Unique(string name)
    {
        var dot = name.IndexOf('.'); var p = Path.Combine(_rejected, name);
        for (var i = 2; File.Exists(p); i++) p = Path.Combine(_rejected, $"{name[..dot]}-{i}{name[dot..]}");
        return p;
    }

    private IEnumerable<string> Files() => Directory.EnumerateFiles(_queue, "*.json.gz");

    private static void WriteAtomic(string path, byte[] data)
    {
        var tmp = path + ".tmp";
        using (var f = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None)) { f.Write(data); f.Flush(flushToDisk: true); }
        File.Move(tmp, path, true);
    }
}
