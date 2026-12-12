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
    private readonly string _queue, _rejected, _state;
    private readonly long _maxBytes;
    private long _seq;

    public Spool(string dataDir, long maxBytes)
    {
        _queue = Directory.CreateDirectory(Path.Combine(dataDir, "queue")).FullName;
        _rejected = Directory.CreateDirectory(Path.Combine(dataDir, "rejected")).FullName;
        _state = Path.Combine(dataDir, "state.json");
        _maxBytes = maxBytes;
        foreach (var t in Directory.EnumerateFiles(_queue, "*.tmp")) File.Delete(t);
        _seq = Files().Select(f => long.Parse(Path.GetFileName(f).AsSpan(0, 12))).DefaultIfEmpty(0).Max();
    }

    public AgentState LoadState() =>
        File.Exists(_state) ? JsonSerializer.Deserialize<AgentState>(File.ReadAllBytes(_state), Json.Options)! : new(0, null, 0, 0);

    public void SaveState(AgentState s) => WriteAtomic(_state, JsonSerializer.SerializeToUtf8Bytes(s, Json.Options));

    public void Enqueue(EventBatch batch) => WriteAtomic(Path.Combine(_queue, $"{++_seq:D12}.json.gz"), Json.Pack(batch));

    public string? Oldest() => Files().Min(StringComparer.Ordinal);
    public (int Count, long Bytes) Size() { var f = Files().Select(x => new FileInfo(x).Length).ToList(); return (f.Count, f.Sum()); }
    public bool IsFull => Size().Bytes >= _maxBytes;

    public static void Complete(string file) => File.Delete(file);
    /// <summary>Paczka, której serwer nie może przyjąć: odkładamy ją, żeby nie blokowała następnych.</summary>
    public void Reject(string file) => File.Move(file, Path.Combine(_rejected, Path.GetFileName(file)), true);
    public void RejectEvent(long localId, string xml) => File.WriteAllText(Path.Combine(_rejected, $"event-{localId}.xml"), xml);

    private IEnumerable<string> Files() => Directory.EnumerateFiles(_queue, "*.json.gz");

    private static void WriteAtomic(string path, byte[] data)
    {
        var tmp = path + ".tmp";
        using (var f = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None)) { f.Write(data); f.Flush(flushToDisk: true); }
        File.Move(tmp, path, true);
    }
}
