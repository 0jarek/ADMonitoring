using System.Security.Cryptography;
using System.Text;
using ADMonitoring.Core;

namespace ADMonitoring.Storage;

/// <summary>Wiersz paczki w postaci wspólnej dla obu silników; długości jak w kolumnach.</summary>
internal static class FileRows
{
    private static readonly DateTime Oldest = new(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    /// <summary>Skrót ścieżki bez względu na wielkość liter: klucz słownika niezależny od limitu długości indeksu.</summary>
    public static byte[] Hash(string path) => SHA256.HashData(Encoding.UTF8.GetBytes(path.ToLowerInvariant()))[..16];

    public static readonly (string Name, Type Type, Func<FileOp, object?> Get)[] Columns =
    [
        ("time", typeof(DateTime), o => o.Time), ("last_time", typeof(DateTime), o => o.LastTime < o.Time ? o.Time : o.LastTime), ("server", typeof(string), o => o.Server.Clip(255).ToLowerInvariant()), ("domain", typeof(string), o => FileOp.DomainOf(o.Server).Clip(255)),
        ("record_id", typeof(long), o => o.RecordId), ("action", typeof(short), o => FileActions.Code(o.Action)), ("success", typeof(bool), o => o.Success),
        ("path_hash", typeof(byte[]), o => Hash(o.Path.Clip(4000))), ("path", typeof(string), o => o.Path.Clip(4000)), ("target_hash", typeof(byte[]), o => o.Target is null ? null : Hash(o.Target.Clip(4000))), ("target", typeof(string), o => o.Target?.Clip(4000)),
        ("sid", typeof(string), o => o.ActorSid is null && o.ActorName is null ? null : (o.ActorSid ?? "").Clip(190)), ("name", typeof(string), o => (o.ActorName ?? "").Clip(256)), ("actor_domain", typeof(string), o => (o.ActorDomain ?? "").Clip(256)),
        ("source_ip", typeof(string), o => o.SourceIp?.Clip(64)), ("share", typeof(string), o => o.Share?.Clip(256)), ("process", typeof(string), o => o.Process?.Clip(500)), ("repeats", typeof(int), o => o.Count), ("detail", typeof(string), o => o.Detail?.Clip(40_000)),
    ];

    /// <summary>Nieznany rodzaj z nowszego agenta pomijamy, a czas spoza zakresu zastępuje godzina odbioru, jak przy zdarzeniach AD.</summary>
    public static List<FileOp> Fit(IReadOnlyList<FileOp> ops, DateTime now)
    {
        var hour = new DateTime(now.Year, now.Month, now.Day, now.Hour, 0, 0, DateTimeKind.Utc);
        return [.. ops.Where(o => FileActions.Code(o.Action) is not null && o.Server.Length > 0).Select(o => o.Time < Oldest || o.Time > now.AddDays(1) ? o with { Time = hour, LastTime = hour } : o)];
    }
}
