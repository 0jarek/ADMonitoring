namespace ADMonitoring.Core;

/// <summary>Operacje na plikach. Kod liczbowy trafia do bazy, więc raz nadanego nie wolno zmienić.</summary>
public static class FileActions
{
    public const string Created = "file_created", Modified = "file_modified", Deleted = "file_deleted", Renamed = "file_renamed", Read = "file_read", Denied = "file_denied",
        Permissions = "file_permissions", Owner = "file_owner", Audit = "file_audit_changed", ShareCreated = "share_created", ShareChanged = "share_changed", ShareDeleted = "share_deleted", LogCleared = "file_log_cleared";

    private static readonly (short Code, string Name)[] Map =
        [(1, Created), (2, Modified), (3, Deleted), (4, Renamed), (5, Read), (6, Denied), (7, Permissions), (8, Owner), (9, Audit), (10, ShareCreated), (11, ShareChanged), (12, ShareDeleted), (13, LogCleared)];
    private static readonly Dictionary<string, short> Codes = Map.ToDictionary(m => m.Name, m => m.Code);
    private static readonly Dictionary<short, string> Names = Map.ToDictionary(m => m.Code, m => m.Name);

    public static IReadOnlyCollection<string> All => Codes.Keys;
    public static short? Code(string name) => Codes.TryGetValue(name, out var c) ? c : null;
    public static string Name(short code) => Names.GetValueOrDefault(code, "file_" + code);
}

/// <summary>Jedna operacja, złożona przez usługę na WEC z kilku surowych eventów. Tożsamość: czas, serwer, numer pierwszego eventu i rodzaj.</summary>
public record FileOp
{
    public required DateTime Time { get; init; }
    /// <summary>Serwer plików (FQDN).</summary>
    public required string Server { get; init; }
    public required long RecordId { get; init; }
    public required string Action { get; init; }
    public bool Success { get; init; } = true;
    /// <summary>Ścieżka lokalna na serwerze; przy udziale jego nazwa.</summary>
    public required string Path { get; init; }
    /// <summary>Folder docelowy przy zmianie nazwy lub przeniesieniu. Nowej nazwy pliku Windows nie zapisuje.</summary>
    public string? Target { get; init; }
    public string? ActorSid { get; init; }
    public string? ActorName { get; init; }
    public string? ActorDomain { get; init; }
    public string? SourceIp { get; init; }
    public string? Share { get; init; }
    /// <summary>Program, gdy działano na samym serwerze, a nie przez sieć.</summary>
    public string? Process { get; init; }
    /// <summary>Ile razy powtórzono tę samą operację w oknie scalania.</summary>
    public int Count { get; init; } = 1;
    public required DateTime LastTime { get; init; }
    /// <summary>JSON: uprawnienia przed i po, żądane prawa przy odmowie itp.</summary>
    public string? Detail { get; init; }

    public static string DomainOf(string server) => server.IndexOf('.') is > 0 and var i ? server[(i + 1)..].ToLowerInvariant() : "";
}

public sealed record FileBatch(string Agent, Guid BatchId, IReadOnlyList<FileOp> Events);

public sealed record FileRow : FileOp { public long Id { get; init; } public string Domain { get; init; } = ""; }

public sealed record FileQuery
{
    public DateTime? From { get; init; }
    public DateTime? To { get; init; }
    public IReadOnlyCollection<string> Domains { get; init; } = [];
    public string[] Actions { get; init; } = [];
    public string? Server { get; init; }
    /// <summary>Fragment ścieżki; gwiazdka zastępuje dowolny tekst.</summary>
    public string? Path { get; init; }
    /// <summary>Dokładnie ten plik lub folder.</summary>
    public string? Exact { get; init; }
    /// <summary>Folder z całą zawartością.</summary>
    public string? Folder { get; init; }
    public string? Actor { get; init; }
    public string? ActorSid { get; init; }
    public string? Ip { get; init; }
    public bool ExcludeMachineActors { get; init; }
}

public sealed record FileCount(DateTime Time, string Action, long Count);
/// <summary>Zestawienie: kto, jaki plik, z jakiego adresu.</summary>
public sealed record FileTop(string Key, string? Name, long Count, long Files, DateTime Last);
public sealed record FileServer(string Name, string Domain, DateTime LastSeen, DateTime LastEventTime);

/// <summary>Odbiór operacji na plikach: osobna baza, tylko dopisywanie.</summary>
public interface IFileIngestStore
{
    Task<bool> IsReadyAsync(CancellationToken ct);
    Task<IngestResult> InsertAsync(IReadOnlyList<FileOp> ops, CancellationToken ct);
    Task SaveStatusAsync(AgentStatus status, CancellationToken ct);
}

/// <summary>Odczyt dla panelu.</summary>
public interface IFileStore
{
    Task<bool> IsReadyAsync(CancellationToken ct);
    Task<IReadOnlyList<FileRow>> FilesAsync(FileQuery q, Cursor? after, int limit, CancellationToken ct);
    Task<FileRow?> FileAsync(long id, DateTime time, IReadOnlyCollection<string> domains, CancellationToken ct);
    Task<IReadOnlyList<FileCount>> CountsAsync(FileQuery q, bool daily, CancellationToken ct);
    /// <summary>by: actor, path, ip.</summary>
    Task<IReadOnlyList<FileTop>> TopAsync(FileQuery q, string by, int limit, CancellationToken ct);
    Task<IReadOnlyList<FileRow>> NewAsync(long afterId, int limit, CancellationToken ct);
    Task<IReadOnlyList<FileServer>> ServersAsync(CancellationToken ct);
    Task<IReadOnlyList<AgentStatus>> StatusAsync(CancellationToken ct);
    Task<RetentionPolicy> PolicyAsync(CancellationToken ct);
    Task<IReadOnlyList<MaintenanceLogEntry>> MaintenanceLogAsync(CancellationToken ct);
}

/// <summary>Schemat i partycje bazy plików. Usuwa dane tylko polecenie purge.</summary>
public interface IFileMaintenanceStore
{
    Task InitializeAsync(RetentionPolicy initialPolicy, CancellationToken ct);
    Task EnsurePartitionAsync(DateOnly month, CancellationToken ct);
    Task<bool> IsReadyAsync(CancellationToken ct);
}
