namespace ADMonitoring.Core;

// Kontrakty bazy, osobno dla każdej usługi. Nowy silnik implementuje wszystkie trzy i musi przejść testy StoreContract.
// Rozdział praw ma wymuszać sama baza: każda usługa łączy się własnym kontem.

/// <summary>Usługa odbiorcza: dopisuje, nie czyta eventów, nie zmienia ich i nie usuwa.</summary>
public interface IIngestStore
{
    /// <summary>Czy usługa utrzymania przygotowała już schemat.</summary>
    Task<bool> IsReadyAsync(CancellationToken ct);
    /// <summary>Zapisuje paczkę w jednej transakcji. Eventy, które już są w bazie, pomija.</summary>
    Task<IngestResult> InsertAsync(IReadOnlyList<AuditEvent> events, CancellationToken ct);
    Task SaveStatusAsync(AgentStatus status, CancellationToken ct);
    Task SaveDirectoryAsync(DirectoryChunk chunk, CancellationToken ct);
    /// <summary>false, gdy liczba obiektów się nie zgadza; wtedy nic nie jest oznaczane jako usunięte.</summary>
    Task<bool> CompleteDirectoryAsync(DirectoryComplete done, CancellationToken ct);
    Task<IReadOnlyList<Identity>> IdentitiesAsync(CancellationToken ct);
    /// <summary>Konfiguracja synchronizacji katalogu z panelu (JSON) albo null.</summary>
    Task<string?> DirectoryConfigAsync(CancellationToken ct);
}

public sealed record RetentionPolicy(int? ArchiveAfterMonths, int? DeleteAfterMonths);
public sealed record MaintenanceRequest
{
    public required string Id { get; init; }
    public required string Kind { get; init; }
    public required string Parameters { get; init; }
    public required string Reason { get; init; }
    public required string RequestedBySid { get; init; }
    public required string RequestedBy { get; init; }
    public DateTime RequestedAt { get; init; }
    public DateTime ExpiresAt { get; init; }
    public string? DecidedBySid { get; init; }
    public string? DecidedBy { get; init; }
    public DateTime? DecidedAt { get; init; }
    public required string Status { get; init; }
    public string? Result { get; init; }
    public DateTime? FinishedAt { get; init; }
}
public sealed record MaintenanceLogEntry(long Id, DateTime Time, string Operation, string Details, string? RequestId, string PreviousHash, string Hash);

/// <summary>Usługa utrzymania: jedyna, która zmienia schemat i usuwa dane, i tylko tymi operacjami.</summary>
public interface IMaintenanceStore
{
    /// <summary>Tworzy lub aktualizuje schemat obu baz. fourEyes liczy się tylko przy pierwszej instalacji.</summary>
    Task InitializeAsync(bool fourEyes, RetentionPolicy initialPolicy, CancellationToken ct);
    /// <summary>Wartość zapisana przy instalacji; nie da się jej później zmienić.</summary>
    Task<bool> FourEyesAsync(CancellationToken ct);
    Task EnsurePartitionAsync(DateOnly month, CancellationToken ct);
    Task<RetentionPolicy> PolicyAsync(CancellationToken ct);
    Task SetPolicyAsync(RetentionPolicy policy, string? requestId, CancellationToken ct);
    /// <summary>Miesiące, które mają dane w głównej bazie lub w archiwum.</summary>
    Task<IReadOnlyList<DateOnly>> MonthsAsync(bool archive, CancellationToken ct);
    /// <summary>Kopiuje miesiąc do archiwum, sprawdza zgodność i dopiero wtedy usuwa go z głównej bazy. Zwraca liczbę eventów.</summary>
    Task<long> ArchiveMonthAsync(DateOnly month, CancellationToken ct);
    Task<long> DropMonthAsync(DateOnly month, bool archive, CancellationToken ct);
    Task<IReadOnlyList<MaintenanceRequest>> ApprovedRequestsAsync(CancellationToken ct);
    Task FinishRequestAsync(string id, bool ok, string result, CancellationToken ct);
    Task<int> ExpireRequestsAsync(CancellationToken ct);
    Task LogAsync(string operation, string details, string? requestId, CancellationToken ct);
}

public static class LogChain
{
    /// <summary>Skrót wpisu dziennika utrzymania; obejmuje skrót poprzedniego, więc usunięcie lub zmiana wpisu zrywa łańcuch.</summary>
    public static string Hash(long id, DateTime time, string operation, string details, string? requestId, string previous) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(
            string.Join('\n', id.ToString(), time.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ"), operation, details, requestId ?? "", previous))));

    public static bool IsIntact(IEnumerable<MaintenanceLogEntry> ordered)
    {
        var prev = ""; long id = 0;
        foreach (var e in ordered)
        {
            if (e.Id != id + 1 || e.PreviousHash != prev || e.Hash != Hash(e.Id, e.Time, e.Operation, e.Details, e.RequestId, prev)) return false;
            (prev, id) = (e.Hash, e.Id);
        }
        return true;
    }
}
