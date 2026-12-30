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
public sealed record MaintenanceLogEntry(long Id, DateTime Time, string Operation, string Details, string? RequestId, string PreviousHash, string Hash, string? Login);

/// <summary>Usługa utrzymania: schemat, partycje i archiwum. Nie usuwa danych; przenosi je tylko do archiwum po sprawdzeniu zgodności.</summary>
public interface IMaintenanceStore
{
    /// <summary>Tworzy lub aktualizuje schemat obu baz; tylko na koncie właściciela, podczas instalacji i aktualizacji. Polityka liczy się tylko przy pierwszej instalacji.</summary>
    Task InitializeAsync(RetentionPolicy initialPolicy, CancellationToken ct);
    Task EnsurePartitionAsync(DateOnly month, CancellationToken ct);
    Task<RetentionPolicy> PolicyAsync(CancellationToken ct);
    /// <summary>Miesiące, które mają dane w głównej bazie lub w archiwum.</summary>
    Task<IReadOnlyList<DateOnly>> MonthsAsync(bool archive, CancellationToken ct);
    /// <summary>Kopiuje miesiąc do archiwum, sprawdza zgodność i dopiero wtedy usuwa go z głównej bazy. Zwraca liczbę eventów.</summary>
    Task<long> ArchiveMonthAsync(DateOnly month, CancellationToken ct);
    /// <summary>Czy instalator założył już schemat w wersji tego programu.</summary>
    Task<bool> IsReadyAsync(CancellationToken ct);
}

public sealed record MonthCount(DateOnly Month, long Events);

/// <summary>Polecenie „purge”: jedyny kod, który usuwa dane, na koncie osoby. Każdą zmianę wpisuje do dziennika sama baza, w tej samej transakcji.</summary>
public interface IPurgeStore
{
    /// <summary>Kto jest zalogowany według bazy; błąd, gdy to nie osoba.</summary>
    Task<string> WhoAsync(CancellationToken ct);
    Task<RetentionPolicy> PolicyAsync(CancellationToken ct);
    Task SetPolicyAsync(RetentionPolicy policy, string reason, CancellationToken ct);
    Task<IReadOnlyList<MonthCount>> MonthsAsync(bool archive, CancellationToken ct);
    Task<long> DropMonthAsync(DateOnly month, bool archive, string reason, CancellationToken ct);
    Task NoteAsync(string details, CancellationToken ct);
}

public static class LogChain
{
    /// <summary>Skrót wpisu dziennika utrzymania; obejmuje skrót poprzedniego, więc usunięcie lub zmiana wpisu zrywa łańcuch.</summary>
    public static string Hash(long id, DateTime time, string operation, string details, string? requestId, string previous, string? login = null) =>
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(
            string.Join('\n', id.ToString(), time.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ"), operation, details, requestId ?? "", previous) + (login is null ? "" : "\n" + login))));      // konto zapisuje baza od wersji 1.13

    public static bool IsIntact(IEnumerable<MaintenanceLogEntry> ordered)
    {
        var prev = ""; long id = 0;
        foreach (var e in ordered)
        {
            if (e.Id != id + 1 || e.PreviousHash != prev || e.Hash != Hash(e.Id, e.Time, e.Operation, e.Details, e.RequestId, prev, e.Login)) return false;
            (prev, id) = (e.Hash, e.Id);
        }
        return true;
    }
}
