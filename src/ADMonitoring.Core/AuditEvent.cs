namespace ADMonitoring.Core;

/// <summary>Event audytowy rozłożony na pola. Tożsamość: Time + Computer + Channel + RecordId.</summary>
public sealed record AuditEvent
{
    public required DateTime Time { get; init; }
    public required string Computer { get; init; }
    public required string Domain { get; init; }
    public required string Channel { get; init; }
    public required long RecordId { get; init; }
    public required int EventId { get; init; }
    public string? Provider { get; init; }
    public required string Category { get; init; }
    public required string Action { get; init; }
    /// <summary>true = powodzenie, false = niepowodzenie (Audit Failure).</summary>
    public required bool Success { get; init; }

    // kto
    public string? ActorSid { get; init; }
    /// <summary>event = SID był w evencie, directory = dopasowany po nazwie konta z katalogu AD.</summary>
    public string? ActorSidSource { get; init; }
    public string? ActorName { get; init; }
    public string? ActorDomain { get; init; }
    public string? ActorLogonId { get; init; }
    // na czym: konto, grupa, komputer, usługa, zadanie
    public string? TargetSid { get; init; }
    public string? TargetName { get; init; }
    public string? TargetDomain { get; init; }
    // członek dodany do grupy lub z niej usunięty
    public string? MemberSid { get; init; }
    public string? MemberName { get; init; }
    // obiekt AD (5136-5141)
    public string? ObjectDn { get; init; }
    public string? ObjectClass { get; init; }
    public string? ObjectGuid { get; init; }
    public string? Attribute { get; init; }
    public string? AttributeValue { get; init; }
    /// <summary>added / deleted: para z tym samym CorrelationId daje wartość przed i po.</summary>
    public string? ValueChange { get; init; }
    public string? CorrelationId { get; init; }
    // skąd
    public string? SourceIp { get; init; }
    public string? SourceHost { get; init; }
    public int? LogonType { get; init; }
    public string? Status { get; init; }

    public required Dictionary<string, string> Data { get; init; }
    public required string Xml { get; init; }
}

public sealed record EventBatch(string Agent, Guid BatchId, List<AuditEvent> Events);

public sealed record IngestResult(int Received, int Inserted) { public int Duplicates => Received - Inserted; }

/// <summary>Stan agenta, wysyłany co minutę.</summary>
public sealed record AgentStatus
{
    public required string Agent { get; init; }
    public required string Version { get; init; }
    public required DateTime SentAt { get; init; }
    public long Position { get; init; }
    public DateTime? LastEventTime { get; init; }
    public int QueuedBatches { get; init; }
    public long QueuedBytes { get; init; }
    /// <summary>Zdarzenia, których nie było już ani w dzienniku, ani w archiwach.</summary>
    public long MissingEvents { get; init; }
    public long RejectedEvents { get; init; }
    public DateTime? CertificateExpires { get; init; }
    /// <summary>Certyfikat agenta (base64 DER), wpisywany przez usługę odbioru z połączenia TLS; panel szyfruje nim hasło.</summary>
    public string? Certificate { get; init; }
    /// <summary>Certyfikaty do logowania w magazynie komputera agenta (JSON z listą AgentCertificate); klucze prywatne nigdy go nie opuszczają.</summary>
    public string? Certificates { get; init; }
}

/// <summary>Certyfikat, którym agent może się logować do katalogu. KeyStore: nazwa dostawcy klucza (np. TPM).</summary>
public sealed record AgentCertificate(string Subject, string Thumbprint, string Issuer, DateTime NotAfter, bool KeyReadable, string KeyStore);
