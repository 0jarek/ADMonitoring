namespace ADMonitoring.Core;

public static class DirectoryTypes { public const string User = "user", Computer = "computer", Group = "group", ServiceAccount = "gmsa", Gpo = "gpo", Ou = "ou", Domain = "domain", CertTemplate = "cert_template", CertAuthority = "cert_ca", Pki = "pki"; }

/// <summary>Obiekt AD z migawki katalogu. Guid jest stały przez całe życie obiektu, SID i nazwa mogą się zmienić.</summary>
public sealed record DirectoryObject
{
    public required string Guid { get; init; }
    public required string Type { get; init; }
    public string? Sid { get; init; }
    public string? SamName { get; init; }
    public required string Name { get; init; }
    public string? Upn { get; init; }
    public required string Dn { get; init; }
    public bool? Enabled { get; init; }
    public int? Uac { get; init; }
    public bool AdminCount { get; init; }
    public DateTime? CreatedAt { get; init; }
    public DateTime? ChangedAt { get; init; }
    public DateTime? PasswordSetAt { get; init; }
    public DateTime? LastLogonAt { get; init; }
    public DateTime? ExpiresAt { get; init; }
    public string? PrimaryGroupSid { get; init; }
    public Dictionary<string, string> Data { get; init; } = [];
    /// <summary>Tylko dla grup: DN-y bezpośrednich członków.</summary>
    public List<string>? Members { get; init; }
}

public sealed record DirectoryChunk(string Agent, string Domain, string SnapshotId, List<DirectoryObject> Objects);

/// <summary>Koniec migawki: serwer sprawdza liczbę obiektów i dopiero wtedy oznacza brakujące jako usunięte.</summary>
public sealed record DirectoryComplete(string Agent, string Domain, string SnapshotId, string NetBios, string Sid, int ObjectCount, Dictionary<string, string> Data);

public sealed record Identity(string Domain, string NetBios, string? SamName, string? Upn, string Sid);

/// <summary>
/// Konfiguracja synchronizacji katalogu, ustawiana w panelu i przekazywana agentowi przez usługę odbioru.
/// Hasło jest zaszyfrowane kluczem publicznym certyfikatu agenta; odszyfruje je tylko agent.
/// </summary>
public sealed record DirectoryConfig
{
    public bool Enabled { get; init; } = true;
    public int IntervalMinutes { get; init; } = 60;
    /// <summary>Agent, który synchronizuje; pusty = każdy.</summary>
    public string? Agent { get; init; }
    public DirectoryDomain[] Domains { get; init; } = [];
}

public sealed record DirectoryDomain
{
    public string Name { get; init; } = "";
    /// <summary>Kontroler domeny (nazwa zgodna z jego certyfikatem przy LDAPS i StartTLS).</summary>
    public string Server { get; init; } = "";
    /// <summary>ldaps (636), starttls (389) albo ldap (389, podpis i szyfrowanie Kerberos/NTLM).</summary>
    public string Transport { get; init; } = Transports.Ldaps;
    /// <summary>certificate, password albo service (konto usługi agenta, Kerberos; wymaga zaufania).</summary>
    public string Auth { get; init; } = AuthModes.Certificate;
    public string? CertificateSubject { get; init; } = "CN=ADMonitoring-Sync";
    /// <summary>Konto jako DOMENA\login albo login@domena.</summary>
    public string? User { get; init; }
    /// <summary>Base64 RSA-OAEP-SHA256 kluczem certyfikatu agenta.</summary>
    public string? PasswordCipher { get; init; }
    /// <summary>Odcisk certyfikatu, którym zaszyfrowano hasło.</summary>
    public string? PasswordThumbprint { get; init; }
}

public static class Transports { public const string Ldaps = "ldaps", StartTls = "starttls", Ldap = "ldap"; public static readonly string[] All = [Ldaps, StartTls, Ldap]; }
public static class AuthModes { public const string Certificate = "certificate", Password = "password", Service = "service"; public static readonly string[] All = [Certificate, Password, Service]; }

public sealed record AgentConfigRequest(string Agent);
