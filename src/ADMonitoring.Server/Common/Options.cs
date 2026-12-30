namespace ADMonitoring.Server;

public sealed class IngestOptions
{
    public int Port { get; set; } = 8443;
    /// <summary>Nazwa z certyfikatu serwera w LocalMachine\My; pusta = FQDN tego komputera.</summary>
    public string? CertificateName { get; set; }
    /// <summary>Odcisk SHA-1 głównego CA, które wystawia certyfikaty agentów.</summary>
    public string CaThumbprint { get; set; } = "";
    /// <summary>Nazwy z certyfikatów agentów, które mogą wysyłać eventy.</summary>
    public string[] AllowedAgents { get; set; } = [];
    /// <summary>Sprawdza listę CRL. Gdy serwer nie może jej pobrać, agent zostaje odrzucony i czeka z kolejką na dysku.</summary>
    public bool CheckCertificateRevocation { get; set; } = true;
    public int MaxRequestMB { get; set; } = 256;
}

public sealed class MaintenanceOptions
{
    // polityka tylko na start; potem zmienia ją polecenie purge policy
    public int? InitialArchiveAfterMonths { get; set; } = 12;
    public int? InitialDeleteAfterMonths { get; set; } = 24;
    /// <summary>Baza plików: po ilu miesiącach purge --files --by-policy usuwa dane.</summary>
    public int? InitialFilesDeleteAfterMonths { get; set; } = 12;
}

public sealed class AccessOptions
{
    /// <summary>Domena, z której logują się użytkownicy panelu.</summary>
    public string Domain { get; set; } = "";
    public string NetBios { get; set; } = "";
    /// <summary>Grupa wejścia: bez niej (albo AdminGroup) nikt się nie zaloguje.</summary>
    public string UserGroup { get; set; } = "ADMonitoring";
    /// <summary>Pełna administracja, powiadomienia i synchronizacja katalogu. Członkostwo zmienia się tylko w AD.</summary>
    public string AdminGroup { get; set; } = "ADMonitoring-Admins";
    /// <summary>Jedyna grupa, która może usuwać dane i zmieniać politykę przechowywania (polecenie purge). Domyślnie pusta.</summary>
    public string PurgeGroup { get; set; } = "ADMonitoring-Czyszczenie";
}

public sealed class PanelOptions
{
    public int Port { get; set; } = 443;
    public string? CertificateName { get; set; }
    /// <summary>Klucze szyfrujące ciasteczka; katalog dostępny tylko dla konta panelu.</summary>
    public string KeysDir { get; set; } = @"D:\ADMonitoring\panel-data\keys";
    /// <summary>Adres panelu w powiadomieniach i raportach; pusty = https://nazwa z certyfikatu.</summary>
    public string? PublicUrl { get; set; }
    public int SessionHours { get; set; } = 10;
    public int IdleMinutes { get; set; } = 60;
}
