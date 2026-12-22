using ADMonitoring.Core;

namespace ADMonitoring.Agent;

public sealed class AgentOptions
{
    public string LogName { get; set; } = "ForwardedEvents";
    /// <summary>Katalog i wzorzec nazw archiwów tworzonych przez Windows przy zapełnieniu dziennika.</summary>
    public string ArchiveDir { get; set; } = @"D:\WEC";
    public string ArchivePattern { get; set; } = "Archive-ForwardedEvents-*.evtx";
    /// <summary>Kolejka i stan. Musi być na dysku, który przetrwa restart.</summary>
    public string DataDir { get; set; } = @"D:\ADMonitoring\agent-data";
    public int PollSeconds { get; set; } = 2;
    public int BatchSize { get; set; } = 500;
    /// <summary>Po przekroczeniu agent przestaje czytać; nowe eventy czekają wtedy w dzienniku WEC.</summary>
    public long MaxQueueMB { get; set; } = 20_000;
    public required Uri ServerUrl { get; set; }
    /// <summary>Nazwa z certyfikatu klienta w LocalMachine\My; pusta = FQDN tego komputera.</summary>
    public string? CertificateName { get; set; }
    /// <summary>Sprawdza na liście CRL, czy certyfikat serwera nie jest unieważniony.</summary>
    public bool CheckCertificateRevocation { get; set; } = true;
    public EventFilterOptions Filter { get; set; } = new();
    public DirectoryOptions Directory { get; set; } = new();
}
