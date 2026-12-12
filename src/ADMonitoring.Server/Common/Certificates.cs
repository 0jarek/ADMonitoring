using System.Net.NetworkInformation;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace ADMonitoring.Server;

public static class Certificates
{
    /// <summary>Certyfikat bez błędów, wystawiony przez nasze CA, dla agenta z listy.</summary>
    public static bool IsAllowed(X509Certificate2 cert, X509Chain? chain, SslPolicyErrors errors, IngestOptions o) =>
        errors == SslPolicyErrors.None && chain is { ChainElements.Count: > 1 }
        && string.Equals(chain.ChainElements[^1].Certificate.Thumbprint, o.CaThumbprint, StringComparison.OrdinalIgnoreCase)
        && AgentName(cert, o) is not null;

    public static string? AgentName(X509Certificate2 cert, IngestOptions o) => o.AllowedAgents.FirstOrDefault(a => cert.MatchesHostname(a, allowWildcards: false));

    public static string MachineName()
    {
        var d = IPGlobalProperties.GetIPGlobalProperties().DomainName;
        return d.Length == 0 ? Environment.MachineName : $"{Environment.MachineName}.{d}";
    }

    public static X509Certificate2 Machine(string name)
    {
        using var s = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        s.Open(OpenFlags.ReadOnly);
        return s.Certificates.Where(c => c.HasPrivateKey && c.NotBefore <= DateTime.Now && c.NotAfter > DateTime.Now && c.MatchesHostname(name))
            .MaxBy(c => c.NotAfter) ?? throw new InvalidOperationException($"W LocalMachine\\My nie ma ważnego certyfikatu dla {name}.");
    }
}
