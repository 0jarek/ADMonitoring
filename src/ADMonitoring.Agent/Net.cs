using System.Net.NetworkInformation;
using System.Security.Cryptography.X509Certificates;

namespace ADMonitoring.Agent;

public static class Net
{
    public static string MachineName()
    {
        var d = IPGlobalProperties.GetIPGlobalProperties().DomainName;
        return d.Length == 0 ? Environment.MachineName : $"{Environment.MachineName}.{d}";
    }

    /// <summary>Ważny certyfikat z kluczem prywatnym i podaną nazwą; przy kilku ten z najdłuższą ważnością.</summary>
    public static X509Certificate2 MachineCertificate(string name)
    {
        using var s = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        s.Open(OpenFlags.ReadOnly);
        return s.Certificates.Where(c => c.HasPrivateKey && c.NotBefore <= DateTime.Now && c.NotAfter > DateTime.Now && c.MatchesHostname(name))
            .MaxBy(c => c.NotAfter) ?? throw new InvalidOperationException($"W LocalMachine\\My nie ma ważnego certyfikatu dla {name}.");
    }

    /// <summary>
    /// Certyfikaty z kluczem prywatnym, którymi da się logować (Client Authentication lub Smart Card Logon).
    /// Klucza nie eksportujemy: sprawdzamy tylko, czy konto agenta może nim podpisać, i gdzie leży (dostawca, np. TPM).
    /// </summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    public static List<ADMonitoring.Core.AgentCertificate> LogonCertificates()
    {
        using var s = new X509Store(StoreName.My, StoreLocation.LocalMachine); s.Open(OpenFlags.ReadOnly);
        var list = new List<ADMonitoring.Core.AgentCertificate>();
        foreach (var c in s.Certificates.Where(c => c.HasPrivateKey && c.NotAfter > DateTime.Now))
        {
            var eku = c.Extensions.OfType<X509EnhancedKeyUsageExtension>().SelectMany(e => e.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>()).Select(o => o.Value).ToHashSet();
            if (!eku.Contains("1.3.6.1.5.5.7.3.2") && !eku.Contains("1.3.6.1.4.1.311.20.2.2")) continue;
            bool readable; string store = "";
            try
            {
                using var k = c.GetRSAPrivateKey();
                store = (k as System.Security.Cryptography.RSACng)?.Key.Provider?.Provider ?? "";
                readable = k is not null && k.SignData([1], System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1).Length > 0;
            }
            catch (System.Security.Cryptography.CryptographicException) { readable = false; }
            list.Add(new(c.Subject, c.Thumbprint, c.Issuer, c.NotAfter.ToUniversalTime(), readable, store));
        }
        return list;
    }
}
