using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

public sealed record DirectoryDomainInput(string Name, string Server, string Transport, string Auth, string? CertificateSubject, string? User, string? Password);
public sealed record DirectoryInput(bool Enabled, int IntervalMinutes, string? Agent, DirectoryDomainInput[] Domains);

/// <summary>
/// Synchronizacja katalogu ustawiana w panelu. Zapis tylko dla grupy administratorów z AD.
/// Hasło nigdy nie wraca do przeglądarki i nie leży w bazie jawnie: panel szyfruje je kluczem publicznym certyfikatu agenta.
/// </summary>
public static partial class DirectoryConfigApi
{
    public const string Key = "directory";
    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")] private static partial Regex HostName();

    public static void MapDirectoryConfig(this RouteGroupBuilder g)
    {
        g.MapGet("/directory", async (IPanelStore store, CancellationToken ct) =>
        {
            var cfg = await Load(store, ct); var agents = await store.AgentsAsync(ct);
            var thumbs = agents.Where(a => a.Certificate is not null).ToDictionary(a => a.Agent, a => Cert(a.Certificate!).Thumbprint, StringComparer.OrdinalIgnoreCase);
            return Results.Ok(new
            {
                Configured = cfg is not null,
                Config = cfg is null ? null : new
                {
                    cfg.Enabled, cfg.IntervalMinutes, cfg.Agent,
                    Domains = cfg.Domains.Select(d => new
                    {
                        d.Name, d.Server, d.Transport, d.Auth, d.CertificateSubject, d.User, HasPassword = d.PasswordCipher is not null,
                        // certyfikat agenta się zmienił: agent nie odszyfruje hasła
                        PasswordStale = d.PasswordCipher is not null && !thumbs.Values.Contains(d.PasswordThumbprint ?? "", StringComparer.OrdinalIgnoreCase),
                    }),
                },
                Agents = agents.Select(a => new { a.Agent, HasCertificate = a.Certificate is not null, Certificates = a.Certificates is null ? [] : JsonSerializer.Deserialize<AgentCertificate[]>(a.Certificates, Json.Options) ?? [] }),
                Status = await store.DomainsAsync(ct),
            });
        });

        g.MapPut("/directory", async (DirectoryInput x, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var me = http.Access();
            if (!me.IsRootAdmin) return http.Error(403, new("Synchronizację katalogu zmienia tylko grupa administratorów z AD.", "Only the AD administrators group can change directory synchronization."));
            if (x.IntervalMinutes is < 5 or > 1440) return http.Error(400, new("Co ile minut: od 5 do 1440.", "Interval: 5 to 1440 minutes."));
            if (x.Domains.Length > 100 || x.Domains.Select(d => d.Name.ToLowerInvariant()).Distinct().Count() != x.Domains.Length) return http.Error(400, new("Każda domena może wystąpić raz.", "Each domain may appear once."));
            var old = (await Load(store, ct))?.Domains.ToDictionary(d => d.Name, StringComparer.OrdinalIgnoreCase) ?? [];
            var agents = await store.AgentsAsync(ct);
            var list = new List<DirectoryDomain>();
            foreach (var d in x.Domains)
            {
                var bad = Check(d, old.GetValueOrDefault(d.Name)); if (bad is { } b) return http.Error(400, b);
                var dom = new DirectoryDomain { Name = d.Name.Trim().ToLowerInvariant(), Server = d.Server.Trim(), Transport = d.Transport, Auth = d.Auth, CertificateSubject = d.Auth == AuthModes.Certificate ? d.CertificateSubject!.Trim() : null, User = d.Auth == AuthModes.Password ? d.User!.Trim() : null };
                if (d.Auth == AuthModes.Password)
                {
                    if (!string.IsNullOrEmpty(d.Password))
                    {
                        var target = agents.Where(a => a.Certificate is not null && (string.IsNullOrEmpty(x.Agent) || string.Equals(a.Agent, x.Agent, StringComparison.OrdinalIgnoreCase))).ToList();
                        if (target.Count != 1) return http.Error(400, new("Do hasła wskaż jednego agenta, który się już zgłosił: hasło szyfruje się jego certyfikatem.", "For a password choose one agent that has already reported: the password is encrypted with its certificate."));
                        using var cert = Cert(target[0].Certificate!); using var rsa = cert.GetRSAPublicKey() ?? throw new InvalidOperationException("certyfikat agenta bez klucza RSA");
                        dom = dom with { PasswordCipher = Convert.ToBase64String(rsa.Encrypt(Encoding.UTF8.GetBytes(d.Password), RSAEncryptionPadding.OaepSHA256)), PasswordThumbprint = cert.Thumbprint };
                    }
                    else if (old.GetValueOrDefault(d.Name) is { PasswordCipher: not null } o && string.Equals(o.User, dom.User, StringComparison.OrdinalIgnoreCase)
                        // inny kontroler albo słabszy transport: zapisane hasło poszłoby gdzie indziej, więc trzeba je podać jeszcze raz
                        && string.Equals(o.Server, dom.Server, StringComparison.OrdinalIgnoreCase) && o.Transport == dom.Transport) dom = dom with { PasswordCipher = o.PasswordCipher, PasswordThumbprint = o.PasswordThumbprint };
                    else return http.Error(400, new($"{d.Name}: podaj hasło (także po zmianie konta, kontrolera lub transportu).", $"{d.Name}: enter the password (also after changing the account, controller or transport)."));
                }
                list.Add(dom);
            }
            var cfg = new DirectoryConfig { Enabled = x.Enabled, IntervalMinutes = x.IntervalMinutes, Agent = string.IsNullOrWhiteSpace(x.Agent) ? null : x.Agent.Trim(), Domains = [.. list] };
            await store.SetSettingAsync(new(Key, JsonSerializer.Serialize(cfg, Json.Options), me.Name, DateTime.UtcNow), ct);
            var changedPw = x.Domains.Where(d => !string.IsNullOrEmpty(d.Password)).Select(d => d.Name).ToList();
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), "directory_config", $"{(cfg.Enabled ? "włączona" : "WYŁĄCZONA")}, co {cfg.IntervalMinutes} min; " + string.Join("; ", list.Select(d => $"{d.Name}: {d.Server}, {d.Transport}, {d.Auth}{(d.User is null ? "" : " " + d.User)}")) + (changedPw.Count > 0 ? $"; nowe hasło: {string.Join(", ", changedPw)}" : ""), ct);
            return Results.NoContent();
        });
    }

    private static Txt? Check(DirectoryDomainInput d, DirectoryDomain? old)
    {
        if (!HostName().IsMatch(d.Name ?? "") || !d.Name!.Contains('.')) return new("Nazwa domeny musi być pełną nazwą DNS.", "The domain name must be a full DNS name.");
        if (!HostName().IsMatch(d.Server ?? "")) return new($"{d.Name}: niepoprawna nazwa kontrolera.", $"{d.Name}: invalid domain controller name.");
        if (!Transports.All.Contains(d.Transport) || !AuthModes.All.Contains(d.Auth)) return new($"{d.Name}: nieznany transport lub sposób logowania.", $"{d.Name}: unknown transport or sign-in method.");
        if (d.Auth == AuthModes.Certificate && d.Transport == Transports.Ldap) return new($"{d.Name}: logowanie certyfikatem wymaga LDAPS albo StartTLS.", $"{d.Name}: certificate sign-in requires LDAPS or StartTLS.");
        if (d.Auth == AuthModes.Certificate && (d.CertificateSubject is null || !d.CertificateSubject.Trim().StartsWith("CN=", StringComparison.OrdinalIgnoreCase))) return new($"{d.Name}: podaj temat certyfikatu, np. CN=ADMonitoring-Sync.", $"{d.Name}: enter the certificate subject, e.g. CN=ADMonitoring-Sync.");
        if (d.Auth == AuthModes.Password && (string.IsNullOrWhiteSpace(d.User) || d.User.Length > 256)) return new($"{d.Name}: podaj konto jako DOMENA\\login albo login@domena.", $"{d.Name}: enter the account as DOMAIN\\user or user@domain.");
        if (d.Password is { Length: > 256 }) return new("Hasło jest za długie.", "The password is too long.");
        return null;
    }

    public static async Task<DirectoryConfig?> Load(IPanelStore store, CancellationToken ct) =>
        (await store.SettingsAsync(ct)).FirstOrDefault(s => s.Key == Key) is { } s ? JsonSerializer.Deserialize<DirectoryConfig>(s.Value, Json.Options) : null;

    private static X509Certificate2 Cert(string b64) => X509CertificateLoader.LoadCertificate(Convert.FromBase64String(b64));
}
