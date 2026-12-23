using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using ADMonitoring.Core;
using Microsoft.Extensions.Options;

namespace ADMonitoring.Agent;

public sealed class DirectoryOptions
{
    public bool Enabled { get; set; } = true;
    public int IntervalMinutes { get; set; } = 60;
    /// <summary>Subject certyfikatu konta synchronizacji w LocalMachine\My.</summary>
    public string CertificateSubject { get; set; } = "CN=ADMonitoring-Sync";
    public DomainOptions[] Domains { get; set; } = [];
}
public sealed class DomainOptions { public string Name { get; set; } = ""; public string Server { get; set; } = ""; public string Transport { get; set; } = Transports.StartTls; }

/// <summary>
/// Czyta katalog każdej domeny jako zwykłe konto tylko do odczytu. Konfiguracja przychodzi z panelu (przez usługę odbioru),
/// a gdy panel jej nie ma, z appsettings. Transport: LDAPS, StartTLS albo LDAP z podpisem i szyfrowaniem.
/// Logowanie: certyfikat (EXTERNAL), login i hasło (Negotiate) albo konto usługi agenta (Kerberos).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DirectorySync(HttpClient http, IOptions<AgentOptions> o, ILogger<DirectorySync> log) : BackgroundService
{
    private const int PageSize = 500, ChunkSize = 1000;
    private static readonly string[] Attributes = ["objectGUID", "objectSid", "objectClass", "sAMAccountName", "name", "displayName", "userPrincipalName", "userAccountControl", "adminCount", "whenCreated", "whenChanged",
        "pwdLastSet", "lastLogonTimestamp", "accountExpires", "primaryGroupID", "member", "servicePrincipalName", "description", "mail", "department", "title", "manager", "operatingSystem", "operatingSystemVersion", "dNSHostName",
        "groupType", "gPLink", "gPOptions", "versionNumber", "flags", "gPCFileSysPath", "sIDHistory", "msDS-AllowedToDelegateTo", "msDS-SupportedEncryptionTypes", "lockoutTime", "managedBy"];
    // atrybuty przekazywane wprost do pola data
    private static readonly string[] Extra = ["displayName", "description", "mail", "department", "title", "manager", "operatingSystem", "operatingSystemVersion", "dNSHostName", "groupType", "gPLink", "gPOptions", "versionNumber", "flags", "gPCFileSysPath", "msDS-SupportedEncryptionTypes", "managedBy"];
    private const string Filter = "(|(objectCategory=person)(objectCategory=computer)(objectCategory=group)(objectClass=msDS-GroupManagedServiceAccount)(objectClass=groupPolicyContainer)(objectClass=organizationalUnit)(objectClass=domainDNS))";

    private string? _state;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            var d = await Config(ct); var failed = false; var me = Net.MachineName();
            var on = d.Enabled && d.Domains.Length > 0 && (string.IsNullOrEmpty(d.Agent) || string.Equals(d.Agent, me, StringComparison.OrdinalIgnoreCase));
            var state = on ? "on" : "off";
            if (state != _state) { _state = state; log.LogInformation(on ? "Synchronizacja katalogu: {Count} domen co {Minutes} min." : "Synchronizacja katalogu wyłączona.", d.Domains.Length, d.IntervalMinutes); }
            if (on)
                foreach (var dom in d.Domains)
                {
                    try { var (n, ms) = await Task.Run(() => Sync(dom, d, ct), ct); log.LogInformation("Katalog {Domain}: {Count} obiektów w {Ms} ms.", dom.Name, n, ms); }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
                    catch (Exception ex) { failed = true; log.LogWarning("Katalog {Domain} ({Server}, {Transport}, {Auth}): {Error}", dom.Name, dom.Server, dom.Transport, dom.Auth, ex.GetBaseException().Message); }
                }
            // wyłączona: co 5 min sprawdzamy, czy panel jej nie włączył
            var wait = !on ? 5 : failed ? Math.Min(5, d.IntervalMinutes) : d.IntervalMinutes;
            try { await Task.Delay(TimeSpan.FromMinutes(wait), ct); } catch (OperationCanceledException) { return; }
        }
    }

    /// <summary>Konfiguracja z panelu; bez niej (albo bez łączności) ta z appsettings.</summary>
    private async Task<DirectoryConfig> Config(CancellationToken ct)
    {
        try
        {
            using var r = await http.PostAsJsonAsync(new Uri(o.Value.ServerUrl, "api/ingest/config"), new AgentConfigRequest(Net.MachineName()), Json.Options, ct);
            r.EnsureSuccessStatusCode();
            if (r.StatusCode == HttpStatusCode.OK && await r.Content.ReadFromJsonAsync<DirectoryConfig>(Json.Options, ct) is { } c) return c;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogWarning("Brak konfiguracji katalogu z serwera ({Error}), używam lokalnej.", ex.GetBaseException().Message); }
        var l = o.Value.Directory;
        return new() { Enabled = l.Enabled, IntervalMinutes = l.IntervalMinutes, Domains = [.. l.Domains.Select(x => new DirectoryDomain { Name = x.Name, Server = x.Server, Transport = x.Transport, Auth = AuthModes.Certificate, CertificateSubject = l.CertificateSubject })] };
    }

    private static X509Certificate2 Certificate(string subject)
    {
        using var s = new X509Store(StoreName.My, StoreLocation.LocalMachine); s.Open(OpenFlags.ReadOnly);
        return s.Certificates.Where(c => c.HasPrivateKey && string.Equals(c.Subject, subject, StringComparison.OrdinalIgnoreCase) && c.NotAfter > DateTime.Now).MaxBy(c => c.NotAfter)
            ?? throw new InvalidOperationException($"brak ważnego certyfikatu {subject}");
    }

    internal static LdapConnection Connect(DirectoryDomain d)
    {
        var ldaps = d.Transport == Transports.Ldaps;
        var c = new LdapConnection(new LdapDirectoryIdentifier(d.Server, ldaps ? 636 : 389)) { AutoBind = false, Timeout = TimeSpan.FromSeconds(60) };
        c.SessionOptions.ProtocolVersion = 3; c.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        if (d.Auth == AuthModes.Certificate)
        {
            if (d.Transport == Transports.Ldap) throw new InvalidOperationException("logowanie certyfikatem wymaga LDAPS albo StartTLS");
            var cert = Certificate(d.CertificateSubject ?? "CN=ADMonitoring-Sync");
            c.AuthType = AuthType.External; c.SessionOptions.QueryClientCertificate = (_, _) => cert;     // przed TLS
        }
        else
        {
            c.AuthType = AuthType.Negotiate;
            if (d.Auth == AuthModes.Password) c.Credential = Credential(d);
        }
        if (ldaps) c.SessionOptions.SecureSocketLayer = true;
        else if (d.Transport == Transports.StartTls) c.SessionOptions.StartTransportLayerSecurity(null);
        else { c.SessionOptions.Signing = true; c.SessionOptions.Sealing = true; }
        // przy LDAPS kontroler uwierzytelnia certyfikatem już w TLS; jawny bind EXTERNAL odrzuca („authentication method is not supported”)
        if (!(ldaps && d.Auth == AuthModes.Certificate)) c.Bind();
        // kim jesteśmy naprawdę: bez tego nieudane uwierzytelnienie mogłoby skończyć się cichym odczytem anonimowym
        var who = Encoding.UTF8.GetString(((ExtendedResponse)c.SendRequest(new ExtendedRequest("1.3.6.1.4.1.4203.1.11.3"))).ResponseValue ?? []);
        if (who.Length == 0) { c.Dispose(); throw new InvalidOperationException("kontroler przyjął połączenie anonimowo, uwierzytelnienie nie zadziałało"); }
        return c;
    }

    private static NetworkCredential Credential(DirectoryDomain d)
    {
        if (string.IsNullOrEmpty(d.User) || string.IsNullOrEmpty(d.PasswordCipher)) throw new InvalidOperationException("brak konta lub hasła w konfiguracji");
        using var s = new X509Store(StoreName.My, StoreLocation.LocalMachine); s.Open(OpenFlags.ReadOnly);
        var cert = s.Certificates.FirstOrDefault(c => string.Equals(c.Thumbprint, d.PasswordThumbprint, StringComparison.OrdinalIgnoreCase) && c.HasPrivateKey)
            ?? throw new InvalidOperationException($"hasło zaszyfrowano certyfikatem {d.PasswordThumbprint}, którego tu nie ma; wpisz hasło ponownie w panelu");
        using var key = cert.GetRSAPrivateKey()!;
        var pw = System.Text.Encoding.UTF8.GetString(key.Decrypt(Convert.FromBase64String(d.PasswordCipher), System.Security.Cryptography.RSAEncryptionPadding.OaepSHA256));
        // DOMENA\login: domenę podajemy nazwą DNS, bo nazwy NetBIOS obcego lasu (bez zaufania) agent nie rozwiąże
        return d.User.Split('\\') is [_, var u] ? new NetworkCredential(u, pw, d.Name) : new NetworkCredential(d.User, pw);
    }

    private async Task<(int, long)> Sync(DirectoryDomain dom, DirectoryConfig d, CancellationToken ct)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew(); var agent = Net.MachineName(); var snap = Guid.NewGuid().ToString("N");
        using var c = Connect(dom);
        var root = ((SearchResponse)c.SendRequest(new SearchRequest("", "(objectClass=*)", SearchScope.Base, "defaultNamingContext", "configurationNamingContext", "rootDomainNamingContext"))).Entries[0];
        var nc = Str(root, "defaultNamingContext")!;
        var head = ((SearchResponse)c.SendRequest(new SearchRequest(nc, "(objectClass=*)", SearchScope.Base, "objectSid", "maxPwdAge", "minPwdLength", "pwdHistoryLength", "lockoutThreshold", "lockoutDuration", "pwdProperties", "ms-DS-MachineAccountQuota", "msDS-Behavior-Version"))).Entries[0];
        var sid = Sid(head, "objectSid")!;
        var xref = ((SearchResponse)c.SendRequest(new SearchRequest("CN=Partitions," + Str(root, "configurationNamingContext"), $"(nCName={Escape(nc)})", SearchScope.OneLevel, "nETBIOSName"))).Entries;
        var netbios = xref.Count > 0 ? Str(xref[0], "nETBIOSName") ?? dom.Name : dom.Name;

        var req = new SearchRequest(nc, Filter, SearchScope.Subtree, Attributes); var page = new PageResultRequestControl(PageSize); req.Controls.Add(page);
        var buffer = new List<DirectoryObject>(); var count = 0;
        do
        {
            ct.ThrowIfCancellationRequested();
            var r = (SearchResponse)c.SendRequest(req);
            foreach (SearchResultEntry e in r.Entries) if (Map(c, e, sid) is { } x) { buffer.Add(x); count++; }
            page.Cookie = r.Controls.OfType<PageResultResponseControl>().Single().Cookie;
            if (buffer.Count >= ChunkSize || page.Cookie.Length == 0) { await Post("api/ingest/directory", new DirectoryChunk(agent, dom.Name, snap, buffer), ct); buffer.Clear(); }
        } while (page.Cookie.Length > 0);

        // szablony i urzędy certyfikacji są wspólne dla lasu; oddaje je jedna z jego domen
        if (PkiOwner(c, root, d) is { } owner && string.Equals(owner, dom.Name, StringComparison.OrdinalIgnoreCase))
        {
            buffer.AddRange(Pki(c, "CN=Public Key Services,CN=Services," + Str(root, "configurationNamingContext"))); count += buffer.Count;
            if (buffer.Count > 0) await Post("api/ingest/directory", new DirectoryChunk(agent, dom.Name, snap, buffer), ct);
        }

        var data = new Dictionary<string, string>();
        foreach (var a in new[] { "maxPwdAge", "minPwdLength", "pwdHistoryLength", "lockoutThreshold", "lockoutDuration", "pwdProperties", "ms-DS-MachineAccountQuota", "msDS-Behavior-Version" }) if (Str(head, a) is { } v) data[a] = v;
        await Post("api/ingest/directory/complete", new DirectoryComplete(agent, dom.Name, snap, netbios, sid, count, data), ct);
        return (count, sw.ElapsedMilliseconds);
    }

    /// <summary>Domena główna lasu, a gdy jej nie synchronizujemy, pierwsza z synchronizowanych domen tego lasu.</summary>
    private static string? PkiOwner(LdapConnection c, SearchResultEntry root, DirectoryConfig d)
    {
        var forest = ((SearchResponse)c.SendRequest(new SearchRequest("CN=Partitions," + Str(root, "configurationNamingContext"), "(&(objectClass=crossRef)(nETBIOSName=*))", SearchScope.OneLevel, "nCName", "dnsRoot"))).Entries.Cast<SearchResultEntry>()
            .Select(e => (Nc: Str(e, "nCName"), Dns: Str(e, "dnsRoot") ?? "")).ToList();
        var mine = d.Domains.Select(x => x.Name).Where(n => forest.Any(f => string.Equals(f.Dns, n, StringComparison.OrdinalIgnoreCase))).ToList();
        var top = forest.FirstOrDefault(f => string.Equals(f.Nc, Str(root, "rootDomainNamingContext"), StringComparison.OrdinalIgnoreCase)).Dns;
        return mine.FirstOrDefault(n => string.Equals(n, top, StringComparison.OrdinalIgnoreCase)) ?? mine.Order(StringComparer.OrdinalIgnoreCase).FirstOrDefault();
    }

    private static readonly string[] PkiAttributes = ["objectGUID", "objectClass", "cn", "displayName", "whenCreated", "whenChanged", "nTSecurityDescriptor", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-RA-Signature", "msPKI-Template-Schema-Version",
        "msPKI-Minimal-Key-Size", "msPKI-Cert-Template-OID", "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy", "msPKI-Certificate-Policy", "dNSHostName", "certificateTemplates", "cACertificate", "msDS-OIDToGroupLink"];

    /// <summary>Szablony certyfikatów, urzędy, NTAuth i kontenery PKI razem z listą uprawnień. Czyta je każde konto domeny.</summary>
    private static List<DirectoryObject> Pki(LdapConnection c, string pks)
    {
        var all = new List<DirectoryObject>();
        const string filter = "(|(objectClass=pKICertificateTemplate)(objectClass=pKIEnrollmentService)(&(objectClass=msPKI-Enterprise-Oid)(msDS-OIDToGroupLink=*))(cn=NTAuthCertificates)(cn=Public Key Services)(cn=Certificate Templates)(cn=Enrollment Services)(cn=Certification Authorities)(cn=OID))";
        var req = new SearchRequest(pks, filter, SearchScope.Subtree, PkiAttributes); var page = new PageResultRequestControl(200); req.Controls.Add(page);
        // bez SACL: jego odczyt wymaga uprawnień administratora, a z nim w zapytaniu AD nie oddałby deskryptora wcale
        req.Controls.Add(new SecurityDescriptorFlagControl(System.DirectoryServices.Protocols.SecurityMasks.Owner | System.DirectoryServices.Protocols.SecurityMasks.Dacl));
        do
        {
            SearchResponse r;
            try { r = (SearchResponse)c.SendRequest(req); }
            catch (DirectoryOperationException ex) when (ex.Response?.ResultCode == ResultCode.NoSuchObject) { return all; }
            foreach (SearchResultEntry e in r.Entries)
            {
                if (e.Attributes["objectGUID"] is null) continue;
                var cls = e.Attributes["objectClass"]?.GetValues(typeof(string)).Cast<string>().ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
                var type = cls.Contains("pKICertificateTemplate") ? DirectoryTypes.CertTemplate : cls.Contains("pKIEnrollmentService") ? DirectoryTypes.CertAuthority : DirectoryTypes.Pki;
                var data = new Dictionary<string, string>();
                foreach (var a in PkiAttributes[7..]) if (a != "cACertificate" && e.Attributes[a] is { Count: > 0 } m) data[a] = string.Join('\n', m.GetValues(typeof(string)).Cast<string>());
                if (Str(e, "displayName") is { } dn) data["displayName"] = dn;
                if (e.Attributes["cACertificate"] is { Count: > 0 } ca) data["cACertificate"] = string.Join('\n', ca.GetValues(typeof(byte[])).Cast<byte[]>().Select(CaLine).OfType<string>());
                if (e.Attributes["nTSecurityDescriptor"] is { Count: > 0 } sd) Security(data, new RawSecurityDescriptor((byte[])sd.GetValues(typeof(byte[]))[0], 0));
                all.Add(new() { Guid = new Guid((byte[])e.Attributes["objectGUID"]!.GetValues(typeof(byte[]))[0]).ToString("B"), Type = type, Name = Str(e, "cn") ?? e.DistinguishedName, Dn = e.DistinguishedName, CreatedAt = Generalized(e, "whenCreated"), ChangedAt = Generalized(e, "whenChanged"), Data = data });
            }
            page.Cookie = r.Controls.OfType<PageResultResponseControl>().Single().Cookie;
        } while (page.Cookie.Length > 0);
        return all;
    }

    /// <summary>„odcisk|ważny do|nazwa”; NTAuth po usunięciu wszystkich urzędów trzyma jeden pusty bajt.</summary>
    private static string? CaLine(byte[] b)
    {
        try { using var x = X509CertificateLoader.LoadCertificate(b); return $"{x.Thumbprint}|{x.NotAfter.ToUniversalTime():yyyy-MM-dd}|{x.Subject}"; } catch (System.Security.Cryptography.CryptographicException) { return null; }
    }

    /// <summary>Wpisy „A|maska|guid|sid” z pełnymi SID-ami. SDDL skraca grupy domenowe do „DA”, a wtedy nie wiadomo, której domeny dotyczą.</summary>
    private static void Security(Dictionary<string, string> data, RawSecurityDescriptor sd)
    {
        if (sd.Owner is { } o) data["owner"] = o.Value;
        data["acl"] = string.Join('\n', (sd.DiscretionaryAcl ?? new RawAcl(4, 0)).Cast<GenericAce>().OfType<QualifiedAce>()
            .Where(a => a.AceQualifier is AceQualifier.AccessAllowed or AceQualifier.AccessDenied && (a.AceFlags & AceFlags.InheritOnly) == 0)
            .Select(a => $"{(a.AceQualifier == AceQualifier.AccessAllowed ? "A" : "D")}|{(uint)a.AccessMask:x}|{(a is ObjectAce x && (x.ObjectAceFlags & ObjectAceFlags.ObjectAceTypePresent) != 0 ? x.ObjectAceType.ToString() : "")}|{a.SecurityIdentifier.Value}").Distinct());
    }

    private async Task Post<T>(string path, T body, CancellationToken ct)
    {
        using var content = new ByteArrayContent(Json.Pack(body)); content.Headers.ContentType = new MediaTypeHeaderValue("application/json"); content.Headers.ContentEncoding.Add("gzip");
        using var r = await http.PostAsync(new Uri(o.Value.ServerUrl, path), content, ct);
        if (r.StatusCode == HttpStatusCode.Conflict) throw new InvalidOperationException("serwer odrzucił niepełną migawkę");
        r.EnsureSuccessStatusCode();
    }

    private static DirectoryObject? Map(LdapConnection c, SearchResultEntry e, string domainSid)
    {
        var cls = e.Attributes["objectClass"]?.GetValues(typeof(string)).Cast<string>().Select(x => x.ToLowerInvariant()).ToHashSet() ?? [];
        var type = cls.Contains("msds-groupmanagedserviceaccount") ? DirectoryTypes.ServiceAccount : cls.Contains("computer") ? DirectoryTypes.Computer : cls.Contains("user") ? DirectoryTypes.User
            : cls.Contains("group") ? DirectoryTypes.Group : cls.Contains("grouppolicycontainer") ? DirectoryTypes.Gpo : cls.Contains("organizationalunit") ? DirectoryTypes.Ou : cls.Contains("domaindns") ? DirectoryTypes.Domain : null;
        if (type is null || e.Attributes["objectGUID"] is null) return null;
        int? uac = int.TryParse(Str(e, "userAccountControl"), out var u) ? u : null;
        var data = new Dictionary<string, string>();
        foreach (var a in Extra) if (Str(e, a) is { } v) data[a] = v;
        foreach (var a in new[] { "servicePrincipalName", "msDS-AllowedToDelegateTo" }) if (e.Attributes[a] is { Count: > 0 } m) data[a] = string.Join('\n', m.GetValues(typeof(string)).Cast<string>());
        if (e.Attributes["sIDHistory"] is { Count: > 0 } h) data["sIDHistory"] = string.Join('\n', h.GetValues(typeof(byte[])).Cast<byte[]>().Select(b => new SecurityIdentifier(b, 0).Value));
        return new()
        {
            Guid = new Guid((byte[])e.Attributes["objectGUID"]!.GetValues(typeof(byte[]))[0]).ToString("B"), Type = type, Sid = Sid(e, "objectSid"), SamName = Str(e, "sAMAccountName"),
            Name = (type == DirectoryTypes.Gpo ? Str(e, "displayName") : null) ?? Str(e, "name") ?? e.DistinguishedName, Upn = Str(e, "userPrincipalName"), Dn = e.DistinguishedName,
            Enabled = uac is null ? null : (uac & 2) == 0, Uac = uac, AdminCount = Str(e, "adminCount") == "1", CreatedAt = Generalized(e, "whenCreated"), ChangedAt = Generalized(e, "whenChanged"),
            PasswordSetAt = FileTime(e, "pwdLastSet"), LastLogonAt = FileTime(e, "lastLogonTimestamp"), ExpiresAt = FileTime(e, "accountExpires"),
            PrimaryGroupSid = Str(e, "primaryGroupID") is { } g ? $"{domainSid}-{g}" : null, Data = data, Members = type == DirectoryTypes.Group ? Members(c, e) : null,
        };
    }

    /// <summary>AD oddaje najwyżej 1500 członków naraz; większe grupy trzeba doczytać zakresami (member;range=...).</summary>
    private static List<string> Members(LdapConnection c, SearchResultEntry e)
    {
        var all = new List<string>(); var cur = e;
        while (true)
        {
            var name = cur.Attributes.AttributeNames.Cast<string>().FirstOrDefault(a => a.StartsWith("member;range=", StringComparison.OrdinalIgnoreCase)) ?? "member";
            if (cur.Attributes[name] is { } m) all.AddRange(m.GetValues(typeof(string)).Cast<string>());
            if (!name.Contains(';') || name.EndsWith('*')) return all;
            cur = ((SearchResponse)c.SendRequest(new SearchRequest(e.DistinguishedName, "(objectClass=*)", SearchScope.Base, $"member;range={all.Count}-*"))).Entries[0];
        }
    }

    private static string? Str(SearchResultEntry e, string a) => e.Attributes[a] is { Count: > 0 } x ? (string)x.GetValues(typeof(string))[0] : null;
    private static string? Sid(SearchResultEntry e, string a) => e.Attributes[a] is { Count: > 0 } x ? new SecurityIdentifier((byte[])x.GetValues(typeof(byte[]))[0], 0).Value : null;
    private static DateTime? Generalized(SearchResultEntry e, string a) => Str(e, a) is { } s ? DateTime.ParseExact(s, "yyyyMMddHHmmss.f'Z'", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal) : null;
    private static DateTime? FileTime(SearchResultEntry e, string a) => long.TryParse(Str(e, a), out var t) && t > 0 && t < DateTime.MaxValue.ToFileTimeUtc() ? DateTime.FromFileTimeUtc(t) : null;
    private static string Escape(string v) => v.Replace("\\", "\\5c").Replace("*", "\\2a").Replace("(", "\\28").Replace(")", "\\29");
}
