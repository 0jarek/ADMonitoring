using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using ADMonitoring.Core;
using ADMonitoring.Storage;

namespace ADMonitoring.Server;

/// <summary>
/// Kopia eventu bez danych, które wskazują organizację: SID-ów domen, kont, nazw domen i komputerów, adresów IP, nazw w DN
/// i wartości atrybutów osobowych. Zamienniki to HMAC z kluczem tej instalacji: to samo konto ma ten sam zamiennik w każdym
/// evencie, ale bez klucza nie da się ich odwrócić ani zgadnąć. Nazwy wbudowane (SYSTEM, Domain Admins...) i numery RID zostają,
/// bo nic nie zdradzają, a są potrzebne do analizy. Adresy IP są zamieniane z zachowaniem wspólnych prefiksów (Crypto-PAn).
/// </summary>
public sealed partial class Anonymizer
{
    public const string KeySetting = "anon_key";
    private readonly byte[] _key;
    private readonly Dictionary<string, string> _netbiosLabel = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _domains = new(StringComparer.OrdinalIgnoreCase);

    public Anonymizer(byte[] key, IEnumerable<DomainRow> domains)
    {
        _key = key;
        foreach (var d in domains)
        {
            if (d.Domain.Contains('.')) _domains.Add(d.Domain.TrimEnd('.'));
            if (d.Netbios.Length > 0 && d.Domain.Length > 0) _netbiosLabel[d.Netbios] = d.Domain.Split('.')[0];
        }
    }

    /// <summary>Klucz tej instalacji; powstaje przy pierwszym użyciu i nie opuszcza serwera.</summary>
    public static async Task<Anonymizer> CreateAsync(IPanelStore store, CancellationToken ct)
    {
        string? Key(IReadOnlyList<Setting> s) => s.FirstOrDefault(x => x.Key == KeySetting)?.Value;
        var k = Key(await store.SettingsAsync(ct));
        if (k is null)
        {
            await store.SetSettingAsync(new(KeySetting, Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)), "system", DateTime.UtcNow), ct);
            k = Key(await store.SettingsAsync(ct))!;
        }
        return new(Convert.FromBase64String(k), await store.DomainsAsync(ct));
    }

    public (string Xml, string? Message) Anonymize(string xml, string? message)
    {
        var p = new Pass(this);
        XDocument? doc = null;
        try { doc = XDocument.Parse(xml, LoadOptions.PreserveWhitespace); } catch (System.Xml.XmlException) { }
        if (doc is null) return ("", null);   // bez pól nie wiadomo, co jest daną osobową
        p.Collect(doc);
        // pola techniczne (OID, GUID, wersje) wyglądają czasem jak adres IP, a nic nie zdradzają
        foreach (var t in doc.DescendantNodes().OfType<XText>().Where(t => t.Parent?.Attribute("Name")?.Value is not { } n || !Technical().IsMatch(n))) t.Value = p.Whole(t.Value) ?? p.Text(t.Value);
        foreach (var a in doc.Descendants().Attributes().Where(a => !a.IsNamespaceDeclaration && a.Name.LocalName is not ("Name" or "Guid" or "SystemTime"))) a.Value = p.Text(a.Value);
        return (doc.ToString(SaveOptions.DisableFormatting), message is null ? null : p.Text(p.Values(message)));
    }

    private string Hash(string v) => Convert.ToHexStringLower(HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(v.ToLowerInvariant())))[..8];
    /// <summary>Zamiennik w wielkości liter oryginału (ALFA -> DOM-1A2B3C4D), żeby nazwy NetBIOS i realmy dalej tak wyglądały.</summary>
    private static string Case(string token, string like) => like.Any(char.IsLetter) && like == like.ToUpperInvariant() ? token.ToUpperInvariant() : token;
    private string Token(string kind, string v) => Case($"{kind}-{Hash(v)}", v);
    private string DomainLabel(string label) => Token("dom", _netbiosLabel.GetValueOrDefault(label, label));

    // Nazwy, które nic nie mówią o organizacji, a pomagają czytać event
    private static readonly HashSet<string> Keep = new(StringComparer.OrdinalIgnoreCase)
    {
        "-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "NT AUTHORITY", "NT SERVICE", "Builtin", "Window Manager", "Font Driver Host",
        "Administrator", "Administrators", "Guest", "Guests", "krbtgt", "DefaultAccount", "WDAGUtilityAccount", "Users", "Everyone", "Authenticated Users", "localhost",
        "Domain Admins", "Domain Users", "Domain Guests", "Domain Computers", "Domain Controllers", "Enterprise Admins", "Schema Admins", "Group Policy Creator Owners",
        "Account Operators", "Server Operators", "Backup Operators", "Print Operators", "Cert Publishers", "DnsAdmins", "DnsUpdateProxy", "Protected Users", "Key Admins",
        "Enterprise Key Admins", "Read-only Domain Controllers", "Enterprise Read-only Domain Controllers", "Cloneable Domain Controllers", "Remote Desktop Users",
        "Remote Management Users", "Event Log Readers", "Distributed COM Users", "Performance Log Users", "Performance Monitor Users", "Cryptographic Operators",
        "Network Configuration Operators", "Incoming Forest Trust Builders", "Pre-Windows 2000 Compatible Access", "Windows Authorization Access Group",
        "Terminal Server License Servers", "Allowed RODC Password Replication Group", "Denied RODC Password Replication Group", "RAS and IAS Servers",
        "Policies", "System", "Computers", "Configuration", "Schema", "Sites", "Services", "ForeignSecurityPrincipals", "Managed Service Accounts", "Program Data",
        "Microsoft", "AdminSDHolder", "Deleted Objects", "LostAndFound", "Infrastructure", "Machine", "User", "Default-First-Site-Name", "Partitions", "Extended-Rights",
        "Public Key Services", "Certificate Templates", "Enrollment Services", "Certification Authorities", "NTAuthCertificates", "OID", "AIA", "CDP", "KRA",
        "Machine", "DomainController", "WebServer", "SubCA", "CA", "CAExchange", "CrossCA", "EFS", "EFSRecovery", "EnrollmentAgent", "MachineEnrollmentAgent", "KerberosAuthentication", "DomainControllerAuthentication", "DirectoryEmailReplication", "SmartcardLogon", "SmartcardUser", "ClientAuth", "CodeSigning", "Workstation", "OCSPResponseSigning", "RASAndIASServer", "UserSignature", "KeyRecoveryAgent",
    };
    // słowa z zamienników: nie traktujemy ich jak nazw, żeby nie podmieniać zamienników drugi raz
    private static readonly HashSet<string> Prefixes = new(StringComparer.OrdinalIgnoreCase) { "user", "group", "host", "dom", "name", "text", "test", "task", "service" };
    private static bool Skip(string v) => v.Length == 0 || Keep.Contains(v) || Prefixes.Contains(v) || v.StartsWith("%%") || v.StartsWith("S-1-") || v.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
        || v.StartsWith('{') || long.TryParse(v, out _) || WellKnownService().IsMatch(v);

    private static readonly HashSet<string> HostFields = new(StringComparer.OrdinalIgnoreCase)
        { "WorkstationName", "Workstation", "ComputerName", "CallerComputerName", "ClientName", "TargetServerName", "DnsHostName", "ClientMachineName", "MachineName", "Computer" };
    private static readonly HashSet<string> AccountFields = new(StringComparer.OrdinalIgnoreCase) { "SamAccountName", "ServiceName", "TargetName", "AccountName", "CallerUserName" };
    // Atrybuty i pola z danymi osobowymi albo opisowymi: cała wartość dostaje zamiennik
    private static readonly HashSet<string> TextFields = new(StringComparer.OrdinalIgnoreCase)
        { "DisplayName", "HomeDirectory", "HomePath", "ScriptPath", "ProfilePath", "UserWorkstations", "UserParameters", "SidHistory", "TemplateContent", "NewTemplateContent", "OldTemplateContent", "PropertyValue", "PublishURLs", "ExtensionData" };
    // Atrybuty, których wartość jest techniczna i potrzebna do analizy; nazwy, SID-y i DN-y w środku i tak są podmieniane.
    // Każdy inny atrybut (opis, telefon, własne pola firmy) dostaje zamiennik w całości.
    private static readonly HashSet<string> TechnicalAttributes = new(StringComparer.OrdinalIgnoreCase)
    {
        "userAccountControl", "msDS-User-Account-Control-Computed", "groupType", "sAMAccountType", "adminCount", "primaryGroupID", "objectClass", "objectCategory", "objectSid", "objectGUID", "sIDHistory", "instanceType", "systemFlags", "flags", "isDeleted", "isRecycled", "isCriticalSystemObject",
        "nTSecurityDescriptor", "msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-GroupMSAMembership", "member", "memberOf", "msDS-MembersForAzRole", "gPLink", "gPOptions", "versionNumber", "gPCFileSysPath", "gPCFunctionalityVersion", "gPCMachineExtensionNames", "gPCUserExtensionNames",
        "pwdLastSet", "accountExpires", "lockoutTime", "lastLogon", "lastLogonTimestamp", "badPwdCount", "badPasswordTime", "logonCount", "logonHours", "whenCreated", "whenChanged", "uSNCreated", "uSNChanged", "dSCorePropagationData", "codePage", "countryCode",
        "msDS-SupportedEncryptionTypes", "msDS-Behavior-Version", "msDS-ManagedPasswordInterval", "ms-DS-MachineAccountQuota", "minPwdLength", "minPwdAge", "maxPwdAge", "pwdHistoryLength", "pwdProperties", "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow",
        "trustDirection", "trustType", "trustAttributes", "msDS-PasswordSettingsPrecedence", "msDS-MinimumPasswordLength", "msDS-PasswordComplexityEnabled", "msDS-PasswordReversibleEncryptionEnabled", "msDS-LockoutThreshold",
        "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-Private-Key-Flag", "msPKI-RA-Signature", "msPKI-Minimal-Key-Size", "msPKI-Template-Schema-Version", "msPKI-Template-Minor-Revision", "msPKI-Certificate-Application-Policy", "pKIExtendedKeyUsage", "revision",
    };
    private static readonly HashSet<int> GroupEvents = [4727, 4728, 4729, 4730, 4731, 4732, 4733, 4734, 4735, 4737, .. Enumerable.Range(4744, 21), 4799];

    /// <summary>Jeden event: najpierw zbiera nazwy z pól, potem podmienia je w każdym tekście (XML i opis z Windows).</summary>
    private sealed class Pass(Anonymizer o)
    {
        private readonly Dictionary<string, string> _names = new(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _domains = new(o._domains, StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _ips = [];
        private readonly HashSet<string> _netbios = new(o._netbiosLabel.Keys, StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _whole = new(StringComparer.OrdinalIgnoreCase);
        private string _host = "";

        /// <summary>Zamiennik, gdy cały tekst jest ukrywaną wartością.</summary>
        public string? Whole(string s) => _whole.GetValueOrDefault(s.Trim());

        /// <summary>Ukrywane wartości w opisie z Windows, zanim inne reguły pokroją je na kawałki. Krótkie (np. „12”) tylko tam, gdzie są całą wartością pola.</summary>
        public string Values(string s)
        {
            foreach (var (v, t) in _whole.OrderByDescending(x => x.Key.Length))
                s = Regex.Replace(s, v.Length < 4 ? @"(?<=:[\t ]*)" + Regex.Escape(v) + @"(?=\s*$)" : @"(?<![\p{L}\p{N}])" + string.Join(@"\s+", v.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Select(Regex.Escape)) + @"(?![\p{L}\p{N}])", _ => t, RegexOptions.IgnoreCase | RegexOptions.Multiline);
            return s;
        }
        private Regex? _fqdn, _literal;

        public void Collect(XDocument doc)
        {
            var sys = doc.Root?.Elements().FirstOrDefault(e => e.Name.LocalName == "System");
            var id = int.TryParse(sys?.Elements().FirstOrDefault(e => e.Name.LocalName == "EventID")?.Value, out var i) ? i : 0;
            if (sys?.Elements().FirstOrDefault(e => e.Name.LocalName == "Computer")?.Value is { Length: > 0 } c) { _host = c.Split('.')[0]; Host(c); }
            var fields = doc.Descendants().Where(e => e.Name.LocalName == "Data" && e.Attribute("Name") is not null).Select(e => (N: e.Attribute("Name")!.Value, V: e.Value.Trim()))
                .Concat(doc.Descendants().Where(e => e.Parent?.Parent?.Name.LocalName == "UserData" && !e.HasElements).Select(e => (N: e.Name.LocalName, V: e.Value.Trim()))).ToList();
            var attribute = fields.FirstOrDefault(f => f.N == "AttributeLDAPDisplayName").V;
            // najpierw domeny: od nich zależy, czy nazwa NetBIOS to domena, czy komputer (konto lokalne)
            foreach (var (n, v) in fields.Where(f => f.N.EndsWith("DomainName", StringComparison.OrdinalIgnoreCase) || f.N is "Domain" or "DSName"))
                if (!Skip(v)) { if (v.Contains('.')) _domains.Add(v.TrimEnd('.')); else if (v.Equals(_host, StringComparison.OrdinalIgnoreCase)) Host(v); else { _netbios.Add(v); _names.TryAdd(v, Case(o.DomainLabel(v), v)); } }
            foreach (var (n, v) in fields)
            {
                // całe wartości przed innymi regułami: opis „{Zima2026}” albo numer telefonu nie jest wartością techniczną
                if (n == "AttributeValue") { if (v is not ("" or "-") && !TechnicalAttributes.Contains(attribute ?? "") && !Dn().IsMatch(v)) _whole.TryAdd(v, o.Token("text", v)); if (!_whole.ContainsKey(v)) continue; }
                else if (TextFields.Contains(n) && v is not ("" or "-") && !v.StartsWith("%%") && n != "SidHistory") _whole.TryAdd(v, o.Token(n == "DisplayName" ? "name" : "text", v));
                if (Skip(v) || n.EndsWith("DomainName", StringComparison.OrdinalIgnoreCase) || n is "Domain" or "DSName") continue;
                if (n == "AttributeValue") { _names.TryAdd(v, _whole[v]); continue; }
                if (TextFields.Contains(n)) { _names.TryAdd(v, o.Token(n == "DisplayName" ? "name" : "text", v)); continue; }
                if (n is "Requester") { Account(v, "user"); continue; }
                if (n is "Subject" or "SubjectAlternativeName" or "Attributes" or "RequestClientInfo") { Certificate(n, v); continue; }
                if (n is "CertificateTemplate" or "TemplateInternalName" or "KeyContainer") { _names.TryAdd(v, o.Token("name", v)); continue; }
                if (n == "Value" && id == 4891) { _names.TryAdd(v, o.Token("text", v)); _whole.TryAdd(v, o.Token("text", v)); continue; }
                if (n == "UserPrincipalName") { Account(v, "user"); continue; }
                // zadania harmonogramu: ścieżka \Firma\Kopia; wbudowane \Microsoft\... zostają
                if (n == "TaskName") { if (!v.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase)) foreach (var seg in v.Split('\\', StringSplitOptions.RemoveEmptyEntries)) _names.TryAdd(seg, o.Token("task", seg)); continue; }
                if (n == "ServiceName" && id is 4697 or 7045) { _names.TryAdd(v, o.Token("service", v)); continue; }
                if (HostFields.Contains(n)) { Host(v.TrimStart('\\')); continue; }
                if (n.EndsWith("UserName", StringComparison.OrdinalIgnoreCase) || n.EndsWith("AccountName", StringComparison.OrdinalIgnoreCase) || AccountFields.Contains(n))
                    Account(v, GroupEvents.Contains(id) && n == "TargetUserName" ? "group" : "user");
            }
        }

        /// <summary>Nazwy ze środka certyfikatu i wniosku: podmiot, SAN, komputer i konto wnioskodawcy.</summary>
        private void Certificate(string field, string v)
        {
            if (field == "Subject")
            {
                foreach (Match m in SubjectPart().Matches(v)) { var x = m.Groups[2].Value.Trim().Trim('"'); if (x.Contains('@')) Account(x, "user"); else if (x.Contains('.') && !x.Contains(' ') && m.Groups[1].Value is "CN") Host(x); else if (!Skip(x)) _names.TryAdd(x, o.Token("name", x)); }
                return;
            }
            var names = CertNames.Read(new Dictionary<string, string> { [field] = v });
            foreach (var u in names.Upns) Account(u, "user");
            foreach (var d in names.Dns) if (_domains.Contains(d)) { } else if (_netbios.Contains(d)) _names.TryAdd(d, Case(o.DomainLabel(d), d)); else Host(d);
            foreach (var line in v.Split('\n').Select(l => l.Trim()))
            {
                if (line.IndexOfAny([':', '=']) is not (> 0 and var i)) continue; var key = line[..i]; var x = line[(i + 1)..].Trim(); if (x.Length == 0) continue;
                if (key is "ccm" or "rmd" or "cdc" or "Machine") Host(x);
                else if (key is "CertificateTemplate") { if (!Skip(x)) _names.TryAdd(x, o.Token("name", x)); }
                else if (key is "User" || x.Contains('@') && !x.Contains('&')) Account(x, "user");
                else if (field == "SubjectAlternativeName" && Dn().IsMatch(x)) Certificate("Subject", x);
            }
        }

        private void Account(string v, string kind)
        {
            if (v.Contains('/'))   // SPN albo krbtgt/DOMENA: klasa usługi zostaje
            {
                foreach (var part in v.Split('/').Skip(1).Select(x => x.Split(':')[0]).Where(x => !Skip(x)))
                    if (part.Contains('.')) { if (_domains.Contains(part)) continue; Host(part); }
                    else if (_netbios.Contains(part)) _names.TryAdd(part, Case(o.DomainLabel(part), part));
                    else Host(part);
                return;
            }
            if (v.Split('\\') is [var dom, var u] && !Skip(dom)) { _netbios.Add(dom); _names.TryAdd(dom, Case(o.DomainLabel(dom), dom)); v = u; }
            if (v.Split('@') is [var u2, var realm]) { if (realm.Contains('.')) _domains.Add(realm); v = u2; }
            if (Skip(v)) return;
            if (v.EndsWith('$')) { Host(v); return; }
            _names.TryAdd(v, o.Token(kind, v));
        }

        private void Host(string v)
        {
            v = v.TrimEnd('$', '.');
            if (Skip(v) || IPAddress.TryParse(v, out _)) return;
            var dot = v.IndexOf('.');
            if (dot > 0) { _domains.Add(v[(dot + 1)..]); v = v[..dot]; }
            _names.TryAdd(v, o.Token("host", v)); _names.TryAdd(v + "$", o.Token("host", v) + "$");
        }

        public string Text(string s)
        {
            if (s.Length == 0) return s;
            s = DomainSid().Replace(s, m => "S-1-5-21-" + string.Join('-', Enumerable.Range(0, 3).Select(i => BitConverter.ToUInt32(HMACSHA256.HashData(o._key, Encoding.ASCII.GetBytes("sid:" + m.Groups[1].Value)), i * 4) % 4_000_000_000u)));
            s = DcPath().Replace(s, m => string.Join(',', Domain(string.Join('.', m.Value.Split(',').Select(p => p[3..]))).Split('.').Select(l => m.Value[..3] + l)));
            s = RdnValue().Replace(s, m => m.Groups[1].Value + "=" + Rdn(m.Groups[2].Value));
            _fqdn ??= _domains.Count == 0 ? null : new Regex(@"(?<![\w.-])((?:[A-Za-z0-9-]+\.)*)(" + string.Join('|', _domains.OrderByDescending(d => d.Length).Select(Regex.Escape)) + @")(?![\w-])", RegexOptions.IgnoreCase);
            if (_fqdn is not null) s = _fqdn.Replace(s, m => Fqdn(m.Groups[1].Value, m.Groups[2].Value));
            s = Unc().Replace(s, m => o.Token("host", m.Value));
            s = Ipv4().Replace(s, m => Ip(m.Value));
            s = Ipv6().Replace(s, m => Ip(m.Groups[1].Value) + m.Groups[2].Value);
            // DOMENA\konto w dowolnym tekście (np. w treści zadania harmonogramu), także gdy konta nie ma w żadnym polu
            if (_netbios.Count > 0)
                s = new Regex(@"(?<![\w-])(" + string.Join('|', _netbios.Select(Regex.Escape)) + @")\\([^\s\\<>""'&,;]+)", RegexOptions.IgnoreCase)
                    .Replace(s, m => Skip(m.Groups[2].Value) ? m.Value : m.Groups[1].Value + "\\" + (_names.TryGetValue(m.Groups[2].Value, out var t) ? Case(t, m.Groups[2].Value) : m.Groups[2].Value.EndsWith('$') ? o.Token("host", m.Groups[2].Value.TrimEnd('$')) + "$" : o.Token("user", m.Groups[2].Value)));
            var names = _names.Keys.Where(k => !Keep.Contains(k) && !Prefixes.Contains(k)).OrderByDescending(k => k.Length).ToList();
            _literal ??= names.Count == 0 ? null : new Regex(@"(?<![\p{L}\p{N}_-])(" + string.Join('|', names.Select(Regex.Escape)) + @")(?![\p{L}\p{N}_-])", RegexOptions.IgnoreCase);
            if (_literal is not null) s = _literal.Replace(s, m => Case(_names[m.Value], m.Value));
            return s;
        }

        private string Domain(string fqdn)
        {
            var l = fqdn.Split('.');
            return string.Join('.', l.Select((x, i) => i == l.Length - 1 ? Case("test", x) : Case(o.DomainLabel(x), x)));
        }

        private string Fqdn(string prefix, string domain)
        {
            var labels = prefix.TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries);
            var head = labels.Select((x, i) => i == 0 ? o.Token("host", x) : Case(o.DomainLabel(x), x));
            return string.Join('.', head.Append(Domain(domain)));
        }

        private string Rdn(string v)
        {
            if (Keep.Contains(v.Trim()) || v.StartsWith('{') || _whole.ContainsValue(v)) return v;
            if (_names.TryGetValue(v.Replace("\\,", ","), out var t)) return Case(t, v);
            var del = v.IndexOf("\\0ADEL:", StringComparison.OrdinalIgnoreCase);   // obiekt usunięty: nazwa\0ADEL:guid
            if (del > 0) return Rdn(v[..del]) + v[del..];
            return o.Token("name", v.Replace("\\,", ","));
        }

        private string Ip(string v)
        {
            if (_ips.TryGetValue(v, out var r)) return r;
            if (!IPAddress.TryParse(v, out var a) || IPAddress.IsLoopback(a) || a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any) || a.Equals(IPAddress.Broadcast)) return v;
            var b = a.GetAddressBytes();
            var keep = a.AddressFamily == AddressFamily.InterNetworkV6 && a.IsIPv6LinkLocal ? 64 : 0;   // fe80::/64 jest wszędzie taki sam
            var bits = b.Length * 8; var outp = (byte[])b.Clone();
            for (var i = keep; i < bits; i++)
            {
                // Crypto-PAn: bit zależy od wszystkich wcześniejszych bitów, więc adresy z tej samej podsieci zostają w jednej podsieci
                var prefix = new byte[b.Length + 2]; prefix[0] = (byte)b.Length; prefix[1] = (byte)i;
                for (var j = 0; j < i; j++) if ((b[j / 8] & (0x80 >> (j % 8))) != 0) prefix[2 + j / 8] |= (byte)(0x80 >> (j % 8));
                if ((HMACSHA256.HashData(o._key, prefix)[0] & 1) != 0) outp[i / 8] ^= (byte)(0x80 >> (i % 8));
            }
            return _ips[v] = new IPAddress(outp).ToString();
        }
    }

    [GeneratedRegex(@"S-1-5-21-(\d+-\d+-\d+)")] private static partial Regex DomainSid();
    [GeneratedRegex(@"^(CN|OU|DC)=.+,DC=[\w-]+$", RegexOptions.IgnoreCase)] private static partial Regex Dn();
    [GeneratedRegex(@"(?:^|,\s*)(CN|OU|O|L|S|ST|E|G|SN|T|STREET)=(""[^""]*""|(?:\\.|[^,])*)")] private static partial Regex SubjectPart();
    [GeneratedRegex(@"\bDC=[\w-]+(?:,DC=[\w-]+)*", RegexOptions.IgnoreCase)] private static partial Regex DcPath();
    [GeneratedRegex(@"\b(CN|OU)=((?:\\.|[^,;\\<>""'\r\n])+)", RegexOptions.IgnoreCase)] private static partial Regex RdnValue();
    [GeneratedRegex(@"(?<=\\\\)(?!host-)[A-Za-z0-9-]+(?=\\)")] private static partial Regex Unc();
    [GeneratedRegex(@"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)")] private static partial Regex Ipv4();
    [GeneratedRegex(@"(?<![\w:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(%\w+)?(?![\w:.])")] private static partial Regex Ipv6();
    [GeneratedRegex(@"(OID|Guid|Version|LogonId|Keywords)$", RegexOptions.IgnoreCase)] private static partial Regex Technical();
    [GeneratedRegex(@"^(DWM|UMFD)-\d+$", RegexOptions.IgnoreCase)] private static partial Regex WellKnownService();
}
