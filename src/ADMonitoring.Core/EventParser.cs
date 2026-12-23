using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace ADMonitoring.Core;

public sealed class EventFilterOptions
{
    /// <summary>Monitorowane domeny. Eventy komputerów spoza listy (np. sprzed dołączenia do domeny) są pomijane. Pusta lista = wszystkie.</summary>
    public string[] Domains { get; set; } = [];
    /// <summary>Pomijaj logowania kont komputerów i wbudowanych kont systemu.</summary>
    public bool SkipMachineLogons { get; set; } = true;
}

public static class EventParser
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";
    private static readonly XmlReaderSettings Settings = new() { CheckCharacters = false, DtdProcessing = DtdProcessing.Prohibit };
    private const ulong AuditFailure = 0x0010000000000000;

    /// <summary>Zwraca null, gdy event nie jest audytowy albo odrzuca go filtr.</summary>
    public static AuditEvent? Parse(string xml, EventFilterOptions filter)
    {
        using var reader = XmlReader.Create(new StringReader(xml), Settings);
        var root = XElement.Load(reader);
        var sys = root.Element(Ns + "System") ?? throw new FormatException("brak elementu System");
        var id = int.Parse(sys.Element(Ns + "EventID")!.Value, CultureInfo.InvariantCulture);
        var channel = sys.Element(Ns + "Channel")!.Value;
        if (EventCatalog.Find(channel, id) is not { } entry) return null;

        var computer = sys.Element(Ns + "Computer")!.Value;
        var dot = computer.IndexOf('.');
        var domain = dot < 0 ? "" : computer[(dot + 1)..].ToLowerInvariant();
        if (filter.Domains.Length > 0 && !filter.Domains.Contains(domain, StringComparer.OrdinalIgnoreCase)) return null;

        var d = ReadData(root);
        string? V(params string[] names)
        {
            foreach (var n in names) if (d.TryGetValue(n, out var v) && v is not ("" or "-" or "S-1-0-0")) return v;
            return null;
        }

        var keywords = ParseHex(sys.Element(Ns + "Keywords")?.Value);
        var e = new AuditEvent
        {
            Time = DateTime.Parse(sys.Element(Ns + "TimeCreated")!.Attribute("SystemTime")!.Value, CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal),
            Computer = computer, Domain = domain, Channel = channel, EventId = id,
            RecordId = long.Parse(sys.Element(Ns + "EventRecordID")!.Value, CultureInfo.InvariantCulture),
            Provider = sys.Element(Ns + "Provider")?.Attribute("Name")?.Value,
            Category = entry.Category, Action = entry.Action, Success = (keywords & AuditFailure) == 0,
            ActorSid = V("SubjectUserSid") ?? sys.Element(Ns + "Security")?.Attribute("UserID")?.Value,
            ActorName = V("SubjectUserName"), ActorDomain = V("SubjectDomainName"), ActorLogonId = V("SubjectLogonId"),
            TargetSid = V("TargetSid", "TargetUserSid"), TargetName = V("TargetUserName", "NewTargetUserName", "ServiceName", "TaskName"),
            TargetDomain = V("TargetDomainName"),
            MemberSid = V("MemberSid"), MemberName = V("MemberName"),
            SourceIp = CleanIp(V("IpAddress", "ClientAddress")), SourceHost = V("WorkstationName", "Workstation", "ClientName"),
            LogonType = int.TryParse(V("LogonType"), out var lt) ? lt : null,
            Status = V("SubStatus") is { } ss && ParseHex(ss) != 0 ? ss : V("Status"),
            Data = d, Xml = xml.Replace("\0", ""),
        };

        if (entry.Category == Categories.Logon)
        {
            if (id == 4769)         // kto prosi o bilet i do jakiej usługi
                e = e with { ActorSid = null, ActorName = V("TargetUserName"), ActorDomain = V("TargetDomainName"), TargetName = V("ServiceName"), TargetSid = V("ServiceSid"), TargetDomain = null };
            else if (id is 4778 or 4779)
                e = e with { ActorName = V("AccountName"), ActorDomain = V("AccountDomain"), ActorLogonId = V("LogonID") };
            else if (id != 4648)    // w eventach logowania logującym się jest konto z pól Target*; Subject to tylko proces systemowy
                e = e with { ActorSid = V("TargetUserSid", "TargetSid"), ActorName = V("TargetUserName"), ActorDomain = V("TargetDomainName"), ActorLogonId = V("TargetLogonId"), TargetName = null, TargetSid = null, TargetDomain = null };
            if (filter.SkipMachineLogons && IsMachine(e.ActorName, e.ActorSid)) return null;
        }
        else if (id == 4740)        // blokada: w TargetDomainName jest komputer, z którego przyszły błędne hasła
            e = e with { SourceHost = V("TargetDomainName"), TargetDomain = null };
        else if (id == 9101)        // treść GPO: pola bez nazw, kolejność ustala deploy/gpo-tresc.ps1
            e = e with { ObjectDn = V("Data4"), ObjectClass = "groupPolicyContainer", TargetName = V("Data5"), CorrelationId = V("Data1"), ActorSid = null, ActorName = null };
        else if (entry.Category == Categories.Certificate)
            e = Certificate(e, V);
        else if (entry.Category == Categories.Directory)
            e = Directory(e, V);
        return e.ActorSid is null ? e : e with { ActorSidSource = "event" };
    }

    /// <summary>
    /// Eventy urzędu certyfikacji. Wykonawcą jest wnioskodawca (Requester), celem tożsamość z certyfikatu, a numer seryjny w CorrelationId
    /// łączy wydanie z unieważnieniem. Starsze serwery nie mają pól z nazwą, SAN i szablonem; wtedy szablon bierzemy z atrybutów wniosku.
    /// </summary>
    private static AuditEvent Certificate(AuditEvent e, Func<string[], string?> v)
    {
        string? V(params string[] n) => v(n);
        if (V("TemplateDSObjectFQDN") is { } dn) return e with { ObjectDn = dn, ObjectClass = "pKICertificateTemplate", TargetName = V("TemplateInternalName") };
        var attrs = V("Attributes") ?? ""; var serial = V("SerialNumber", "CertificateSerialNumber") is { } s ? CertNames.Serial(s) : null;
        if (V("Requester") is { } who)
        {
            var p = who.Split('\\', 2); var names = CertNames.Read(e.Data);
            var host = CertNames.Attribute(attrs, "ccm") ?? CertNames.Attribute(attrs, "rmd");
            e = e with { ActorSid = null, ActorName = p[^1], ActorDomain = p.Length == 2 ? p[0] : null, TargetName = names.Display?.Clip(250), SourceHost = host?.Clip(250) };
            if ((V("CertificateTemplate") ?? CertNames.Attribute(attrs, "CertificateTemplate")) is { } t) e = e with { Attribute = "certificateTemplate", AttributeValue = t };
        }
        else if (V("RevocationReason") is { } r) e = e with { Attribute = "revocationReason", AttributeValue = r };
        else if (V("Entry", "PropertyName") is { } name) e = e with { TargetName = name.Clip(250), Attribute = name.Clip(250), AttributeValue = V("Value", "PropertyValue") };
        else if (V("AuditFilter") is { } f) e = e with { Attribute = "AuditFilter", AttributeValue = f };
        else if (V("RowsDeleted") is { } n) e = e with { Attribute = "RowsDeleted", AttributeValue = n };
        return e with { CorrelationId = serial, Success = e.Success && e.Action is not ("cert_denied" or "cert_rejected") };
    }

    private static AuditEvent Directory(AuditEvent e, Func<string[], string?> v)
    {
        string? V(params string[] n) => v(n);
        var cls = V("ObjectClass"); var attr = V("AttributeLDAPDisplayName"); var dn = V("ObjectDN", "NewObjectDN", "OldObjectDN");
        var cat = attr?.ToLowerInvariant() switch
        {
            "gplink" or "gpoptions" => Categories.Gpo,
            _ when string.Equals(cls, "groupPolicyContainer", StringComparison.OrdinalIgnoreCase) || (dn?.Contains(",CN=Policies,CN=System,", StringComparison.OrdinalIgnoreCase) ?? false) => Categories.Gpo,
            _ when dn?.Contains("CN=Public Key Services,CN=Services,CN=Configuration,", StringComparison.OrdinalIgnoreCase) ?? false => Categories.Certificate,
            "ntsecuritydescriptor" => Categories.Permission,
            _ => e.Category,
        };
        return e with
        {
            Category = cat, ObjectDn = dn, ObjectClass = cls, ObjectGuid = V("ObjectGUID"), Attribute = attr, AttributeValue = V("AttributeValue"),
            ValueChange = V("OperationType") switch { "%%14674" => "added", "%%14675" => "deleted", _ => null },
            CorrelationId = V("OpCorrelationID"),
        };
    }

    private static Dictionary<string, string> ReadData(XElement root)
    {
        var d = new Dictionary<string, string>();
        var n = 0;
        foreach (var x in root.Element(Ns + "EventData")?.Elements() ?? [])
            d[x.Attribute("Name")?.Value ?? $"Data{n++}"] = x.Value.Replace("\0", "");
        if (root.Element(Ns + "UserData")?.Elements().FirstOrDefault() is { } u)
            foreach (var x in u.Elements()) d[x.Name.LocalName] = x.Value.Replace("\0", "");
        return d;
    }

    private static bool IsMachine(string? name, string? sid) =>
        name is null || name.EndsWith('$') || (name.IndexOf('@') is > 0 and var at && name[at - 1] == '$')
        || (sid is not null && (sid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20" || sid.StartsWith("S-1-5-90-", StringComparison.Ordinal) || sid.StartsWith("S-1-5-96-", StringComparison.Ordinal)));

    private static string? CleanIp(string? ip) => ip?.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase) == true ? ip[7..] : ip;

    private static ulong ParseHex(string? s) =>
        s is not null && s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && ulong.TryParse(s.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var v) ? v : 0;
}
