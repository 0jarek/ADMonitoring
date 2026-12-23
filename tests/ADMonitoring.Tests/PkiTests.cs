using System.Text.Json;
using ADMonitoring.Core;
using ADMonitoring.Server;

namespace ADMonitoring.Tests;

public sealed class PkiTests
{
    private static AuditEvent P(int id, Func<string, string>? change = null) => EventParser.Parse(change is null ? ParserTests.Xml(id) : change(ParserTests.Xml(id)), new())!;
    internal const string Dom = "S-1-5-21-1-1-1", Enroll = "0e10c968-78fb-11d2-90d4-00c04f79dc55", AutoEnroll = "a05b8cc2-17bc-4802-a710-e7c15ab866a2";
    internal static DirectoryObject Obj(string guid, string type, string name, params (string K, string V)[] data) => new() { Guid = guid, Type = type, Name = name, Dn = $"CN={name},CN=Public Key Services,CN=Services,CN=Configuration,DC=contoso,DC=test", Data = data.ToDictionary(x => x.K, x => x.V) };
    internal static DirectoryObject Ca(params string[] templates) => Obj("ca", DirectoryTypes.CertAuthority, "CONTOSO-CA", ("dNSHostName", "CONTOSO-DC01.contoso.test"), ("certificateTemplates", string.Join('\n', templates)), ("acl", $"A|f01ff||{Dom}-519\nA|20094||S-1-5-11"));
    internal static DirectoryObject Tpl(string name, string acl, int nameFlag = 0, int enroll = 0, int sign = 0, int schema = 2, string eku = "1.3.6.1.5.5.7.3.2", params (string, string)[] more) =>
        Obj("t-" + name, DirectoryTypes.CertTemplate, name, [("acl", $"A|f01ff||{Dom}-519\nA|20094||S-1-5-11\n{acl}"), ("owner", Dom + "-519"), ("msPKI-Certificate-Name-Flag", $"{nameFlag}"), ("msPKI-Enrollment-Flag", $"{enroll}"), ("msPKI-RA-Signature", $"{sign}"), ("msPKI-Template-Schema-Version", $"{schema}"), ("pKIExtendedKeyUsage", eku), .. more]);
    private static DirectoryRow Row(DirectoryObject o) => new() { Guid = o.Guid, Domain = "contoso.test", Type = o.Type, Name = o.Name, Dn = o.Dn, Data = JsonSerializer.Serialize(o.Data, Json.Options) };
    private static string Everyone(string right = Enroll) => $"A|100|{right}|S-1-5-11";

    [Fact]
    public void Ca_events_show_requester_identity_template_and_serial()
    {
        var e = P(4887); Assert.Equal((Categories.Certificate, "cert_issued", "Administrator", "CONTOSO", (string?)null), (e.Category, e.Action, e.ActorName, e.ActorDomain, e.ActorSid));
        Assert.Equal(("jan.admin@contoso.test", "certificateTemplate", "VPNUser", "CONTOSO-DC01.contoso.test"), (e.TargetName, e.Attribute, e.AttributeValue, e.SourceHost));
        var r = P(4870); Assert.Equal(("cert_revoked", "revocationReason", "1", "S-1-5-21-1000000001-1000000002-1000000003-500"), (r.Action, r.Attribute, r.AttributeValue, r.ActorSid)); Assert.Equal(e.CorrelationId, r.CorrelationId); Assert.Equal("1200000011201de3515273c36b000000000011", r.CorrelationId);
        Assert.Equal(("EditFlags", "1376590"), (P(4891).Attribute, P(4891).AttributeValue)); Assert.Equal("cert_requested", P(4886).Action);
        // odmowa ma w Windows słowo kluczowe sukcesu audytu
        Assert.False(P(4887, x => x.Replace("<EventID>4887<", "<EventID>4888<")).Success);
    }

    [Fact]
    public void Names_are_read_from_any_language_and_from_old_events()
    {
        CertNames R(string? san, string attributes = "", string subject = "CN=x") { var d = new Dictionary<string, string> { ["Subject"] = subject, ["Attributes"] = attributes }; if (san is not null) d["SubjectAlternativeName"] = san; return CertNames.Read(d); }
        var pl = R("Inna nazwa:\n     Nazwa główna=ania@contoso.test\nNazwa DNS=srv1.contoso.test\nRFC822 Name=ania@firma.pl\nURL=tag:microsoft.com,2022-09-14:sid:S-1-5-21-1-1-1-500\n");
        Assert.Equal(["ania@contoso.test"], pl.Upns); Assert.Equal(["srv1.contoso.test"], pl.Dns); Assert.Equal(["S-1-5-21-1-1-1-500"], pl.Sids);
        // nieużyty przez urząd SAN z atrybutów wniosku nie jest treścią certyfikatu, gdy event podaje prawdziwy
        Assert.Empty(R("-", "SAN:upn=admin@contoso.test").Upns); var old = R(null, "\nCertificateTemplate:User\nSAN:upn=admin@contoso.test&dns=dc1.contoso.test"); Assert.Equal(["admin@contoso.test"], old.Upns); Assert.Equal(["dc1.contoso.test"], old.Dns);
        Assert.Equal("Kowalski, Jan", R(null, "", "CN=\"Kowalski, Jan\", OU=IT").Cn);
        var e = P(4887, x => System.Text.RegularExpressions.Regex.Replace(x, "<Data Name='(Subject|SubjectAlternativeName|CertificateTemplate|SerialNumber)'>[^<]*</Data>", "").Replace("\nccm:", "\nCertificateTemplate:User\nccm:")); Assert.Equal(("User", null), (e.AttributeValue, e.CorrelationId));
    }

    [Fact]
    public void Pki_objects_have_their_own_category_but_others_do_not()
    {
        string Dn(string dn) => P(5136, x => System.Text.RegularExpressions.Regex.Replace(x, "<Data Name='ObjectDN'>[^<]*<", $"<Data Name='ObjectDN'>{dn}<")).Category;
        Assert.Equal(Categories.Certificate, Dn("cn=X,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=contoso,DC=test")); Assert.NotEqual(Categories.Certificate, Dn("CN=X,CN=Services,CN=Configuration,DC=contoso,DC=test"));
    }

    [Fact]
    public void Template_weaknesses_need_every_condition()
    {
        PkiTemplate T(DirectoryObject t, bool published = true, params DirectoryObject[] more) => Assert.Single(PkiAudit.Evaluate([Row(t), Row(published ? Ca(t.Name) : Ca()), .. more.Select(Row)], s => s == Dom + "-1000").Templates);
        string C(DirectoryObject t, bool published = true) => string.Join(' ', T(t, published).Risks.Select(r => $"{r.Code}:{r.Severity}"));
        Assert.Equal("supply_subject:critical", C(Tpl("a", Everyone(), 1))); Assert.Equal("supply_subject:critical", C(Tpl("a", $"A|100||{Dom}-515", 0x10000)));
        Assert.Equal("supply_subject:high", C(Tpl("a", $"A|100|{Enroll}|{Dom}-1105", 1))); Assert.Equal("supply_subject:low", C(Tpl("a", Everyone(), 1), false));
        // każdy z tych warunków z osobna zamyka drogę
        Assert.Equal("", C(Tpl("a", Everyone(), 1, 2))); Assert.Equal("", C(Tpl("a", Everyone(), 1, 0, 1))); Assert.Equal("", C(Tpl("a", Everyone()))); Assert.Equal("", C(Tpl("a", Everyone(), 1, eku: "1.3.6.1.5.5.7.3.1")));
        Assert.Equal("", C(Tpl("a", Everyone(AutoEnroll), 1))); Assert.Equal("", C(Tpl("a", $"A|100|{Enroll}|{Dom}-512\nA|f01ff||{Dom}-1000", 1))); Assert.Equal("", C(Tpl("a", Everyone() + $"\nD|100|{Enroll}|S-1-5-11", 1)));
        Assert.Equal("any_purpose:critical", C(Tpl("a", Everyone(), eku: ""))); Assert.Equal("enrollment_agent:critical", C(Tpl("a", Everyone(), eku: "1.3.6.1.4.1.311.20.2.1")));
        Assert.Equal("app_policy:high", C(Tpl("a", Everyone(), 1, schema: 1, eku: "1.3.6.1.5.5.7.3.1"))); Assert.Equal("no_sid:high", C(Tpl("a", Everyone(), 0, 0x80000)));
        Assert.Equal("write:critical", C(Tpl("a", $"A|20||{Dom}-513"))); Assert.Equal("write:high", C(Tpl("a", $"A|40000||{Dom}-1105"))); Assert.Equal("write:medium", C(Tpl("a", "A|10000000||S-1-1-0"), false).Split(' ')[0]);
        // domyślny szablon User: wpis z bitem zapisu, ale dla prawa Rejestrowanie
        var user = T(Tpl("User", $"A|130|{Enroll}|{Dom}-513\nA|130|{AutoEnroll}|{Dom}-513")); Assert.Empty(user.Risks); Assert.Equal([$"{Dom}-513"], user.Enroll); Assert.Equal("write:critical", C(Tpl("a", $"A|20|ea1dddc4-60ff-416e-8cc0-17cee534bce7|{Dom}-513")));
        // drugi atrybut z zastosowaniami i ujemne flagi (AD trzyma liczby ze znakiem)
        Assert.Equal("supply_subject:critical", C(Tpl("a", Everyone(), 1, eku: "1.3.6.1.5.5.7.3.1", more: ("msPKI-Certificate-Application-Policy", "1.3.6.1.5.2.3.4")))); Assert.Equal("supply_subject:critical", C(Tpl("a", Everyone(), int.MinValue + 1)));
        var g = Assert.Single(T(Tpl("a", Everyone(), more: ("msPKI-Certificate-Policy", "1.2.3")), true, Obj("oid", DirectoryTypes.Pki, "9.X", ("msPKI-Cert-Template-OID", "1.2.3"), ("msDS-OIDToGroupLink", "CN=Prezesi,DC=contoso,DC=test"), ("acl", ""))).Risks); Assert.Equal(("group_policy", "CN=Prezesi,DC=contoso,DC=test"), (g.Code, g.Extra));
        var s = PkiAudit.Evaluate([Row(Obj("n", DirectoryTypes.Pki, "NTAuthCertificates", ("acl", $"A|f01ff||{Dom}-512\nA|1||{Dom}-1105")))], _ => false); Assert.Equal("write_pki:high", $"{s.Objects[0].Risks[0].Code}:{s.Objects[0].Risks[0].Severity}");
    }

    [Fact]
    public void Ca_settings_that_open_the_ca_are_critical()
    {
        SingleEventRules.Hit? H(string entry, string value) => SingleEventRules.Check(new() { EventId = 4891, Action = "ca_config_changed", Category = Categories.Certificate, Computer = "CA.contoso.test", Attribute = entry, AttributeValue = value }, new HashSet<string>(), _ => null).SingleOrDefault();
        Assert.Equal("critical", H("EditFlags", "1376590")!.Severity); Assert.Contains("ESC6", H("EditFlags", "1376590")!.Details.Pl); Assert.Equal("high", H("EditFlags", "1114446")!.Severity);
        Assert.Equal("critical", H("InterfaceFlags", "65")!.Severity); Assert.Equal("high", H("InterfaceFlags", "1601")!.Severity); Assert.Equal("medium", H("CRLPublicationURLs", "x")!.Severity);
    }
}

public abstract partial class StoreContract
{
    private static AuditEvent Issued(long id, DateTime t, string who, string? sid, string san, string template) => EventParser.Parse(ParserTests.Xml(4887), new())! with
    {
        RecordId = id, Time = t, ActorName = who, ActorSid = sid, AttributeValue = template, CorrelationId = $"{id:x8}",
        Data = new() { ["Requester"] = "CONTOSO\\" + who, ["CertificateTemplate"] = template, ["SubjectAlternativeName"] = san, ["Subject"] = "CN=x" },
    };
    private static DirectoryObject[] PkiForest(params DirectoryObject[] more)
    {
        DirectoryObject A(int rid, string sam, string type = "user", string? upn = null, int uac = 512) => new() { Guid = $"o{rid}", Type = type, Sid = $"{PkiTests.Dom}-{rid}", SamName = sam, Name = sam, Upn = upn, Dn = $"CN={sam},DC=contoso,DC=test", Enabled = true, Uac = uac };
        return [A(512, "Domain Admins", "group") with { Members = ["CN=szef,DC=contoso,DC=test"] }, A(1101, "szef", upn: "wielki.szef@firma.pl"), A(1102, "jan"), A(1103, "ola"), A(1104, "WEB1$", "computer", uac: 4096), A(1105, "CONTOSO-DC01$", "computer", uac: 8192),
            PkiTests.Ca("Uzytkownik", "Dziura", "Agent"), PkiTests.Tpl("Uzytkownik", $"A|100|{PkiTests.Enroll}|{PkiTests.Dom}-513"), PkiTests.Tpl("Agent", "", eku: "1.3.6.1.4.1.311.20.2.1"), PkiTests.Tpl("WWW", "", 1, eku: "1.3.6.1.5.5.7.3.1"), .. more];
    }

    [SkippableFact]
    public async Task Only_certificates_for_someone_else_raise_an_alert()
    {
        var s = await Create(); var now = Now(); await Sync(s, "contoso.test", PkiTests.Dom, PkiForest()); string U(string upn) => $"Other Name:\n     Principal Name={upn}\n"; string D(string dns) => $"DNS Name={dns}\n"; string Sid(int rid) => $"{PkiTests.Dom}-{rid}";
        await s.Ingest.InsertAsync([
            // zwykłe wydania: na siebie, na swój komputer, kontroler z nazwą domeny, szablon bez logowania
            Issued(1, now, "jan", Sid(1102), U("jan@contoso.test"), "Uzytkownik"), Issued(2, now, "szef", Sid(1101), U("Wielki.Szef@firma.pl"), "Uzytkownik"), Issued(3, now, "WEB1$", Sid(1104), D("web1.contoso.test"), "Uzytkownik"),
            Issued(4, now, "CONTOSO-DC01$", Sid(1105), D("CONTOSO-DC01.contoso.test") + D("contoso.test") + D("CONTOSO"), "Uzytkownik"), Issued(5, now, "jan", Sid(1102), D("web1.contoso.test"), "WWW"), Issued(6, now, "obcy", null, U("obcy@contoso.test"), "Uzytkownik"),
            // na kogoś innego
            Issued(10, now, "jan", Sid(1102), U("wielki.szef@firma.pl"), "Uzytkownik"), Issued(11, now, "jan", Sid(1102), U("ola@contoso.test"), "Uzytkownik"), Issued(12, now, "ola", Sid(1103), D("contoso-dc01.contoso.test"), "Uzytkownik"),
            Issued(13, now, "szef", Sid(1101), U("ola@contoso.test"), "Uzytkownik"), Issued(14, now, "ola", Sid(1103), U("ola@contoso.test") + $"URL=tag:microsoft.com,2022-09-14:sid:{Sid(1101)}\n", "Uzytkownik"),
            Issued(15, now, "WEB1$", Sid(1104), U("nieznany@gdzies.pl"), "NieMaTakiego"), Issued(16, now, "jan", Sid(1102), U("jan@contoso.test"), "Agent")], default);
        await Drain(Engine(s.Panel), now.AddMinutes(1)); var a = await Alerts(s, "cert_impersonation");
        Assert.Equal(["contoso-dc01.contoso.test critical", "contoso.test\\ola high", "contoso.test\\ola medium", "contoso.test\\szef critical", "contoso.test\\szef critical", "nieznany@gdzies.pl high"], a.Select(x => $"{x.SubjectName!.ToLowerInvariant()} {x.Severity}").Order(StringComparer.Ordinal));
        Assert.Contains(a, x => x.Details.Contains("Szablonu nie ma w katalogu")); Assert.Contains("numer seryjny: 0000000a".ToUpperInvariant(), a.Single(x => x.Severity == "critical" && x.Title.Contains("jan")).Details.ToUpperInvariant());
        Assert.Contains("agenta rejestracji", Assert.Single(await Alerts(s, "cert_powerful")).Title);
        // szablon po dokładnej nazwie
        Assert.Equal(1, await s.Panel.CountAsync(new() { Domains = Contoso, DataField = new("CertificateTemplate", "WWW") }, default));
    }

    [SkippableFact]
    public async Task Dangerous_template_alerts_once_until_it_changes()
    {
        var s = await Create(); var now = Now(); var hole = PkiTests.Tpl("Dziura", $"A|100|{PkiTests.Enroll}|S-1-5-11", 1); var e = Engine(s.Panel); async Task<List<Alert>> After(AlertEngine x, params DirectoryObject[] o) { var id = Guid.NewGuid().ToString("N"); var all = PkiForest(o); await s.Ingest.SaveDirectoryAsync(new("a", "contoso.test", id, [.. all]), default); Assert.True(await s.Ingest.CompleteDirectoryAsync(new("a", "contoso.test", id, "CONTOSO", PkiTests.Dom, all.Length, []), default)); await Drain(x, now); return await Alerts(s, "cert_template_risk"); }
        Assert.Empty(await After(e)); var a = Assert.Single(await After(e, hole)); Assert.Equal("critical", a.Severity); Assert.Contains("ESC1", a.Details); Assert.Contains("Authenticated Users", a.DetailsEn); Assert.Contains("CONTOSO-CA", a.Details);
        Assert.Single(await After(e, hole)); Assert.Single(await After(Engine(s.Panel), hole));       // kolejna synchronizacja i restart serwera
        Assert.Equal(2, (await After(e, hole with { Data = new(hole.Data) { ["acl"] = hole.Data["acl"] + $"\nA|40000||{PkiTests.Dom}-1102" } })).Count);
        Assert.Equal(2, (await After(e)).Count); Assert.Equal(3, (await After(e, hole)).Count);        // naprawiony i zepsuty ponownie
        // ta sama ocena w raporcie
        var (_, f) = await new ReportBuilder(s.Panel, new(s.Panel)).BuildAsync(new() { Name = "R", Pack = "nis2" }, now.AddDays(-1), now, Contoso, "ja", false, true, true, now, default); Assert.Contains(CsvLines(f, "cert_templates"), l => l.Contains("Dziura") && l.Contains("ESC1"));
    }
}
