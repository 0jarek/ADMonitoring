using System.Text.RegularExpressions;
using ADMonitoring.Core;
using ADMonitoring.Server;

namespace ADMonitoring.Tests;

public class AnonymizerTests
{
    private static readonly byte[] Key = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    private static readonly DomainRow[] Domains = [new() { Domain = "contoso.test", Netbios = "CONTOSO", Sid = "S-1-5-21-1000000001-1000000002-1000000003" }];
    private static string Anon(string xml, byte[]? key = null) => new Anonymizer(key ?? Key, Domains).Anonymize(xml, null).Xml;

    private static string Ev(int id, params (string Name, string Value)[] data) =>
        $"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>{id}</EventID><Computer>CONTOSO-DC01.contoso.test</Computer></System><EventData>"
        + string.Concat(data.Select(d => $"<Data Name='{d.Name}'>{d.Value}</Data>")) + "</EventData></Event>";

    private static string Field(string xml, string name) => Regex.Match(xml, $"Name=\"{name}\">([^<]*)<").Groups[1].Value;

    [Fact]
    public void No_organization_data_is_left_in_any_sample_event()
    {
        string[] secret = ["contoso", "fabrikam", "tailspin", "test.admin", "test.alis", "test.ftomczak", "1000000001", "2000000001", "fe80::c074", "WIN-TEMPLATE01", "WIN-DESKTOP01", "WEC-SRV", "TEST-PC", "TestSvc", "Test-Task", "OU=Test", "jan.admin", "innocent", "VPNUser"];
        foreach (var f in Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "Fixtures")))
        {
            var a = Anon(File.ReadAllText(f));
            foreach (var s in secret) Assert.False(a.Contains(s, StringComparison.OrdinalIgnoreCase), $"{Path.GetFileName(f)}: zostało {s}\n{a}");
            Assert.NotNull(EventParser.Parse(a, new() { SkipMachineLogons = false }));
        }
    }

    [Fact]
    public void Names_inside_certificates_are_hidden_and_match_the_account()
    {
        var a = Anon(Ev(4887, ("Requester", @"CONTOSO\anowak"), ("Attributes", "\nCertificateTemplate:FirmaVPN\nccm:PC-KSIEGOWA.contoso.test\nSAN:upn=szef.firmy@contoso.test&amp;dns=tajny.contoso.test"), ("Subject", "CN=\"Nowak, Anna\", OU=Kadry, O=Firma Sp. z o.o., L=Radom, E=anna@firma.pl"),
            ("SubjectAlternativeName", "Other Name:\n     Principal Name=anowak@contoso.test\nDNS Name=pc-ksiegowa.contoso.test\nDNS Name=CONTOSO\nRFC822 Name=anna@firma.pl\n"), ("CertificateTemplate", "FirmaVPN"), ("SerialNumber", "1a2b")));
        foreach (var s in new[] { "nowak", "szef", "tajny", "ksiegowa", "kadry", "Firma", "radom", "anna", "contoso" }) Assert.False(a.Contains(s, StringComparison.OrdinalIgnoreCase), $"zostało {s}\n{a}");
        Assert.Contains("1a2b", a); var user = Field(Anon(Ev(4624, ("TargetUserName", "anowak"), ("TargetDomainName", "CONTOSO"))), "TargetUserName"); Assert.EndsWith("\\" + user, Field(a, "Requester")); Assert.Contains("Principal Name=" + user + "@", a);
        Assert.Contains(">WebServer<", Anon(Ev(4887, ("CertificateTemplate", "WebServer"))));
    }

    [Fact]
    public void Same_account_looks_the_same_in_different_events()
    {
        var logon = Anon(Ev(4624, ("TargetUserName", "jkowalski"), ("TargetDomainName", "CONTOSO"), ("TargetUserSid", "S-1-5-21-1000000001-1000000002-1000000003-1105"), ("IpAddress", "10.20.30.41"), ("WorkstationName", "PC-KSIEGOWA")));
        var change = Anon(Ev(4738, ("TargetUserName", "JKOWALSKI"), ("TargetDomainName", "contoso.test"), ("TargetSid", "S-1-5-21-1000000001-1000000002-1000000003-1105"), ("SubjectUserName", "anowak")));
        var other = Anon(Ev(4624, ("TargetUserName", "anowak"), ("IpAddress", "10.20.30.42"), ("WorkstationName", "pc-ksiegowa.contoso.test")));

        Assert.Equal(Field(logon, "TargetUserName"), Field(change, "TargetUserName"), ignoreCase: true);
        Assert.StartsWith("user-", Field(logon, "TargetUserName"));
        Assert.Equal(Field(logon, "TargetUserSid"), Field(change, "TargetSid"));
        Assert.EndsWith("-1105", Field(logon, "TargetUserSid"));                       // RID zostaje
        Assert.NotEqual(Field(logon, "TargetUserName"), Field(other, "TargetUserName"));
        Assert.Equal(Field(change, "SubjectUserName"), Field(other, "TargetUserName"));
        Assert.Equal(Field(logon, "WorkstationName"), Field(other, "WorkstationName").Split('.')[0], ignoreCase: true);
        Assert.Equal(Field(change, "TargetDomainName"), Field(other, "WorkstationName")[(Field(other, "WorkstationName").IndexOf('.') + 1)..]);
        Assert.Equal(Field(logon, "TargetDomainName").ToLowerInvariant(), Field(change, "TargetDomainName").Split('.')[0]);   // NetBIOS i DNS tej samej domeny
        // adresy z jednej podsieci zostają w jednej podsieci, ale są inne
        var (a, b) = (Field(logon, "IpAddress"), Field(other, "IpAddress"));
        Assert.NotEqual("10.20.30.41", a); Assert.NotEqual(a, b); Assert.Equal(a[..a.LastIndexOf('.')], b[..b.LastIndexOf('.')]);
    }

    [Fact]
    public void Another_installation_key_gives_other_substitutes_and_built_in_names_stay()
    {
        var x = Ev(4728, ("TargetUserName", "Domain Admins"), ("MemberName", "CN=Jan Kowalski,OU=Finanse,DC=contoso,DC=test"), ("SubjectUserName", "Administrator"), ("SubjectUserSid", "S-1-5-18"), ("IpAddress", "::1"));
        var a = Anon(x); var b = Anon(x, [.. Key.Reverse()]);
        Assert.Equal("Domain Admins", Field(a, "TargetUserName")); Assert.Equal("Administrator", Field(a, "SubjectUserName")); Assert.Equal("S-1-5-18", Field(a, "SubjectUserSid")); Assert.Equal("::1", Field(a, "IpAddress"));
        Assert.Matches("^CN=name-[0-9a-f]{8},OU=name-[0-9a-f]{8},DC=dom-[0-9a-f]{8},DC=test$", Field(a, "MemberName"));
        Assert.NotEqual(Field(a, "MemberName"), Field(b, "MemberName"));
    }

    [Fact]
    public void Windows_message_uses_the_same_substitutes()
    {
        var xml = Ev(4740, ("TargetUserName", "jkowalski"), ("TargetDomainName", "CONTOSO"), ("CallerComputerName", "PC-KSIEGOWA"));
        var (x, m) = new Anonymizer(Key, Domains).Anonymize(xml, "Konto zablokowane.\r\n\tNazwa konta:\t\tjkowalski\r\n\tDomena:\t\tCONTOSO\r\n\tKomputer:\t\tPC-KSIEGOWA\r\n\tAdres:\t\t10.20.30.41");
        Assert.Contains(Field(x, "TargetUserName"), m); Assert.Contains(Field(x, "TargetDomainName"), m); Assert.Contains(Field(x, "CallerComputerName"), m);
        Assert.DoesNotContain("jkowalski", m); Assert.DoesNotContain("CONTOSO", m); Assert.DoesNotContain("KSIEGOWA", m); Assert.DoesNotContain("10.20.30.41", m);
    }
}
