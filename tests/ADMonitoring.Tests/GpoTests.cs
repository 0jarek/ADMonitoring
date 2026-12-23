using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ADMonitoring.Core;
using ADMonitoring.Server;

namespace ADMonitoring.Tests;

public sealed class GpoTests
{
    internal const string Dn = "CN={11111111-2222-3333-4444-555555555555},CN=Policies,CN=System,DC=contoso,DC=test";
    internal const string SysPath = @"\\contoso.test\sysvol\contoso.test\Policies\{11111111-2222-3333-4444-555555555555}";
    internal static byte[] Pol(params (string Key, string Value, uint Type, byte[] Data)[] e)
    {
        var m = new MemoryStream(); var w = new BinaryWriter(m, Encoding.Unicode); w.Write(0x67655250u); w.Write(1u); void S(string s) { w.Write(Encoding.Unicode.GetBytes(s)); }
        foreach (var x in e) { S("[" + x.Key + "\0;" + x.Value + "\0;"); w.Write(x.Type); S(";"); w.Write((uint)x.Data.Length); S(";"); w.Write(x.Data); S("]"); }
        return m.ToArray();
    }
    internal static object F(string p, byte[] b, bool text = true, string? hash = null) => new { p, h = hash ?? Convert.ToHexStringLower(SHA256.HashData(b)), s = b.Length, d = text ? Convert.ToBase64String(b) : null };
    /// <summary>Event taki, jaki zapisuje deploy/gpo-tresc.ps1.</summary>
    internal static List<AuditEvent> Events(string id, DateTime t, string reason, int version, object[] files, int parts = 1, long record = 1, string path = SysPath, string name = "Serwery")
    {
        var m = new MemoryStream(); using (var z = new GZipStream(m, CompressionMode.Compress)) z.Write(JsonSerializer.SerializeToUtf8Bytes(new { path, files }));
        var b = Convert.ToBase64String(m.ToArray()); var size = (b.Length + parts - 1) / parts;
        return [.. Enumerable.Range(0, parts).Select(i =>
        {
            string[] v = ["opis", id, $"{i + 1}", $"{parts}", Dn, name, reason, $"{version}", $"{version}", b[Math.Min(b.Length, i * size)..Math.Min(b.Length, (i + 1) * size)]];
            return EventParser.Parse($"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='ADMonitoring-GPO'/><EventID Qualifiers='0'>9101</EventID><Keywords>0x80000000000000</Keywords><TimeCreated SystemTime='{t.AddMilliseconds(i):O}'/><EventRecordID>{record + i}</EventRecordID><Channel>ADMonitoring-GPO</Channel><Computer>CONTOSO-DC01.contoso.test</Computer></System><EventData>{string.Concat(v.Select(x => $"<Data>{x}</Data>"))}</EventData></Event>", new())!;
        })];
    }
    internal static EventFull Row(AuditEvent e) => new() { Time = e.Time, Computer = e.Computer, Domain = e.Domain, EventId = e.EventId, CorrelationId = e.CorrelationId, ObjectDn = e.ObjectDn, Data = JsonSerializer.Serialize(e.Data, Json.Options) };
    private static GpoSnapshot One(params object[] files) => Assert.Single(GpoContent.Snapshots(Events("a", DateTime.UtcNow, "baseline", 1, files, 3).Select(Row)));
    private static byte[] U(string s) => [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(s)];

    [Fact]
    public void Files_are_read_as_settings()
    {
        var s = GpoContent.Settings(One(
            F(@"Machine\Registry.pol", Pol((@"Software\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", 4, [1, 0, 0, 0]), (@"Software\Firma", "Tapeta", 1, Encoding.Unicode.GetBytes("C:\\a;b].png\0")), (@"Software\Firma", "Lista", 7, Encoding.Unicode.GetBytes("a\0b\0\0")), (@"Software\X", "", 3, [0xAB]))),
            F(@"Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf", U("[Unicode]\r\nUnicode=yes\r\n[Privilege Rights]\r\nSeDebugPrivilege = *S-1-5-32-544,*S-1-5-21-1-2-3-500\r\n[System Access]\r\nMinimumPasswordLength = 7\r\n")),
            F(@"Machine\Scripts\scripts.ini", U("\r\n[Startup]\r\n0CmdLine=start.bat\r\n0Parameters=/q\r\n")), F(@"Machine\Scripts\Startup\start.bat", "echo"u8.ToArray(), false),
            F(@"Machine\Microsoft\Windows NT\Audit\audit.csv", "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n,System,Audit Logon,{0cce},Success and Failure,,3\r\n"u8.ToArray()),
            F(@"User\Preferences\Groups\Groups.xml", """<?xml version="1.0"?><Groups clsid="{x}"><Group clsid="{y}" name="Administrators"><Properties action="U" groupName="Administrators"><Members><Member name="CONTOSO\jan" action="ADD" sid=""/></Members></Properties><Filters><FilterOs name="W10"/></Filters></Group></Groups>"""u8.ToArray()),
            F("GPT.INI", "[General]\r\nVersion=1"u8.ToArray()), F(@"Machine\zepsuty\Registry.pol", [1, 2, 3])));
        GpoSetting G(string part) => Assert.Single(s, x => x.Name.Contains(part));
        Assert.Equal(("1", true, "machine"), (G("DisableAntiSpyware").Value, G("DisableAntiSpyware").Sensitive, G("DisableAntiSpyware").Scope)); Assert.Equal(("C:\\a;b].png", false), (G("Tapeta").Value, G("Tapeta").Sensitive)); Assert.Equal("a | b", G("Lista").Value);
        Assert.Equal("S-1-5-21-1-2-3-500, S-1-5-32-544", G("SeDebugPrivilege").Value); Assert.False(G("MinimumPasswordLength").Sensitive); Assert.Equal("start.bat /q", G("Startup 1").Value); Assert.True(G(@"start.bat").Sensitive);
        Assert.Equal("Success and Failure", G("Audit Logon").Value); var p = G("Groups: Administrators"); Assert.Contains(@"name:CONTOSO\jan", p.Value); Assert.Contains("Filters=FilterOs(name:W10)", p.Value); Assert.True(p.Sensitive);
        Assert.Contains("SHA-256", G("zepsuty").Value); Assert.DoesNotContain(s, x => x.Name.Contains("GPT.INI")); Assert.False(G("gPCFileSysPath").Sensitive);
    }

    [Fact]
    public void Changes_show_before_and_after_and_a_missing_version_bump()
    {
        var t = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc); object[] A(byte v) => [F(@"Machine\Registry.pol", Pol((@"Software\A", "x", 4, [v, 0, 0, 0])))];
        var pref = """<Groups><User name="a"><Properties cpassword="***"/></User></Groups>"""u8.ToArray();
        var e = new[] { Events("1", t, "baseline", 1, A(1)), Events("2", t.AddHours(1), "changed", 2, A(2), 2), Events("3", t.AddHours(2), "changed", 2, A(3)), Events("4", t.AddHours(3), "baseline", 2, A(3)), Events("5", t.AddHours(4), "changed", 3, [.. A(3), F(@"User\Preferences\Groups\Groups.xml", pref, hash: "aa")]),
            Events("6", t.AddHours(5), "changed", 4, [.. A(3), F(@"User\Preferences\Groups\Groups.xml", pref, hash: "bb")]), Events("7", t.AddHours(6), "deleted", 4, [], path: "") }.SelectMany(x => x).Select(Row).ToList();
        var c = GpoContent.Changes(GpoContent.Snapshots(e)); Assert.Equal(["7", "6", "5", "3", "2"], c.Select(x => x.Id));
        Assert.Equal(("changed", "2", "3", true), (c[3].Diffs[0].Kind, c[3].Diffs[0].Before, c[3].Diffs[0].After, c[3].Bypass)); Assert.False(c[4].Bypass); Assert.Equal(t, c[4].Since);
        Assert.True(Assert.Single(c[1].Diffs).Sensitive);       // zmienione hasło w preferencjach: treści nie widać, zmianę tak
        Assert.False(c[0].Bypass);
        e.RemoveAll(x => x.CorrelationId == "2" && x.Data.Contains("\"Data2\":\"2\"")); Assert.DoesNotContain(GpoContent.Snapshots(e), s => s.Id == "2");     // brak części
        Assert.Single(GpoContent.Changes(GpoContent.Snapshots(Events("n", t, "new", 1, A(1)).Select(Row)))); Assert.Empty(GpoContent.Snapshots([Row(Events("z", t, "new", 1, A(1))[0]) with { Data = """{"Data1":"z","Data2":"1","Data3":"1","Data9":"%%%"}""" }]));
        Assert.True(GpoContent.Settings(GpoContent.Snapshots(Events("p", t, "new", 1, A(1), path: @"\\zly.test\share\x").Select(Row))[0]).Single(s => s.Name == "gPCFileSysPath").Sensitive);
    }

    [Fact]
    public void Copy_and_preview_do_not_carry_encoded_content()
    {
        var e = Events("1", DateTime.UtcNow, "new", 1, [F("x.txt", "tajne"u8.ToArray())], name: "Tajna zasada")[0];
        var x = GpoContent.StripXml(e.Xml, true); Assert.DoesNotContain("Tajna", x); Assert.DoesNotContain(e.Data["Data9"], x); Assert.DoesNotContain(e.Data["Data9"], GpoContent.StripData(JsonSerializer.Serialize(e.Data, Json.Options)));
    }
}

public abstract partial class StoreContract
{
    [SkippableFact]
    public async Task Gpo_content_change_raises_an_alert_with_the_setting_and_the_author()
    {
        var s = await Create(); var now = Now(); var engine = Engine(s.Panel);
        await Sync(s, "contoso.test", "S-1-5-21-1-1-1", new DirectoryObject { Guid = "dc1", Type = "computer", SamName = "CONTOSO-DC01$", Name = "CONTOSO-DC01", Dn = "CN=CONTOSO-DC01,DC=contoso,DC=test", Uac = 532480 });
        object[] A(byte v) => [GpoTests.F(@"Machine\Registry.pol", GpoTests.Pol((@"Software\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", 4, [v, 0, 0, 0])))];
        var edit = E(900, now.AddMinutes(-30), 5136) with { Domain = "contoso.test", Category = Categories.Gpo, ObjectDn = GpoTests.Dn.ToUpperInvariant(), Attribute = "versionNumber", AttributeValue = "2", ValueChange = "added", ActorName = "jan", ActorSid = "S-1-5-21-1-1-1-1105", ActorDomain = "CONTOSO", CorrelationId = "wersja" };
        await s.Ingest.InsertAsync([.. GpoTests.Events("g1", now.AddHours(-1), "baseline", 1, A(0), record: 10), edit, .. GpoTests.Events("g2", now.AddMinutes(-20), "changed", 2, A(1), 2, 20)], default);
        await engine.RunAsync(now, default);
        var a = Assert.Single(await s.Panel.AlertsAsync(Contoso, "open", null, 50, default), x => x.Rule is "gpo_sensitive" or "gpo_bypass"); Assert.Equal("gpo_sensitive", a.Rule); Assert.Contains("DisableAntiSpyware: 0 → 1", a.Details); Assert.Contains(@"CONTOSO\jan", a.Details);
        // ta sama wersja, inna treść; do tego wpis podstawiony przez komputer, który nie jest kontrolerem
        var fake = GpoTests.Events("g4", now.AddMinutes(-5), "changed", 2, A(9), record: 40).Select(e => e with { Computer = "WS01.contoso.test" });
        await s.Ingest.InsertAsync([.. GpoTests.Events("g3", now.AddMinutes(-10), "changed", 2, A(5), record: 30), .. fake], default); await engine.RunAsync(now, default);
        var b = Assert.Single(await s.Panel.AlertsAsync(Contoso, "open", null, 50, default), x => x.Rule == "gpo_bypass"); Assert.Equal("critical", b.Severity); Assert.Contains("1 → 5", b.Details); Assert.DoesNotContain("jan", b.Details); Assert.Null(b.SubjectSid);
        Assert.Equal(4, (await s.Panel.GpoContentAsync("contoso.test", GpoTests.Dn, now, 100, default)).Count(x => x.Computer.StartsWith("CONTOSO-DC01")));
    }
}
