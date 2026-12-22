using System.Net;
using ADMonitoring.Agent;
using ADMonitoring.Core;
using ADMonitoring.Server;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace ADMonitoring.Tests;

/// <summary>Błędy z audytu 1.5.0, które nie potrzebują bazy.</summary>
public sealed class RegressionTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("admon").FullName;
    public void Dispose() => Directory.Delete(_dir, true);
    private string[] Files(string sub) => Directory.GetFiles(Path.Combine(_dir, sub));
    private static EventBatch Batch(int n) => new("a", Guid.NewGuid(), [.. Enumerable.Range(1, n).Select(i => EventParser.Parse(ParserTests.Xml(4728), new())! with { RecordId = i })]);

    private sealed class NoLog : IEventLogSource
    {
        public IEnumerable<LogEntry> ReadLive(long a) => []; public long? NewestLiveId() => null; public IReadOnlyList<string> Archives() => []; public (long, long)? ArchiveRange(string a) => null; public IEnumerable<LogEntry> ReadArchive(string a, long f, long x) => [];
    }
    private sealed class Server(Func<string, HttpStatusCode> answer) : HttpMessageHandler
    {
        public readonly List<string> Bodies = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            var p = r.RequestUri!.AbsolutePath; if (p.EndsWith("/status")) lock (Bodies) Bodies.Add(r.Content!.ReadAsStringAsync(ct).Result);
            await Task.Yield(); return new(answer(p)) { Content = new StringContent("x") };
        }
    }
    private async Task<Server> Send(Spool spool, Func<string, HttpStatusCode> answer, Func<Server, bool> until)
    {
        var o = Options.Create(new AgentOptions { ServerUrl = new("https://x/") }); var srv = new Server(answer);
        using var w = new SendWorker(spool, new Collector(new NoLog(), spool, o, NullLogger<Collector>.Instance), new HttpClient(srv), o, NullLogger<SendWorker>.Instance);
        await w.StartAsync(default); for (var i = 0; i < 60 && !until(srv); i++) await Task.Delay(100); await w.StopAsync(default); return srv;
    }

    [Fact]
    public async Task Failing_status_does_not_stop_batches()
    {
        var s = new Spool(_dir, long.MaxValue); s.Enqueue(Batch(1)); s.Enqueue(Batch(1));
        await Send(s, p => p.EndsWith("/status") ? HttpStatusCode.InternalServerError : HttpStatusCode.OK, _ => s.Size().Count == 0);
        Assert.Equal(0, s.Size().Count);
    }

    [Fact]
    public async Task Rejected_batch_is_counted_also_after_restart()
    {
        var s = new Spool(_dir, long.MaxValue); s.Enqueue(Batch(7));
        await Send(s, p => p.EndsWith("/batch") ? HttpStatusCode.BadRequest : HttpStatusCode.OK, _ => s.Size().Count == 0);
        var again = await Send(new Spool(_dir, long.MaxValue), _ => HttpStatusCode.OK, x => x.Bodies.Count > 0);
        Assert.Contains("\"rejectedEvents\":7", again.Bodies[0]);
    }

    [Fact]
    public void Rejected_files_are_never_overwritten()
    {
        for (var i = 0; i < 2; i++) { var s = new Spool(_dir, long.MaxValue); s.Enqueue(Batch(1 + i)); s.Reject(s.Oldest()!); s.RejectEvent(5, "<x" + i + "/>"); }
        Assert.Equal(4, Files("rejected").Where(f => !f.EndsWith(".json")).Count());
    }

    [Fact]
    public void Signed_out_session_stays_ended_after_restart()
    {
        var e = new EndedSessions(_dir, TimeSpan.FromHours(1)); e.Add("a"); Assert.True(e.Contains("a")); Assert.False(e.Contains("b"));
        Assert.True(new EndedSessions(_dir, TimeSpan.FromHours(1)).Contains("a"));
        var old = new EndedSessions(_dir, TimeSpan.FromHours(-1)); old.Add("c"); old.Add("d"); Assert.False(old.Contains("c"));
    }

    [Fact]
    public void Wildcards_do_not_hang_on_long_values()
    {
        var sw = System.Diagnostics.Stopwatch.StartNew(); Assert.False(RuleMatcher.Like(new string('a', 3000) + "!", "a*a*a*a*b"));
        Assert.True(sw.ElapsedMilliseconds < 500, $"{sw.ElapsedMilliseconds} ms");
        Assert.True(RuleMatcher.Like("CONTOSO\\Jan\nX", "contoso*jan*")); Assert.True(RuleMatcher.Like("abcabc", "*abc")); Assert.False(RuleMatcher.Like("ab", "ab*b")); Assert.True(RuleMatcher.Like("", "*")); Assert.True(RuleMatcher.Like("aXbXc", "a*b*c")); Assert.False(RuleMatcher.Like("xabc", "abc*"));
    }

    [Fact]
    public void Sddl_sees_write_all_hex_masks_and_owner_but_not_reading_members()
    {
        const string b = "O:DAG:DAD:AI(A;;GA;;;SY)"; const string u = "S-1-5-21-1-1105"; const string d = "S-1-5-21-1";
        foreach (var ace in new[] { $"(A;;RPWP;;;{u})", $"(A;;0xf01ff;;;{u})", $"(A;;0x40000;;;{u})", $"(A;;0x100;;;{u})", $"(OA;;WP;bf9679c0-0de6-11d0-a285-00aa003049e2;;{u})", $"(OA;;SW;bf9679c0-0de6-11d0-a285-00aa003049e2;;{u})" }) Assert.True(Assert.Single(Sddl.Diff(b, b + ace, d)).Critical, ace);
        foreach (var ace in new[] { "(OA;;RP;bf9679c0-0de6-11d0-a285-00aa003049e2;;AU)", $"(A;;0x20094;;;{u})", $"(OA;;WP;bf967950-0de6-11d0-a285-00aa003049e2;;{u})" }) Assert.False(Assert.Single(Sddl.Diff(b, b + ace, d)).Critical, ace);
        var o = Assert.Single(Sddl.Diff(b, b.Replace("O:DA", "O:" + u), d)); Assert.True(o.Critical); Assert.Equal(u, o.Trustee);
        Assert.Equal("S-1-5-21-1-512", Assert.Single(Sddl.Diff(b.Replace("O:DA", "O:" + u), b, d)).Trustee);
    }

    [Theory]
    [InlineData("description", "haslo=Zima2026 Kowalski", "Zima2026")]
    [InlineData("description", "{Zima2026}", "Zima2026")]
    [InlineData("telephoneNumber", "600123456", "600123456")]
    [InlineData("employeeID", "85010112345", "85010112345")]
    [InlineData("extensionAttribute1", "Jan Kowalski", "Kowalski")]
    [InlineData("firmaNumerPracownika", "4711", "4711")]
    [InlineData("userPrincipalName", "jan.kowalski@contoso.test", "kowalski")]
    [InlineData("homeDirectory", @"\\srv1\domowe\jkowalski", "jkowalski")]
    public void Anonymizer_hides_every_value_that_is_not_technical(string attr, string value, string leak)
    {
        var x = System.Xml.Linq.XDocument.Parse(ParserTests.Xml(5136));
        foreach (var d in x.Descendants().Where(e => e.Name.LocalName == "Data")) { if (d.Attribute("Name")?.Value == "AttributeLDAPDisplayName") d.Value = attr; if (d.Attribute("Name")?.Value == "AttributeValue") d.Value = value; }
        var (xml, msg) = new Anonymizer(new byte[32], []).Anonymize(x.ToString(), $"Attribute:\n\tLDAP Display Name:\t{attr}\n\tValue:\t{value}\n");
        Assert.DoesNotContain(leak, xml); Assert.DoesNotContain(leak, msg); Assert.Contains("5136", xml); Assert.Contains(attr, xml);
    }

    [Theory]
    [InlineData("userAccountControl", "512")]
    [InlineData("groupType", "-2147483646")]
    public void Anonymizer_keeps_technical_values(string attr, string value)
    {
        var x = System.Xml.Linq.XDocument.Parse(ParserTests.Xml(5136));
        foreach (var d in x.Descendants().Where(e => e.Name.LocalName == "Data")) { if (d.Attribute("Name")?.Value == "AttributeLDAPDisplayName") d.Value = attr; if (d.Attribute("Name")?.Value == "AttributeValue") d.Value = value; }
        Assert.Contains($">{value}<", new Anonymizer(new byte[32], []).Anonymize(x.ToString(), null).Xml);
    }

    [Fact]
    public void Custom_rule_with_nulls_is_refused()
    {
        foreach (var m in new[] { """{"eventIds":[1],"fields":[{"field":"computer","op":"contains","value":null}]}""", """{"eventIds":null}""", """{"eventIds":[1],"actor":{"is":[null]}}""", """{"eventIds":[1],"target":{"inGroups":[{"sid":null,"name":"x"}]}}""", """{"eventIds":[1],"computers":null}""", "null" })
            Assert.NotNull(CustomRules.Validate(System.Text.Json.JsonSerializer.Deserialize<CustomRule>($$"""{"name":"x","severity":"low","match":{{m}}}""", Json.Options)!));
    }
}
