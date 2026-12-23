using System.Text;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using ADMonitoring.Core;
using ADMonitoring.Server;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging.Abstractions;

namespace ADMonitoring.Tests;

/// <summary>Serwer TCP na losowym porcie: zapisuje, co dostał, i odpowiada jak SMTP, HTTP albo wcale.</summary>
internal sealed class FakeServer : IAsyncDisposable
{
    private readonly TcpListener _l = new(IPAddress.Loopback, 0); private readonly CancellationTokenSource _stop = new(); private readonly Task _loop;
    public int Port => ((IPEndPoint)_l.LocalEndpoint).Port;
    public List<string> Got { get; } = [];
    public int Status = 200;
    public FakeServer(string kind) { _l.Start(); _loop = Loop(kind); }
    private async Task Loop(string kind)
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient c; try { c = await _l.AcceptTcpClientAsync(_stop.Token); } catch (OperationCanceledException) { return; }
            _ = Task.Run(async () => { using (c) try { await One(kind, c.GetStream()); } catch (IOException) { } });
        }
    }
    private async Task One(string kind, NetworkStream s)
    {
        using var r = new StreamReader(s, Encoding.UTF8); async Task Say(string x) => await s.WriteAsync(Encoding.ASCII.GetBytes(x + "\r\n"));
        if (kind == "tcp") { var all = await r.ReadToEndAsync(); lock (Got) Got.Add(all); return; }
        if (kind == "http")
        {
            var len = 0; var head = new StringBuilder(); string? l;
            while (!string.IsNullOrEmpty(l = await r.ReadLineAsync())) { head.AppendLine(l); if (l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)) len = int.Parse(l[15..]); }
            var body = new StringBuilder(); var b = new char[4096]; while (Encoding.UTF8.GetByteCount(body.ToString()) < len) body.Append(b, 0, await r.ReadAsync(b));
            lock (Got) Got.Add(head + "\n" + body); await Say($"HTTP/1.1 {Status} X\r\nContent-Length: 0\r\nConnection: close\r\n"); return;
        }
        await Say("220 test"); var mail = new StringBuilder();
        while (await r.ReadLineAsync() is { } x)
        {
            if (x.StartsWith("EHLO")) await Say("250 test");
            else if (x == "DATA") { await Say("354 go"); while (await r.ReadLineAsync() is { } d && d != ".") mail.AppendLine(d); lock (Got) Got.Add(mail.ToString()); mail.Clear(); await Say(Status == 200 ? "250 ok" : "554 nie"); }
            else if (x == "QUIT") { await Say("221 bye"); return; }
            else { mail.AppendLine(x); await Say("250 ok"); }
        }
    }
    public async Task<string[]> Wait(int n) { for (var i = 0; i < 100; i++) { lock (Got) if (Got.Count >= n) return [.. Got]; await Task.Delay(50); } lock (Got) return [.. Got]; }
    public async ValueTask DisposeAsync() { _stop.Cancel(); await _loop; _l.Stop(); }
}

public sealed class NotifyTests
{
    internal static readonly NotifySender Sender = new("https://panel.test");
    internal static NotifyChannels Channels(IPanelStore s) => new(s, new EphemeralDataProtectionProvider());
    private static readonly NotifyChannel Mail = new() { Name = "poczta", Type = "email", Host = "smtp.test", Port = 25, Transport = "starttls", From = "a@b.test", To = ["c@d.test"] };
    private static Note N(string title = "Tytuł", string details = "opis") => new("1", "r", "Reguła", "high", "contoso.test", title, details, "jan", new(2026, 12, 1), new(2026, 12, 1), 2, "https://panel.test/alerty?alert=1");

    [Fact]
    public void Secrets_are_encrypted_and_not_reused_for_another_target()
    {
        var c = Channels(null!); var i = Mail with { Auth = "password", User = "u" };
        Assert.NotNull(c.Merge(new(i, null, null, null), null).Error);
        var (a, e) = c.Merge(new(i, "tajne-haslo", null, null), null); Assert.Null(e); Assert.DoesNotContain("tajne", JsonSerializer.Serialize(a)); Assert.Equal("tajne-haslo", c.Open(a!).Password);
        Assert.Equal("tajne-haslo", c.Open(c.Merge(new(i with { Name = "inna" }, "", null, null), a).Channel!).Password);
        foreach (var x in new[] { i with { Host = "zly.test" }, i with { User = "x" }, i with { Port = 26 } }) Assert.NotNull(c.Merge(new(x, null, null, null), a).Error);
        Assert.NotNull(c.Merge(new(i with { Transport = "none" }, "x", null, null), null).Error);       // hasło otwartym tekstem
        var hook = new NotifyChannel { Name = "h", Type = "webhook", Format = "generic" };
        foreach (var bad in new[] { "http://a.test/x", "ftp://a.test", "https://u:p@a.test/", "nic" }) Assert.NotNull(c.Merge(new(hook, null, bad, null), null).Error);
        var w = c.Merge(new(hook, null, "https://a.test/sekret", "klucz"), null).Channel!; Assert.DoesNotContain("sekret", JsonSerializer.Serialize(w)); Assert.Equal("https://a.test/…", c.UrlHint(w));
        Assert.Equal("klucz", c.Open(c.Merge(new(hook, null, null, null), w).Channel!).Key); Assert.Null(c.Merge(new(hook, null, "https://b.test/", null), w).Channel!.KeyCipher);
        Assert.NotNull(c.Merge(new(Mail with { To = ["zly adres\r\nBcc: x@y"] }, null, null, null), null).Error); Assert.NotNull(c.Merge(new(Mail with { From = "" }, null, null, null), null).Error);
        // nie da się przenieść sekretu z jednego rodzaju kanału do drugiego
        Assert.NotNull(c.Merge(new(hook, null, null, null), a).Error);
    }

    [Fact]
    public void Text_from_directory_cannot_break_the_message()
    {
        var evil = "Jan\r\nBcc: x@y.test <script>|]\"=\\ *a* <!channel>";
        var n = Sender.Note(new Alert { Id = "1", Rule = "r", Severity = "critical", Domain = "d", Title = evil, Details = evil, SubjectName = evil }, false, "R");
        var (s, h, _) = Sender.MailBody([n], false); Assert.DoesNotContain('\n', s); Assert.DoesNotContain("<script>", h);
        foreach (var f in new[] { "generic", "teams", "slack" }) JsonDocument.Parse(Sender.WebhookBody(f, [n], true));
        Assert.DoesNotContain("<!channel>", JsonDocument.Parse(Sender.WebhookBody("slack", [n], false)).RootElement.GetProperty("text").GetString());
        Assert.Contains("\\*a\\*", JsonDocument.Parse(Sender.WebhookBody("teams", [n], false)).RootElement.GetProperty("attachments")[0].GetProperty("content").GetProperty("body")[0].GetProperty("text").GetString());
        var sd = NotifySender.SyslogLine(n, "rfc5424", "h"); Assert.StartsWith("<82>1 ", sd); Assert.DoesNotContain('\n', sd); Assert.Contains("\\]\\\"", sd);
        var cef = NotifySender.SyslogLine(n, "cef", "h"); Assert.Contains("\\|", cef.Split("CEF:0")[1]); Assert.Contains("\\=", cef);
        Assert.Contains("Nowe alerty: 60", Sender.MailBody([.. Enumerable.Repeat(n, 60)], false).Subject); Assert.Contains("i 10 kolejnych", Sender.MailBody([.. Enumerable.Repeat(n, 60)], false).Text);
    }

    [Fact]
    public async Task Messages_reach_mail_webhook_and_syslog()
    {
        await using var smtp = new FakeServer("smtp"); await using var http = new FakeServer("http"); await using var tcp = new FakeServer("tcp");
        await Sender.SendAsync(new(Mail with { Host = "127.0.0.1", Port = smtp.Port, Transport = "none" }, null, null, null), [N()], default);
        var m = (await smtp.Wait(1))[0]; Assert.Contains("RCPT TO:<c@d.test>", m); Assert.Contains("text/html", m); Assert.Contains("Auto-Submitted: auto-generated", m);
        var hook = new ReadyChannel(new() { Type = "webhook", Format = "generic" }, null, new($"http://127.0.0.1:{http.Port}/x"), "klucz"); await Sender.SendAsync(hook, [N()], default);
        var got = (await http.Wait(1))[0].ReplaceLineEndings("\n"); var body = got[(got.LastIndexOf("\n\n") + 2)..]; string Head(string n) => got.Split('\n').First(l => l.StartsWith(n, StringComparison.OrdinalIgnoreCase)).Split(": ")[1];
        Assert.Equal("Tytuł", JsonDocument.Parse(body).RootElement.GetProperty("alerts")[0].GetProperty("title").GetString());
        Assert.Equal("sha256=" + NotifySender.Signature("klucz", Head("X-ADMonitoring-Timestamp"), Encoding.UTF8.GetBytes(body)), Head("X-ADMonitoring-Signature"));
        http.Status = 302; await Assert.ThrowsAsync<HttpRequestException>(() => Sender.SendAsync(hook, [N()], default));       // przekierowania nie śledzimy
        await Sender.SendAsync(new(new() { Type = "syslog", Host = "127.0.0.1", Port = tcp.Port, Transport = "tcp", Format = "rfc5424" }, null, null, null), [N("ą"), N("b")], default);
        var raw = Encoding.UTF8.GetBytes((await tcp.Wait(1))[0]); var len = int.Parse(Encoding.ASCII.GetString(raw).Split(' ')[0]); var at = len.ToString().Length + 1; Assert.Equal((byte)' ', raw[at + len + raw[(at + len)..].AsSpan().IndexOf((byte)' ')]); Assert.Contains("ą. opis", Encoding.UTF8.GetString(raw, at, len));
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)); await Sender.SendAsync(new(new() { Type = "syslog", Host = "127.0.0.1", Port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port, Transport = "udp", Format = "cef" }, null, null, null), [N()], default);
        Assert.Contains("CEF:0|ADMonitoring|", Encoding.UTF8.GetString((await udp.ReceiveAsync(new CancellationTokenSource(5000).Token)).Buffer));
    }
}

public abstract partial class StoreContract
{
    private static Alert Al(string id, DateTime now, string severity = "high", string rule = "log_cleared", string domain = "contoso.test") => new() { Id = id, DedupeKey = id, Rule = rule, Severity = severity, Domain = domain, Title = "Alert " + id, Details = "d", FirstEvent = now, LastEvent = now, EventCount = 1, CreatedAt = now, UpdatedAt = now };
    private static NotifyWorker Worker(IPanelStore s, NotifyChannels c) => new(s, c, NotifyTests.Sender, new StorageGate(_ => Task.FromResult(true), null, NullLogger<StorageGate>.Instance), NullLogger<NotifyWorker>.Instance);

    [SkippableFact]
    public async Task Each_alert_is_notified_once_per_channel_and_again_after_reopening()
    {
        var s = await Create(); var now = Now(); await using var srv = new FakeServer("smtp"); var ch = NotifyTests.Channels(s.Panel); var w = Worker(s.Panel, ch);
        await ch.SaveAsync(new() { Id = "n-1", Name = "a", Type = "email", Host = "127.0.0.1", Port = srv.Port, Transport = "none", From = "a@b.test", To = ["c@d.test"], MinSeverity = "high", Domains = ["contoso.test"], Rules = ["log_cleared"], Since = now.AddMinutes(-1) }, "t", default);
        await s.Panel.RaiseAlertAsync(Al("stary", now.AddHours(-2)), default);
        foreach (var a in new[] { Al("1", now), Al("nisko", now, "medium"), Al("inna", now, rule: "gpo_changed"), Al("obca", now, domain: "fabrikam.test") }) await s.Panel.RaiseAlertAsync(a, default);
        await w.RunAsync(now, default); await w.RunAsync(now.AddSeconds(15), default); Assert.Contains("Alert 1", Decode(Assert.Single(await srv.Wait(1))));
        await s.Panel.UpdateAlertAsync("1", "closed", "ja", new() { Id = "n", AlertId = "1", Author = "ja", Status = "closed", CreatedAt = now }, default);
        await s.Panel.RaiseAlertAsync(Al("2", now.AddMinutes(5)) with { DedupeKey = "1" }, default);
        await w.RunAsync(now.AddMinutes(5), default); await w.RunAsync(now.AddMinutes(6), default); Assert.Equal(2, (await srv.Wait(2)).Length);
        for (var i = 10; i < 30; i++) await s.Panel.RaiseAlertAsync(Al(i.ToString(), now.AddMinutes(7)), default);
        await w.RunAsync(now.AddMinutes(7), default); Assert.Equal(3, (await srv.Wait(3)).Length);       // zalew: jedna wiadomość
        Assert.Equal(22, Assert.Single(await s.Panel.NotificationStateAsync(default)).Count);
    }
    private static string Decode(string mail) { try { return mail + Encoding.UTF8.GetString(Convert.FromBase64String(string.Concat(mail.ReplaceLineEndings("\n").Split("\n\n").Where(p => p.Length > 100 && !p.Contains(' ')).Select(p => p.Replace("\n", "")).Take(1)))); } catch (FormatException) { return mail; } }

    [SkippableFact]
    public async Task Broken_channel_retries_raises_an_alert_and_catches_up()
    {
        var s = await Create(); var now = Now(); await using var srv = new FakeServer("http") { Status = 500 }; await using var log = new FakeServer("tcp"); var ch = NotifyTests.Channels(s.Panel); var w = Worker(s.Panel, ch);
        var hook = ch.Merge(new(new() { Name = "h", Type = "webhook", Format = "generic", MinSeverity = "low" }, null, "https://127.0.0.1/", null), null).Channel!;
        // test używa http; walidacja przy zapisie wymaga https, więc podmieniamy zaszyfrowany adres
        var p = new EphemeralDataProtectionProvider(); ch = new(s.Panel, p); w = Worker(s.Panel, ch);
        await ch.SaveAsync(hook with { Id = "n-h", Since = now.AddMinutes(-1), UrlCipher = p.CreateProtector("ADMonitoring.Notify").Protect($"http://127.0.0.1:{srv.Port}/") }, "t", default);
        await ch.SaveAsync(new() { Id = "n-s", Name = "s", Type = "syslog", Host = "127.0.0.1", Port = log.Port, Transport = "tcp", Format = "cef", MinSeverity = "low", Since = now.AddMinutes(-1) }, "t", default);
        await s.Panel.RaiseAlertAsync(Al("1", now), default);
        await w.RunAsync(now, default); await w.RunAsync(now.AddSeconds(15), default); Assert.Single(await srv.Wait(1));       // przerwa między próbami
        await w.RunAsync(now.AddMinutes(1), default); await w.RunAsync(now.AddMinutes(3), default);
        Assert.Contains(await s.Panel.AlertsAsync(Contoso, "open", null, 10, default), a => a.Rule == "notify_failed" && a.Details.Contains("500"));
        await w.RunAsync(now.AddMinutes(3).AddSeconds(15), default); Assert.Equal(2, (await log.Wait(2)).Length);       // sprawny kanał dostał też alert o awarii
        srv.Status = 200; var before = srv.Got.Count; await w.RunAsync(now.AddMinutes(10), default); Assert.Equal(before + 2, (await srv.Wait(before + 2)).Length);
        Assert.DoesNotContain(await s.Panel.NotificationStateAsync(default), x => x.Status == "pending");
        await s.Panel.SaveNotificationsAsync([Al("1", now) with { OpenedAt = now }], "n-x", "pending", "x", now, default); await s.Panel.ExpireNotificationsAsync(now.AddMinutes(1), now, default); Assert.Contains(await s.Panel.NotificationStateAsync(default), x => x is { Channel: "n-x", Status: "failed", Error: "x" });
    }
}
