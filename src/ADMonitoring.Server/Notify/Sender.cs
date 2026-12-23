using System.Globalization;
using System.Net;
using System.Net.Mail;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Alert w postaci do wysłania, w języku kanału.</summary>
public sealed record Note(string Id, string Rule, string RuleTitle, string Severity, string Domain, string Title, string Details, string? Subject, DateTime FirstEvent, DateTime LastEvent, int Events, string Url);
public sealed record Attachment(string Name, string ContentType, byte[] Content);

/// <summary>Wysyłka. Błąd to zawsze wyjątek; komunikat trafia do panelu, więc nie zawiera sekretów ani treści odpowiedzi serwera.</summary>
public sealed class NotifySender(string baseUrl)
{
    // bez przekierowań: adres jest sprawdzany przy zapisie, a nie po drodze
    private static readonly HttpClient Http = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(5) }) { Timeout = TimeSpan.FromSeconds(30) };
    private static readonly JsonSerializerOptions Plain = new(JsonSerializerDefaults.Web) { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    public string BaseUrl => baseUrl;
    public const int DigestFrom = 6, DigestRows = 50;

    public static string Sev(string s, bool en) => s switch { "critical" => en ? "Critical" : "Krytyczny", "high" => en ? "High" : "Wysoki", "medium" => en ? "Medium" : "Średni", _ => en ? "Low" : "Niski" };
    public Note Note(Alert a, bool en, string ruleTitle) => new(a.Id, a.Rule, One(ruleTitle), a.Severity, a.Domain, One(en ? a.TitleEn ?? a.Title : a.Title), One(en ? a.DetailsEn ?? a.Details : a.Details), a.SubjectName is null ? null : One(a.SubjectName), a.FirstEvent, a.LastEvent, a.EventCount, $"{baseUrl}/alerty?alert={a.Id}");
    /// <summary>Nazwy z AD mogą zawierać znaki sterujące; w temacie, syslogu i nagłówkach nie mają prawa się pojawić.</summary>
    internal static string One(string s) => new string([.. s.Select(c => char.IsControl(c) || c is '\u2028' or '\u2029' ? ' ' : c)]).Trim();

    /// <summary>Co idzie w jednej wiadomości: zwykle jeden alert, a przy zalewie jedna lista zamiast dziesiątek osobnych.</summary>
    public static IEnumerable<IReadOnlyList<Alert>> Messages(string type, IReadOnlyList<Alert> alerts) => type == "syslog" || alerts.Count >= DigestFrom ? [alerts] : alerts.Select(a => (IReadOnlyList<Alert>)[a]);

    /// <summary>Jedna wiadomość e-mail lub webhook ze wszystkimi alertami; syslog: osobna linia na alert.</summary>
    public async Task SendAsync(ReadyChannel r, IReadOnlyList<Note> notes, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct); limit.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            if (r.C.Type == "syslog") { await Syslog(r.C, notes, limit.Token); return; }
            if (r.C.Type == "email") { var (s, h, t) = MailBody(notes, r.C.Language == "en"); await MailAsync(r, r.C.To, s, h, t, [], limit.Token); }
            else await Webhook(r, notes, limit.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new TimeoutException("serwer nie odpowiedział w 30 s"); }
    }

    private static string When(DateTime t) => DateTime.SpecifyKind(t, DateTimeKind.Utc).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    internal (string Subject, string Html, string Text) MailBody(IReadOnlyList<Note> notes, bool en)
    {
        string E(string? s) => WebUtility.HtmlEncode(s ?? "");
        var one = notes.Count == 1 ? notes[0] : null;
        var worst = notes.MaxBy(n => Array.IndexOf(NotifyChannels.Severities, n.Severity))!.Severity;
        var subject = one is not null ? $"[{Sev(one.Severity, en)}] {one.Title} ({one.Domain})" : en ? $"[{Sev(worst, en)}] {notes.Count} new alerts" : $"[{Sev(worst, en)}] Nowe alerty: {notes.Count}";
        var h = new StringBuilder("<div style=\"font:14px/1.5 Segoe UI,Arial,sans-serif;color:#1c1c1a\">"); var t = new StringBuilder();
        foreach (var n in notes.Take(DigestRows))
        {
            h.Append($"<p style=\"margin:0 0 14px\"><b>{E(n.Title)}</b><br>{E(Sev(n.Severity, en))} · {E(n.RuleTitle)} · {E(n.Domain)}<br>{E(n.Details)}<br><span style=\"color:#666\">{When(n.FirstEvent)}{(n.LastEvent > n.FirstEvent ? " – " + When(n.LastEvent) : "")}, {(en ? "events" : "zdarzeń")}: {n.Events}</span><br><a href=\"{E(n.Url)}\">{(en ? "Open the alert" : "Otwórz alert")}</a></p>");
            t.Append($"{n.Title}\r\n{Sev(n.Severity, en)} · {n.RuleTitle} · {n.Domain}\r\n{n.Details}\r\n{When(n.FirstEvent)}, {(en ? "events" : "zdarzeń")}: {n.Events}\r\n{n.Url}\r\n\r\n");
        }
        if (notes.Count > DigestRows) { var more = en ? $"and {notes.Count - DigestRows} more in the panel: {baseUrl}/alerty" : $"i {notes.Count - DigestRows} kolejnych w panelu: {baseUrl}/alerty"; h.Append($"<p>{E(more)}</p>"); t.Append(more); }
        return (subject.Clip(200), h.Append("</div>").ToString(), t.ToString());
    }

    public static async Task MailAsync(ReadyChannel r, IReadOnlyList<string> to, string subject, string html, string text, IReadOnlyList<Attachment> files, CancellationToken ct)
    {
        using var m = new MailMessage { From = new(r.C.From!, "ADMonitoring"), Subject = One(subject), SubjectEncoding = Encoding.UTF8, BodyEncoding = Encoding.UTF8, Body = text };
        foreach (var x in to) m.To.Add(x);
        m.Headers.Add("Auto-Submitted", "auto-generated");
        m.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(html, Encoding.UTF8, "text/html"));
        foreach (var f in files) m.Attachments.Add(new(new MemoryStream(f.Content), f.Name, f.ContentType));
        using var c = new SmtpClient(r.C.Host, r.C.Port) { EnableSsl = r.C.Transport == "starttls", DeliveryMethod = SmtpDeliveryMethod.Network, UseDefaultCredentials = false };
        if (r.C.Auth == "service") c.UseDefaultCredentials = true; else if (r.C.Auth == "password") c.Credentials = new NetworkCredential(r.C.User, r.Password);
        await c.SendMailAsync(m, ct);
    }

    internal string WebhookBody(string format, IReadOnlyList<Note> notes, bool en)
    {
        var head = notes.Count == 1 ? $"[{Sev(notes[0].Severity, en)}] {notes[0].Title}" : en ? $"{notes.Count} new alerts" : $"Nowe alerty: {notes.Count}";
        // Teams i Slack mają własne znaczniki; nazwy z AD nie mogą ich udawać
        static string Md(string s) => new StringBuilder(s).Replace("\\", "\\\\").Replace("*", "\\*").Replace("_", "\\_").Replace("[", "\\[").Replace("]", "\\]").Replace("`", "\\`").ToString();
        static string Slack(string s) => s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");
        var shown = notes.Take(20).ToList(); var more = notes.Count > 20 ? (en ? $"and {notes.Count - 20} more" : $"i {notes.Count - 20} kolejnych") : null;
        return format switch
        {
            "slack" => JsonSerializer.Serialize(new { text = Slack(head) + "\n" + string.Join('\n', shown.Select(n => $"• {Slack(Sev(n.Severity, en))} · {Slack(n.Domain)} · <{n.Url}|{Slack(n.Title).Replace("|", "/")}>\n  {Slack(n.Details).Clip(500)}")) + (more is null ? "" : "\n" + more) }, Plain),
            "teams" => JsonSerializer.Serialize(new
            {
                type = "message",
                attachments = new[] { new { contentType = "application/vnd.microsoft.card.adaptive", content = new Dictionary<string, object>
                {
                    ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json", ["type"] = "AdaptiveCard", ["version"] = "1.4",
                    ["body"] = shown.SelectMany(n => new object[] { new { type = "TextBlock", weight = "bolder", wrap = true, text = Md($"[{Sev(n.Severity, en)}] {n.Title}") }, new { type = "TextBlock", wrap = true, spacing = "none", text = Md($"{n.Domain} · {n.RuleTitle}. {n.Details}").Clip(1000) } }).Concat(more is null ? [] : [(object)new { type = "TextBlock", text = more }]).ToArray(),
                    ["actions"] = new[] { new { type = "Action.OpenUrl", title = en ? "Open in panel" : "Otwórz w panelu", url = notes.Count == 1 ? notes[0].Url : baseUrl + "/alerty" } },
                } } },
            }, Plain),
            _ => JsonSerializer.Serialize(new { source = "ADMonitoring", count = notes.Count, alerts = notes }, Plain),
        };
    }

    private async Task Webhook(ReadyChannel r, IReadOnlyList<Note> notes, CancellationToken ct)
    {
        var body = Encoding.UTF8.GetBytes(WebhookBody(r.C.Format, notes, r.C.Language == "en"));
        using var q = new HttpRequestMessage(HttpMethod.Post, r.Url) { Content = new ByteArrayContent(body) { Headers = { ContentType = new("application/json") { CharSet = "utf-8" } } } };
        if (r.Key is not null)
        {
            // czas w podpisie, żeby odbiorca mógł odrzucić powtórzoną starą wiadomość
            var t = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
            q.Headers.Add("X-ADMonitoring-Timestamp", t); q.Headers.Add("X-ADMonitoring-Signature", "sha256=" + Signature(r.Key, t, body));
        }
        using var a = await Http.SendAsync(q, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!a.IsSuccessStatusCode) throw new HttpRequestException($"odbiorca odpowiedział kodem {(int)a.StatusCode}");
    }
    internal static string Signature(string key, string time, byte[] body) => Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(key), (byte[])[.. Encoding.UTF8.GetBytes(time + "."), .. body]));

    /// <summary>Facility 10 (security/authorization); poziom z ważności alertu.</summary>
    internal static string SyslogLine(Note n, string format, string host)
    {
        var level = n.Severity switch { "critical" => 2, "high" => 3, "medium" => 4, _ => 5 }; string Iso(DateTime t) => DateTime.SpecifyKind(t, DateTimeKind.Utc).ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        var head = $"<{10 * 8 + level}>1 {Iso(n.LastEvent)} {host} ADMonitoring - alert ";
        string Sd(string? v) => (v ?? "").Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("]", "\\]");
        if (format != "cef") return head + $"[alert@32473 id=\"{Sd(n.Id)}\" rule=\"{Sd(n.Rule)}\" severity=\"{Sd(n.Severity)}\" domain=\"{Sd(n.Domain)}\" subject=\"{Sd(n.Subject)}\" events=\"{n.Events}\" url=\"{Sd(n.Url)}\"] {n.Title}. {n.Details}";
        string H(string v) => v.Replace("\\", "\\\\").Replace("|", "\\|"); string X(string? v) => (v ?? "").Replace("\\", "\\\\").Replace("=", "\\=");
        long Ms(DateTime t) => new DateTimeOffset(DateTime.SpecifyKind(t, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
        var sev = n.Severity switch { "critical" => 10, "high" => 8, "medium" => 5, _ => 3 };
        return head + $"- CEF:0|ADMonitoring|ADMonitoring|{typeof(NotifySender).Assembly.GetName().Version?.ToString(3)}|{H(n.Rule)}|{H(n.Title)}|{sev}|externalId={X(n.Id)} start={Ms(n.FirstEvent)} end={Ms(n.LastEvent)} cnt={n.Events} dntdom={X(n.Domain)} duser={X(n.Subject)} cs1Label=url cs1={X(n.Url)} msg={X(n.Details)}";
    }

    private static async Task Syslog(NotifyChannel c, IReadOnlyList<Note> notes, CancellationToken ct)
    {
        var host = Dns.GetHostName(); var lines = notes.Select(n => Encoding.UTF8.GetBytes(SyslogLine(n with { Details = n.Details.Clip(2000), Title = n.Title.Clip(500) }, c.Format, host)));
        if (c.Transport == "udp")
        {
            using var u = new UdpClient(); await u.Client.ConnectAsync(c.Host, c.Port, ct);
            foreach (var l in lines) await u.SendAsync(l, ct);
            return;
        }
        using var t = new TcpClient(); await t.ConnectAsync(c.Host, c.Port, ct);
        await using var raw = t.GetStream(); Stream s = raw; SslStream? tls = null;
        if (c.Transport == "tls") { s = tls = new SslStream(raw); await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = c.Host }, ct); }
        // RFC 6587: długość przed wiadomością, więc nowa linia w treści niczego nie rozdzieli
        foreach (var l in lines) { await s.WriteAsync(Encoding.ASCII.GetBytes($"{l.Length} "), ct); await s.WriteAsync(l, ct); }
        await s.FlushAsync(ct); if (tls is not null) await tls.DisposeAsync();
    }
}
