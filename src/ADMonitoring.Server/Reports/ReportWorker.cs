using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Co minutę tworzy raporty za zakończone okresy i wysyła je pocztą. Po przerwie nadrabia także starsze okresy, po jednym na przebieg.</summary>
public sealed class ReportWorker(IPanelStore store, ReportBuilder builder, NotifyChannels channels, NotifySender sender, MonitoredDomains domains, StorageGate gate, ILogger<ReportWorker> log) : BackgroundService
{
    public const string Prefix = "report.";
    private const int MaxAttempts = 12;
    private readonly Dictionary<string, DateTime> _failed = [];

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            if (gate.Ready) try { await RunAsync(DateTime.UtcNow, TimeZoneInfo.Local, await domains.AllAsync(ct), ct); } catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogError(ex, "Raporty: błąd, ponowienie za chwilę."); }
            try { await Task.Delay(TimeSpan.FromMinutes(1), ct); } catch (OperationCanceledException) { return; }
        }
    }

    public static async Task<IReadOnlyList<ReportDefinition>> DefinitionsAsync(IPanelStore store, CancellationToken ct) =>
        [.. (await store.SettingsAsync(ct)).Where(s => s.Key.StartsWith(Prefix, StringComparison.Ordinal)).Select(s => { try { return JsonSerializer.Deserialize<ReportDefinition>(s.Value, Json.Options); } catch (JsonException) { return null; } }).OfType<ReportDefinition>().OrderBy(d => d.Name)];

    public async Task RunAsync(DateTime now, TimeZoneInfo zone, IReadOnlyCollection<string> known, CancellationToken ct)
    {
        var defs = await DefinitionsAsync(store, ct);
        foreach (var d in defs.Where(d => d.Enabled && (!_failed.TryGetValue(d.Id, out var next) || next <= now)))
        {
            var have = (await store.ReportPeriodsAsync(d.Id, ct)).Select(x => DateTime.SpecifyKind(x, DateTimeKind.Utc)).ToHashSet(); var due = d.Due(now, zone).Where(p => !have.Contains(p.From)).ToList(); if (due.Count == 0) continue;
            var doms = d.Domains.Length == 0 ? known : [.. known.Intersect(d.Domains, StringComparer.OrdinalIgnoreCase)]; if (doms.Count == 0) continue;
            try
            {
                var (run, files) = await builder.BuildAsync(d, due[0].From, due[0].To, doms, "harmonogram", true, true, doms.Count == known.Count, now, ct);
                await store.AddReportAsync(run, files, ct, d.ChannelId is not null && d.Recipients.Length > 0 ? new() { RunId = run.Id, Status = "pending", UpdatedAt = now.AddHours(-1) } : null);
                _failed.Remove(d.Id); log.LogInformation("Raport {Name} za {From:yyyy-MM-dd} gotowy ({Id}).", d.Name, due[0].From, run.Id);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested) { _failed[d.Id] = now.AddMinutes(15); log.LogError(ex, "Raport {Name}: nie udało się utworzyć, ponowienie za 15 minut.", d.Name); }
        }

        foreach (var v in (await store.PendingDeliveriesAsync(ct)).Where(v => v.UpdatedAt <= now.AddMinutes(-Math.Min(60, 5 * v.Attempts))))
        {
            if (await store.ReportAsync(v.RunId, ct) is not { } r) continue;
            if (r.CreatedAt < now.AddDays(-7)) { await store.SaveDeliveryAsync(v with { Status = "failed", Error = $"minęło 7 dni, bez dalszych prób{(v.Error is null ? "" : $"; ostatni błąd: {v.Error}")}".Clip(500), UpdatedAt = now }, ct); continue; }
            var d = defs.FirstOrDefault(x => x.Id == r.DefinitionId); string? error = null;
            try
            {
                var ch = d?.ChannelId is null ? null : (await channels.AllAsync(ct)).FirstOrDefault(x => x.Id == d.ChannelId && x.Type == "email"); if (ch is null) throw new InvalidOperationException("nie ma już kanału e-mail albo definicji raportu");
                await SendAsync(channels.Open(ch), d!, r, ct);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested && ex is not System.Data.Common.DbException) { error = NotifySender.One(ex.GetBaseException().Message).Clip(500); log.LogWarning("Raport {Name}: wysyłka nieudana: {Error}", r.Name, error); }
            await store.SaveDeliveryAsync(v with { Status = error is null ? "sent" : v.Attempts + 1 >= MaxAttempts ? "failed" : "pending", Attempts = v.Attempts + 1, Error = error, UpdatedAt = now }, ct);
        }
    }

    private sealed record Line(string Id, string Title, int Rows, bool Truncated, int Attention, string? AttentionText);
    private async Task SendAsync(ReadyChannel ch, ReportDefinition d, ReportRun r, CancellationToken ct)
    {
        var en = r.Language == "en"; static string E(string? s) => System.Net.WebUtility.HtmlEncode(s ?? ""); var url = $"{sender.BaseUrl}/raporty?run={r.Id}"; var lines = JsonSerializer.Deserialize<List<Line>>(r.Summary, Json.Options)!;
        string Day(DateTime t) => DateTime.SpecifyKind(t, DateTimeKind.Utc).ToLocalTime().ToString("yyyy-MM-dd"); var period = $"{Day(r.PeriodFrom)} – {Day(r.PeriodTo.AddSeconds(-1))}";
        var html = $"<div style=\"font:14px/1.5 Segoe UI,Arial,sans-serif;color:#1c1c1a\"><p><b>{E(r.Name)}</b><br>{period}<br>{E(r.Domains.Replace(",", ", "))}</p><table style=\"border-collapse:collapse\">" + string.Concat(lines.Select(l => $"<tr><td style=\"padding:3px 14px 3px 0\">{E(l.Title)}</td><td style=\"padding:3px 14px 3px 0\">{l.Rows}{(l.Truncated ? "+" : "")}</td><td style=\"padding:3px 0;color:#a32020\">{(l.Attention > 0 ? $"{l.Attention} {E(l.AttentionText)}" : "")}</td></tr>")) + $"</table><p><a href=\"{E(url)}\">{(en ? "Open and sign in the panel" : "Otwórz i podpisz w panelu")}</a></p></div>";
        var text = $"{r.Name}\r\n{period}\r\n\r\n" + string.Join("\r\n", lines.Select(l => $"{l.Title}: {l.Rows}{(l.Attention > 0 ? $" ({l.Attention} {l.AttentionText})" : "")}")) + $"\r\n\r\n{url}\r\n";
        IReadOnlyList<Attachment> files = []; if (d.Attach && await store.ReportFilesAsync(r.Id, ct) is { } f) files = [new($"{r.Id}.html", "text/html", f.Html), new($"{r.Id}-csv.zip", "application/zip", f.Csv)];
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct); limit.CancelAfter(TimeSpan.FromMinutes(2));
        await NotifySender.MailAsync(ch, d.Recipients, $"{r.Name}, {period}", html, text, files, limit.Token);
    }
}
