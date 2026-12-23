using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>
/// Co 15 s wysyła nowe i ponownie otwarte alerty na każdy włączony kanał. Kolejką są same alerty: czego nie ma w tabeli notifications jako wysłane,
/// to jest jeszcze do wysłania, więc restart ani przerwa w łączności niczego nie gubi. Po awarii w pół wysyłki wiadomość może przyjść drugi raz.
/// </summary>
public sealed class NotifyWorker(IPanelStore store, NotifyChannels channels, NotifySender sender, StorageGate gate, ILogger<NotifyWorker> log) : BackgroundService
{
    public static readonly TimeSpan GiveUp = TimeSpan.FromHours(24);
    private readonly Dictionary<string, (int Fails, DateTime Next)> _retry = [];

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            if (gate.Ready) try { await RunAsync(DateTime.UtcNow, ct); } catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogError(ex, "Powiadomienia: błąd, ponowienie za chwilę."); }
            try { await Task.Delay(TimeSpan.FromSeconds(15), ct); } catch (OperationCanceledException) { return; }
        }
    }

    public async Task RunAsync(DateTime now, CancellationToken ct)
    {
        var all = (await channels.AllAsync(ct)).Where(c => c.Enabled).ToList(); if (all.Count == 0) return;
        await store.ExpireNotificationsAsync(now - GiveUp, now, ct);
        // kanały niezależnie: zawieszony serwer poczty nie wstrzymuje syslogu
        var custom = await CustomRules.AllAsync(store, ct);
        await Task.WhenAll(all.Where(c => !_retry.TryGetValue(c.Id, out var r) || r.Next <= now).ToList().Select(c => One(c, custom, now, ct)));
    }

    public static string RuleTitle(string id, IReadOnlyList<CustomRule> custom, bool en) => AlertRules.All.FirstOrDefault(r => r.Id == id)?.Title.For(en) ?? custom.FirstOrDefault(r => r.Id == id)?.Name ?? id;

    private async Task One(NotifyChannel c, IReadOnlyList<CustomRule> custom, DateTime now, CancellationToken ct)
    {
        var from = c.Since > now - GiveUp ? c.Since : now - GiveUp;
        var alerts = await store.AlertsToNotifyAsync(c.Id, from, NotifyChannels.From(c.MinSeverity), c.Rules, c.Domains, 500, ct); if (alerts.Count == 0) return;
        try
        {
            var ready = channels.Open(c); var en = c.Language == "en";
            foreach (var part in NotifySender.Messages(c.Type, alerts))
            {
                await sender.SendAsync(ready, [.. part.Select(a => sender.Note(a, en, RuleTitle(a.Rule, custom, en)))], ct);
                await store.SaveNotificationsAsync(part, c.Id, "sent", null, now, ct); alerts = [.. alerts.Skip(part.Count)];     // wysłanych nie powtarzamy, gdy następna się nie uda
            }
            lock (_retry) if (_retry.Remove(c.Id, out var r) && r.Fails >= 3) log.LogWarning("Powiadomienia: kanał {Name} znowu działa.", c.Name);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is not System.Data.Common.DbException)
        {
            var why = NotifySender.One(ex.GetBaseException().Message).Clip(500); int fails;
            lock (_retry) { fails = _retry.GetValueOrDefault(c.Id).Fails + 1; _retry[c.Id] = (fails, now.AddSeconds(Math.Min(900, 30 * Math.Pow(2, Math.Min(fails, 6) - 1)))); }
            log.LogWarning("Powiadomienia: kanał {Name}, próba {Try}: {Error}", c.Name, fails, why);
            await store.SaveNotificationsAsync(alerts, c.Id, "pending", why, now, ct);
            // alert jest w panelu i na pozostałych kanałach; własna awaria nie może zapętlić tego samego kanału, bo on i tak nie działa
            if (fails == 3 && !((await store.SettingsAsync(ct)).FirstOrDefault(s => s.Key == "rule.notify_failed") is { } s && System.Text.Json.JsonSerializer.Deserialize<RuleConfig>(s.Value, Json.Options) is { Enabled: false }))
                await store.RaiseAlertAsync(new()
                {
                    Id = Guid.NewGuid().ToString("N"), DedupeKey = $"notify_failed|{c.Id}|{now:yyyyMMdd}", Rule = "notify_failed", Severity = AlertRules.Get("notify_failed").Severity, Domain = (await store.DomainsAsync(ct)).FirstOrDefault()?.Domain ?? alerts[0].Domain,
                    Title = $"Powiadomienia nie wychodzą: {c.Name}", TitleEn = $"Notifications are not going out: {c.Name}", Details = $"Czeka alertów: {alerts.Count}. Ostatni błąd: {why}", DetailsEn = $"Alerts waiting: {alerts.Count}. Last error: {why}",
                    FirstEvent = now, LastEvent = now, EventCount = 1, Query = "{}", CreatedAt = now, UpdatedAt = now,
                }, ct);
        }
    }

    /// <summary>Po zapisie kanału próbujemy od razu, a nie po przerwie wyliczonej dla starych ustawień.</summary>
    public void Reset(string id) { lock (_retry) _retry.Remove(id); }
}

public static class NotifyApi
{
    public static void MapNotify(this RouteGroupBuilder root)
    {
        var g = root.MapGroup("/notify");
        g.MapGet("", async (HttpContext http, IPanelStore store, NotifyChannels channels, CancellationToken ct) => new
        {
            Channels = (await channels.AllAsync(ct)).Select(c => new { Channel = c with { PasswordCipher = null, UrlCipher = null, KeyCipher = null }, HasPassword = c.PasswordCipher is not null, HasKey = c.KeyCipher is not null, UrlHint = channels.UrlHint(c) }),
            State = await store.NotificationStateAsync(ct), Rules = AlertRules.All.Select(r => new { r.Id, Title = r.Title.For(http.En()) }).Concat((await CustomRules.AllAsync(store, ct)).Select(r => new { r.Id, Title = r.Name })), CanEdit = http.Access().IsRootAdmin,
        });
        g = g.MapGroup("").AddEndpointFilter(async (c, next) => c.HttpContext.Access().IsRootAdmin ? await next(c) : c.HttpContext.Error(403, new("Powiadomienia zmienia tylko grupa administratorów z AD.", "Only the AD administrators group can change notifications.")));
        g.MapPost("", async (ChannelInput i, HttpContext http, IPanelStore store, NotifyChannels channels, NotifyWorker worker, CancellationToken ct) =>
        {
            var old = i.Channel.Id.Length > 0 ? (await channels.AllAsync(ct)).FirstOrDefault(c => c.Id == i.Channel.Id) : null; if (i.Channel.Id.Length > 0 && old is null) return Results.NotFound();
            if (old is null && (await channels.AllAsync(ct)).Count >= 20) return http.Error(400, new("Najwyżej 20 kanałów.", "Up to 20 channels."));
            var (c, err) = channels.Merge(i, old); if (err is { } e) return http.Error(400, e);
            // wyłączony i włączony ponownie kanał zaczyna od nowa; inna zmiana nie gubi tego, co czeka
            c = c! with { Id = old?.Id ?? "n-" + Guid.NewGuid().ToString("N")[..10], Since = old is { Enabled: true } ? old.Since : DateTime.UtcNow };
            var me = http.Access(); await channels.SaveAsync(c, me.Name, ct); worker.Reset(c.Id);
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), "notify_save", $"{c.Name}: {c.Type}, {(c.Enabled ? "włączony" : "WYŁĄCZONY")}, od ważności {c.MinSeverity}, {(c.Type == "webhook" ? channels.UrlHint(c) : $"{c.Host}:{c.Port}")}{(c.To.Length > 0 ? " -> " + string.Join(", ", c.To) : "")}", ct);
            return Results.Ok(new { c.Id });
        });
        g.MapDelete("/{id}", async (string id, HttpContext http, IPanelStore store, NotifyChannels channels, CancellationToken ct) =>
        {
            if ((await channels.AllAsync(ct)).FirstOrDefault(c => c.Id == id) is not { } c) return Results.NotFound();
            var me = http.Access(); await channels.DeleteAsync(id, me.Name, ct); await store.AuditAsync(me.Sid, me.Name, http.Ip(), "notify_delete", c.Name, ct); return Results.NoContent();
        });
        // wysyła próbkę na podane, jeszcze niezapisane ustawienia
        g.MapPost("/test", async (ChannelInput i, HttpContext http, IPanelStore store, NotifyChannels channels, NotifySender sender, CancellationToken ct) =>
        {
            var old = i.Channel.Id.Length > 0 ? (await channels.AllAsync(ct)).FirstOrDefault(c => c.Id == i.Channel.Id) : null;
            var (c, err) = channels.Merge(i, old); if (err is { } e) return http.Error(400, e);
            var me = http.Access(); var now = DateTime.UtcNow; var en = c!.Language == "en";
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), "notify_test", $"{c.Name}: {c.Type}, {(c.Type == "webhook" ? channels.UrlHint(c) : $"{c.Host}:{c.Port}")}{(c.To.Length > 0 ? " -> " + string.Join(", ", c.To) : "")}", ct);
            var a = new Alert { Id = "test", Rule = "test", Severity = "low", Domain = "test", Title = en ? "Test message from ADMonitoring" : "Wiadomość testowa z ADMonitoring", Details = en ? $"Sent by {me.Name}. If you can read this, the channel works." : $"Wysłał(a) {me.Name}. Jeśli to czytasz, kanał działa.", FirstEvent = now, LastEvent = now, EventCount = 1 };
            try { await sender.SendAsync(channels.Open(c), [sender.Note(a, en, "test")], ct); return Results.NoContent(); }
            catch (Exception ex) when (!ct.IsCancellationRequested) { return Results.Json(new { error = new Txt("Nie udało się wysłać: ", "Sending failed: ").For(http.En()) + NotifySender.One(ex.GetBaseException().Message).Clip(500) }, statusCode: 400); }
        });
    }
}
