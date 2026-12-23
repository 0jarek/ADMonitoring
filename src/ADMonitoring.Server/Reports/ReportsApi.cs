using System.Net.Mail;
using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

public static class ReportsApi
{
    public sealed record RunInput(string Pack, string? Name, string[]? Domains, DateTime From, DateTime To, string? Language);
    public sealed record SignInput(string Decision, string? Note);
    private static readonly Txt Changed = new("Treść raportu nie zgadza się z zapisanym skrótem. Ktoś zmienił ją w bazie.", "The report content does not match its stored hash. Someone changed it in the database.");
    private static readonly SemaphoreSlim Busy = new(2);      // raport czyta dużo danych; więcej naraz spowolniłoby panel

    /// <summary>Raport widzi ten, kto ma prawo eksportu we wszystkich domenach, które raport obejmuje.</summary>
    private static bool CanSee(UserAccess a, ReportRun r) => r.Domains.Split(',', StringSplitOptions.RemoveEmptyEntries) is { Length: > 0 } d && d.All(x => a.Can(x, 2));

    public static void MapReports(this RouteGroupBuilder root)
    {
        var g = root.MapGroup("/reports");
        g.MapGet("", async (HttpContext http, IPanelStore store, NotifyChannels channels, CancellationToken ct) =>
        {
            var a = http.Access(); var en = http.En(); var runs = (await store.ReportsAsync(500, ct)).Where(r => CanSee(a, r)).ToList(); string[] ids = [.. runs.Select(r => r.Id)]; var sign = (await store.SignoffsAsync(ids, ct)).ToLookup(s => s.RunId); var sent = (await store.DeliveriesAsync(ids, ct)).ToDictionary(d => d.RunId);
            return new
            {
                Packs = ReportPacks.All.Select(p => new { p.Id, Name = p.Name.For(en), Purpose = p.Purpose.For(en) }), CanRun = a.Domains(2).Count > 0, CanEdit = a.IsRootAdmin,
                Definitions = a.IsRootAdmin ? await ReportWorker.DefinitionsAsync(store, ct) : [], Channels = a.IsRootAdmin ? (await channels.AllAsync(ct)).Where(c => c.Type == "email").Select(c => new { c.Id, c.Name }) : [],
                Runs = runs.Select(r => new { Run = r, Signoffs = sign[r.Id], Delivery = sent.GetValueOrDefault(r.Id) }),
            };
        });
        g.MapPost("/run", async (RunInput i, HttpContext http, IPanelStore store, ReportBuilder builder, CancellationToken ct) =>
        {
            var a = http.Access(); var mine = a.Domains(2); IReadOnlyCollection<string> doms = i.Domains is { Length: > 0 } d ? [.. mine.Intersect(d, StringComparer.OrdinalIgnoreCase)] : mine; var now = DateTime.UtcNow; var from = i.From.ToUniversalTime(); var to = i.To.ToUniversalTime(); if (to > now) to = now;
            if (doms.Count == 0) return http.Error(403, new("Raport wymaga roli Audytor lub wyższej.", "Reports require the Auditor role or higher."));
            if (ReportPacks.Get(i.Pack) is not { } pack || from >= to || to - from > TimeSpan.FromDays(400)) return http.Error(400, new("Wybierz zestaw i okres, najwyżej 400 dni.", "Select a pack and a period of up to 400 days."));
            if (!await Busy.WaitAsync(0, ct)) return http.Error(429, new("Powstają już dwa raporty. Spróbuj za chwilę.", "Two reports are already being created. Try again shortly."));
            try
            {
                var en = (i.Language ?? (http.En() ? "en" : "pl")) == "en"; var def = new ReportDefinition { Name = string.IsNullOrWhiteSpace(i.Name) ? pack.Name.For(en) : i.Name.Trim().Clip(150), Pack = pack.Id, Language = en ? "en" : "pl" };
                var (run, files) = await builder.BuildAsync(def, from, to, doms, a.Name, false, a.IsAdmin, doms.Count == a.Levels.Count, now, ct); await store.AddReportAsync(run, files, ct);
                await store.AuditAsync(a.Sid, a.Name, http.Ip(), "report_run", $"{run.Name} ({run.Pack}), {run.PeriodFrom:yyyy-MM-dd HH:mm} - {run.PeriodTo:yyyy-MM-dd HH:mm} UTC, {run.Domains}, {run.Id}", ct); return Results.Ok(new { run.Id });
            }
            finally { Busy.Release(); }
        });
        g.MapGet("/{id}/{file}", async (string id, string file, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var a = http.Access(); if (file is not ("html" or "csv") || await store.ReportAsync(id, ct) is not { } r || !CanSee(a, r) || await store.ReportFilesAsync(id, ct) is not { } f) return Results.NotFound();
            if (ReportBuilder.Hash(f.Html, f.Csv) != r.Sha256) return http.Error(409, Changed);
            await store.AuditAsync(a.Sid, a.Name, http.Ip(), "report_open", $"{r.Name}, {r.Id}, {file}", ct);
            if (file == "csv") return Results.File(f.Csv, "application/zip", $"{r.Id}-csv.zip");
            // raport ma treść z AD: żadnych skryptów ani połączeń, nawet gdyby coś przeszło przez kodowanie
            http.Response.Headers.ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; sandbox allow-popups allow-modals; frame-ancestors 'none'"; return Results.File(f.Html, "text/html; charset=utf-8");
        });
        g.MapPost("/{id}/sign", async (string id, SignInput i, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            var a = http.Access(); if (await store.ReportAsync(id, ct) is not { } r || !CanSee(a, r)) return Results.NotFound(); var note = (i.Note ?? "").Trim();
            if (i.Decision is not ("accepted" or "issues") || note.Length > 2000 || i.Decision == "issues" && note.Length == 0) return http.Error(400, new("Przy uwagach opisz, co wymaga działania (najwyżej 2000 znaków).", "With findings, describe what needs action (up to 2000 characters)."));
            // podpis dotyczy tego, co naprawdę jest w bazie
            var f = await store.ReportFilesAsync(id, ct); if (f is null || ReportBuilder.Hash(f.Html, f.Csv) != r.Sha256) return http.Error(409, Changed);
            await store.AddSignoffAsync(new() { Id = Guid.NewGuid().ToString("N"), RunId = id, SignedAt = DateTime.UtcNow, UserSid = a.Sid, UserName = a.Name, Decision = i.Decision, Note = note, Sha256 = r.Sha256 }, ct);
            await store.AuditAsync(a.Sid, a.Name, http.Ip(), "report_sign", $"{r.Name}, {r.Id}: {(i.Decision == "accepted" ? "bez uwag" : "z uwagami")}, SHA-256 {r.Sha256}", ct); return Results.NoContent();
        });

        var e = g.MapGroup("/definitions").AddEndpointFilter(async (c, next) => c.HttpContext.Access().IsRootAdmin ? await next(c) : c.HttpContext.Error(403, new("Harmonogram raportów zmienia tylko grupa administratorów z AD.", "Only the AD administrators group can change the report schedule.")));
        e.MapPost("", async (ReportDefinition d, HttpContext http, IPanelStore store, NotifyChannels channels, CancellationToken ct) =>
        {
            var old = d.Id.Length > 0 ? (await ReportWorker.DefinitionsAsync(store, ct)).FirstOrDefault(x => x.Id == d.Id) : null; if (d.Id.Length > 0 && old is null) return Results.NotFound();
            if (string.IsNullOrWhiteSpace(d.Name) || d.Name.Length > 150 || ReportPacks.Get(d.Pack) is null || !ReportDefinition.Frequencies.Contains(d.Frequency) || d.Language is not ("pl" or "en")) return http.Error(400, new("Podaj nazwę, zestaw i częstotliwość.", "Enter a name, pack and frequency."));
            if (old is null && (await ReportWorker.DefinitionsAsync(store, ct)).Count >= 50) return http.Error(400, new("Najwyżej 50 raportów cyklicznych.", "Up to 50 recurring reports."));
            if (d.ChannelId is not null && ((await channels.AllAsync(ct)).All(c => c.Id != d.ChannelId || c.Type != "email") || d.Recipients.Length is 0 or > 50 || d.Recipients.Any(r => !MailAddress.TryCreate(r, out var m) || m.Address != r || r.Any(char.IsControl)))) return http.Error(400, new("Wybierz kanał e-mail i podaj od 1 do 50 poprawnych adresów.", "Select an e-mail channel and enter 1 to 50 valid addresses."));
            // zmiana częstotliwości albo ponowne włączenie zaczyna liczyć okresy od teraz
            d = d with { Id = old?.Id ?? "d-" + Guid.NewGuid().ToString("N")[..10], Name = d.Name.Trim(), Recipients = d.ChannelId is null ? [] : d.Recipients, Since = old is { Enabled: true } && old.Frequency == d.Frequency ? old.Since : DateTime.UtcNow };
            var me = http.Access(); await store.SetSettingAsync(new(ReportWorker.Prefix + d.Id, JsonSerializer.Serialize(d, Json.Options), me.Name, DateTime.UtcNow), ct);
            await store.AuditAsync(me.Sid, me.Name, http.Ip(), "report_save", $"{d.Name}: {d.Pack}, {d.Frequency}, {(d.Enabled ? "włączony" : "WYŁĄCZONY")}{(d.Recipients.Length > 0 ? " -> " + string.Join(", ", d.Recipients) + (d.Attach ? " (z plikami)" : "") : "")}", ct); return Results.Ok(new { d.Id });
        });
        e.MapDelete("/{id}", async (string id, HttpContext http, IPanelStore store, CancellationToken ct) =>
        {
            if ((await ReportWorker.DefinitionsAsync(store, ct)).FirstOrDefault(x => x.Id == id) is not { } d) return Results.NotFound();
            var me = http.Access(); await store.SetSettingAsync(new(ReportWorker.Prefix + id, "null", me.Name, DateTime.UtcNow), ct); await store.AuditAsync(me.Sid, me.Name, http.Ip(), "report_delete", d.Name, ct); return Results.NoContent();
        });
    }
}
