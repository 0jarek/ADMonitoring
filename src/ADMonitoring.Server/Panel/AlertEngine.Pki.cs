using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Certyfikaty: samo wydanie nie jest alertem. Jest nim certyfikat, którym da się zalogować jako ktoś inny niż wnioskodawca, oraz szablon, który na to pozwala.</summary>
public sealed partial class AlertEngine
{
    private const string PkiRisksKey = "pki.risks";
    private readonly Dictionary<string, DateTime> _pkiSynced = [];
    private (DateTime Until, HashSet<string> Sids) _admins = (default, []);

    private async Task<HashSet<string>> Admins(IReadOnlyList<DomainRow> domains, DateTime now, CancellationToken ct)
    {
        if (_admins.Until < now) _admins = (now.AddMinutes(10), (await DirectoryApi.PrivilegedAsync(store, [.. domains.Select(d => d.Domain)], ct)).Select(m => m.Member.Sid).OfType<string>().ToHashSet());
        return _admins.Sids;
    }

    private async Task Certificates(List<EventFull> events, IReadOnlyList<DomainRow> domains, HashSet<string> dcs, Dictionary<string, RuleConfig> cfg, Func<string, Func<Task>, Task> unit, DateTime now, CancellationToken ct)
    {
        var issued = events.Where(e => e.Action == "cert_issued").ToList(); if (issued.Count == 0) return;
        var pki = await PkiAudit.LoadAsync(store, [.. domains.Select(d => d.Domain)], ct);
        var people = (await store.DirectoryBySidAsync([.. issued.Select(e => e.ActorSid).OfType<string>().Distinct()], ct)).GroupBy(p => p.Sid!).ToDictionary(g => g.Key, g => g.OrderBy(p => p.DeletedAt is null ? 0 : 1).First());
        foreach (var e in issued) await unit($"certyfikat, event {e.Id}", () => One(e));

        async Task One(EventFull e)
        {
            var data = JsonSerializer.Deserialize<Dictionary<string, string>>(e.Data, Json.Options) ?? []; var id = CertNames.Read(data); var t = pki.Find(e.AttributeValue, e.Computer);
            var me = e.ActorSid is null ? null : people.GetValueOrDefault(e.ActorSid); var who = string.IsNullOrEmpty(e.ActorDomain) ? e.ActorName : $"{e.ActorDomain}\\{e.ActorName}"; var template = t?.Name ?? e.AttributeValue ?? "?";
            var byAdmin = e.ActorSid is not null && (await Admins(domains, now, ct)).Contains(e.ActorSid); Dictionary<string, string> query = e.CorrelationId is null ? new() { ["action"] = "cert_issued", ["computer"] = e.Computer } : new() { ["correlationId"] = e.CorrelationId };
            var tail = new Txt($" Szablon: {template}. Urząd: {e.Computer}. Numer seryjny: {e.CorrelationId ?? "?"}.", $" Template: {template}. CA: {e.Computer}. Serial number: {e.CorrelationId ?? "?"}.");

            // bez opisu szablonu (brak synchronizacji) zakładamy, że certyfikatem można się logować; stary szablon może dostać to zastosowanie z wniosku
            if (cfg["cert_impersonation"].Enabled && (t is null || t.Logon || t.Schema == 1 && t.SuppliesSubject))
            {
                var other = await Others(e, id, me, domains, ct);
                if (other.Count > 0)
                {
                    var admins = await Admins(domains, now, ct); bool Vip(Target x) => x.Sid is not null && admins.Contains(x.Sid) || x.Dc || x.Host is not null && dcs.Contains(x.Host);
                    var first = other.OrderByDescending(Vip).ThenByDescending(x => x.Sid is not null).First(); var vip = Vip(first);
                    // administrator i tak może przejąć konto, więc jego wnioski ważą mniej, ale nie znikają: to częsty sposób na trwały dostęp
                    var severity = (vip, byAdmin) switch { (true, false) => "critical", (true, true) or (false, false) => "high", _ => "medium" };
                    var list = string.Join(", ", other.Take(5).Select(x => x.Name));
                    // osobny alert dla każdego ważnego celu, zwykłe zbiorczo na dobę: serwery wydające certyfikaty urządzeniom robią to stale
                    await Raise("cert_impersonation", vip ? $"{who}|{first.Sid ?? first.Name}|{template}|{e.Time:yyyyMMdd}" : $"{who}|{template}|{e.Time:yyyyMMdd}", e.Domain, new($"{who} ma certyfikat na {first.Name}", $"{who} got a certificate for {first.Name}"),
                        (vip ? new Txt("Cel ma prawa administracyjne albo jest kontrolerem domeny. ", "The target has administrative rights or is a domain controller. ") : new Txt("", "")) + new Txt($"Certyfikatem można zalogować się jako: {list}. Wnioskował: {who}{(byAdmin ? " (administrator)" : "")}.", $"The certificate can be used to log on as: {list}. Requested by {who}{(byAdmin ? " (administrator)" : "")}.")
                        + (first.Sid is null && first.Host is null ? new Txt(" Takiego konta nie ma w katalogu.", " There is no such account in the directory.") : new Txt("", "")) + (t is null ? new Txt(" Szablonu nie ma w katalogu, więc nie wiadomo, czy pozwala na logowanie.", " The template is not in the directory, so it is unknown whether it allows logon.") : new Txt("", "")) + tail,
                        first.Sid, first.Name, e.Time, e.Time, 1, vip ? query : new() { ["action"] = "cert_issued", ["actorSid"] = e.ActorSid ?? "", ["domain"] = e.Domain }, now, ct, severity);
                }
            }
            if (cfg["cert_powerful"].Enabled && t is not null && (t.Agent || t.AnyPurpose))
                await Raise("cert_powerful", $"{e.Computer}|{e.CorrelationId ?? e.RecordId.ToString()}", e.Domain, t.Agent ? new($"{who} ma certyfikat agenta rejestracji", $"{who} got an enrollment agent certificate") : new($"{who} ma certyfikat bez ograniczeń", $"{who} got an unrestricted certificate"),
                    (t.Agent ? new Txt("Pozwala wnioskować o certyfikaty w imieniu innych osób.", "It allows requesting certificates on behalf of other people.") : new Txt("Nadaje się do logowania, a wystawiony dla urzędu podrzędnego także do wydawania certyfikatów na dowolną nazwę.", "It can be used to log on and, when issued to a subordinate CA, to issue certificates for any name."))
                    + new Txt($" Wnioskował: {who}.", $" Requested by {who}.") + tail, e.ActorSid, e.ActorName, e.Time, e.Time, 1, query, now, ct, byAdmin ? "medium" : "high");
        }
    }

    /// <summary>Konto z certyfikatu. Bez Sid i Host: nazwa, której nie ma w katalogu.</summary>
    private sealed record Target(string Name, string? Sid, string? Host, bool Dc);

    /// <summary>Tożsamości z certyfikatu, które nie są wnioskodawcą. Nazwy domeny w certyfikatach kontrolerów nie są kontami, więc ich tu nie ma.</summary>
    private async Task<List<Target>> Others(EventFull e, CertNames id, DirectoryRow? me, IReadOnlyList<DomainRow> domains, CancellationToken ct)
    {
        var r = new List<Target>(); var eq = StringComparison.OrdinalIgnoreCase; string[] all = [.. domains.Select(d => d.Domain)];
        static bool Dc(DirectoryRow x) => x.Uac is { } u && (u & (0x2000 | 0x4000000)) != 0;
        void Add(DirectoryRow x, string? host = null) { if (x.Sid != e.ActorSid && r.All(o => o.Sid != x.Sid)) r.Add(new(host ?? $"{x.Domain}\\{x.SamName ?? x.Name}", x.Sid, host, Dc(x))); }
        bool Same(DirectoryRow x, string upn) => string.Equals(x.Upn, upn, eq) || upn.IndexOf('@') is > 0 and var at && string.Equals(x.Domain, upn[(at + 1)..], eq) && string.Equals(x.SamName?.TrimEnd('$'), upn[..at].TrimEnd('$'), eq);

        foreach (var row in await store.DirectoryBySidAsync(id.Sids, ct)) Add(row);
        foreach (var sid in id.Sids) if (sid != e.ActorSid && r.All(o => o.Sid != sid)) r.Add(new(sid, sid, null, sid.EndsWith("-500", StringComparison.Ordinal)));
        foreach (var upn in id.Upns)
        {
            if (me is not null && Same(me, upn)) continue;
            var local = upn.Split('@')[0].TrimEnd('$'); if (local.Length == 0) continue;
            var found = (await store.DirectoryAsync(new() { Domains = all, Types = [DirectoryTypes.User, DirectoryTypes.ServiceAccount, DirectoryTypes.Computer], Text = local, Limit = 20_000 }, ct)).Where(x => Same(x, upn)).ToList();
            foreach (var x in found) Add(x);
            // wnioskodawcy nie ma w katalogu: porównujemy same nazwy
            if (found.Count == 0 && !(me is null && string.Equals(local, e.ActorName?.TrimEnd('$'), eq))) r.Add(new(upn, null, null, false));
        }
        foreach (var dns in id.Dns)
        {
            var host = dns.Split('.')[0]; if (host.Length == 0 || !dns.Contains('.') || string.Equals(host, e.ActorName?.TrimEnd('$'), eq) || all.Contains(dns, StringComparer.OrdinalIgnoreCase)) continue;
            foreach (var x in (await store.DirectoryAsync(new() { Domains = all, Types = [DirectoryTypes.Computer], Text = host, Limit = 20_000 }, ct)).Where(x => string.Equals($"{(x.SamName ?? x.Name).TrimEnd('$')}.{x.Domain}", dns, eq))) Add(x, dns);
        }
        return r;
    }

    /// <summary>Po każdej synchronizacji katalogu: alert dla szablonu lub obiektu PKI, którego słabości się pojawiły albo zmieniły. Znane i opisane w ustawieniach się nie powtarzają.</summary>
    private async Task PkiRisks(IReadOnlyList<DomainRow> domains, IReadOnlyDictionary<string, string> settings, DateTime now, CancellationToken ct)
    {
        if (domains.All(d => _pkiSynced.TryGetValue(d.Domain, out var t) && t == d.SyncedAt)) return;
        var pki = await PkiAudit.LoadAsync(store, [.. domains.Select(d => d.Domain)], ct); var known = settings.TryGetValue(PkiRisksKey, out var v) && v != "null" ? JsonSerializer.Deserialize<Dictionary<string, string>>(v, Json.Options) ?? [] : [];
        var current = new Dictionary<string, string>(); var names1 = await names.ForSidsAsync(pki.All.SelectMany(o => o.Risks).SelectMany(r => r.Sids), ct);
        foreach (var o in pki.All)
        {
            var bad = o.Risks.Where(r => PkiAudit.Level(r.Severity) >= 3).ToList(); if (bad.Count == 0) continue;
            var sign = string.Join(';', bad.Select(r => $"{r.Code}:{string.Join(',', r.Sids.Order())}").Order()); current[o.Row.Guid] = sign;
            if (known.GetValueOrDefault(o.Row.Guid) == sign) continue;
            string Names(PkiRisk r, bool en) => string.Join(", ", r.Sids.Take(5).Select(s => WellKnownSids.Name(s, en) ?? (names1.TryGetValue(s, out var n) ? n.Name : s))) + (r.Sids.Length > 5 ? ", …" : "");
            string Text(bool en) => string.Join("; ", bad.Select(r => $"{PkiAudit.Title(r.Code).For(en)}, {(en ? "available to" : "dostęp mają")}: {Names(r, en)}"));
            var change = (await store.EventsAsync(new() { Domains = [.. domains.Select(d => d.Domain)], ObjectGuid = o.Row.Guid, EventIds = [5136, 5137], From = now.AddDays(-2) }, null, 1, false, ct)).FirstOrDefault(); var by = change?.ActorName is null ? null : $"{change.ActorDomain}\\{change.ActorName}";
            var ca = o is PkiTemplate t ? string.Join(", ", t.PublishedOn) : ""; var kind = o is PkiTemplate ? new Txt("Szablon", "Template") : new Txt("Obiekt PKI", "PKI object");
            var at = domains.First(d => d.Domain == o.Row.Domain).SyncedAt;
            await Raise("cert_template_risk", $"{o.Row.Guid}|{sign}|{at:yyyyMMddHHmmssfff}", o.Row.Domain, kind + new Txt($" {o.Name}: droga do cudzych uprawnień", $" {o.Name}: a path to other accounts' rights"),
                new Txt($"{Text(false)}.{(ca.Length > 0 ? $" Wydaje go: {ca}." : "")}{(by is null ? "" : $" Ostatnio zmieniał: {by}.")} Szczegóły i sposób naprawy: strona Certyfikaty.", $"{Text(true)}.{(ca.Length > 0 ? $" Issued by: {ca}." : "")}{(by is null ? "" : $" Last changed by {by}.")} Details and how to fix it: the Certificates page."),
                null, o.Name, change?.Time ?? at, at, 1, new() { ["objectGuid"] = o.Row.Guid }, now, ct, bad.MaxBy(r => PkiAudit.Level(r.Severity))!.Severity);
        }
        // domena, której katalog chwilowo zniknął, nie może skasować znanych wpisów, bo wróciłyby jako nowe
        if (pki.Templates.Count > 0 && !(known.Count == current.Count && known.All(k => current.GetValueOrDefault(k.Key) == k.Value))) await store.SetSettingAsync(new(PkiRisksKey, JsonSerializer.Serialize(current, Json.Options), "system", now), ct);
        foreach (var d in domains) _pkiSynced[d.Domain] = d.SyncedAt;
    }
}
