using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ADMonitoring.Core;

namespace ADMonitoring.Server;

/// <summary>Tabela raportu. Attention: ile wierszy wymaga uwagi; Total bywa większe niż liczba wierszy, gdy ich zapis przycięto.</summary>
public sealed record ReportTable(string Id, string Refs, string Title, string Text, string[] Columns, List<string?[]> Rows, int Attention = 0, string? AttentionText = null, bool Truncated = false, string? Warning = null);

public sealed class ReportBuilder(IPanelStore store, NameResolver names)
{
    public const int MaxRows = 20_000, HtmlRows = 300;
    private static readonly TimeZoneInfo Zone = TimeZoneInfo.Local;

    private sealed record Ctx(ReportDefinition Def, DateTime From, DateTime To, IReadOnlyCollection<string> Domains, bool En, DateTime Now, bool Admin, bool AllDomains)
    {
        public string T(string pl, string en) => En ? en : pl;
        public string? Time(DateTime? t) => t is { } v ? TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(v, DateTimeKind.Utc), Zone).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) : null;
        public string YesNo(bool? b) => b is null ? "" : b.Value ? T("tak", "yes") : T("nie", "no");
    }

    /// <param name="admin">Raport zleca administrator panelu. Role i dziennik panelu widzi tylko on, więc raport audytora ich nie zawiera.</param>
    /// <param name="allDomains">Raport obejmuje wszystkie domeny; dziennika panelu nie da się podzielić na domeny.</param>
    public async Task<(ReportRun Run, ReportFiles Files)> BuildAsync(ReportDefinition def, DateTime from, DateTime to, IReadOnlyCollection<string> domains, string by, bool scheduled, bool admin, bool allDomains, DateTime now, CancellationToken ct)
    {
        var pack = ReportPacks.Get(def.Pack) ?? throw new ArgumentException("nieznany zestaw"); var c = new Ctx(def, from.ToUniversalTime(), to.ToUniversalTime(), domains, def.Language == "en", now, admin, allDomains); var tables = new List<ReportTable>();
        var synced = (await store.DomainsAsync(ct)).ToDictionary(d => d.Domain, d => d.SyncedAt, StringComparer.OrdinalIgnoreCase); string[] stale = [.. c.Domains.Where(d => !synced.TryGetValue(d, out var t) || t < now.AddDays(-1)).Order()];
        foreach (var s in pack.Sections)
        {
            var t = await Section(s.Id, c, ct) with { Id = s.Id, Refs = s.Refs };
            // pusta tabela bez katalogu wyglądałaby jak „nikt nie ma uprawnień”
            if (stale.Length > 0 && FromDirectory.Contains(s.Id)) { var w = c.T("NIEPEŁNE: brak aktualnych danych z katalogu AD dla: ", "INCOMPLETE: no current AD directory data for: ") + string.Join(", ", stale); t = t with { Warning = w, Attention = stale.Length, AttentionText = w + (t.Attention > 0 ? $"; {t.AttentionText}: {t.Attention}" : "") }; }
            tables.Add(t);
        }
        var id = "r-" + Guid.NewGuid().ToString("N"); var html = Encoding.UTF8.GetBytes(Html(id, pack, c, tables, by)); var csv = Csv(tables, c);
        var run = new ReportRun
        {
            Id = id, DefinitionId = scheduled ? def.Id : null, Name = def.Name, Pack = def.Pack, Domains = string.Join(',', domains.Order()), PeriodFrom = c.From, PeriodTo = c.To, CreatedAt = now, CreatedBy = by, Language = def.Language,
            Summary = JsonSerializer.Serialize(tables.Select(t => new { t.Id, t.Title, Rows = t.Rows.Count, t.Truncated, t.Attention, t.AttentionText }), Json.Options), Sha256 = Hash(html, csv),
        };
        return (run, new() { Html = html, Csv = csv });
    }
    /// <summary>Sekcje, które bez synchronizacji katalogu są puste albo niepełne.</summary>
    private static readonly string[] FromDirectory = [ReportPacks.Privileged, ReportPacks.PrivilegedChanges, ReportPacks.PasswordPolicy, ReportPacks.Dormant, ReportPacks.CertTemplates];
    /// <summary>SHA-256 z HTML, a po nim z paczki CSV; ten sam skrót trafia do podpisu.</summary>
    public static string Hash(byte[] html, byte[] csv) { using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256); h.AppendData(html); h.AppendData(csv); return Convert.ToHexStringLower(h.GetHashAndReset()); }

    // ---------- sekcje

    private Task<ReportTable> Section(string id, Ctx c, CancellationToken ct) => id switch
    {
        ReportPacks.Accounts => Events(c, c.T("Cykl życia kont", "Account lifecycle"), c.T("Utworzone, usunięte, włączone, wyłączone i przemianowane konta użytkowników i komputerów. Zatwierdzenie zmiany trzeba porównać z systemem zgłoszeń.", "Created, deleted, enabled, disabled and renamed user and computer accounts. Approvals must be matched against the ticketing system."),
            new() { Domains = [], Actions = ["user_created", "user_deleted", "user_enabled", "user_disabled", "account_renamed", "computer_created", "computer_deleted"] }, ct),
        ReportPacks.GroupChanges => Events(c, c.T("Zmiany członkostwa w grupach", "Group membership changes"), c.T("Kto kogo dodał do grupy lub z niej usunął, wszystkie grupy.", "Who added or removed whom, all groups."), new() { Domains = [], Actions = ["member_added", "member_removed", "group_created", "group_deleted"] }, ct),
        ReportPacks.PrivilegedChanges => PrivilegedChanges(c, ct),
        ReportPacks.Passwords => Events(c, c.T("Hasła ustawione przez kogoś innego", "Passwords set by someone else"), c.T("Reset hasła daje wykonawcy dostęp do konta. Zmiany hasła przez właściciela nie są tu wymienione.", "A password reset gives the actor access to the account. Changes made by the owner are not listed."), new() { Domains = [], Actions = ["password_reset", "dsrm_password_set"], ExcludeMachineActors = true }, ct),
        ReportPacks.Permissions => Permissions(c, ct),
        ReportPacks.Policy => Events(c, c.T("Polityki, audyt, zaufanie i dzienniki", "Policies, audit, trusts and logs"), c.T("Zmiany polityk domeny i audytu, relacji zaufania, praw użytkowników oraz wyczyszczone dzienniki. Bez zmian wykonanych przez sam system.", "Changes to domain and audit policies, trusts and user rights, and cleared logs. Changes made by the system itself are excluded."),
            new() { Domains = [], Actions = ["trust_created", "trust_removed", "trust_changed", "kerberos_policy_changed", "domain_policy_changed", "audit_policy_changed", "user_right_assigned", "user_right_removed", "system_access_granted", "system_access_removed", "security_log_cleared", "log_cleared"], ExcludeMachineActors = true }, ct,
            r => r.Action is "security_log_cleared" or "log_cleared", c.T("wyczyszczone dzienniki", "cleared logs")),
        ReportPacks.CertTemplates => CertTemplates(c, ct),
        ReportPacks.CertChanges => Events(c, c.T("Zmiany w PKI i unieważnienia", "PKI changes and revocations"), c.T("Zmiany szablonów i obiektów PKI w AD, ustawień urzędów certyfikacji oraz unieważnione certyfikaty. Zwykłe wydania certyfikatów są w panelu, a te na cudze konto w sekcji o alertach.", "Changes to templates and PKI objects in AD, CA settings and revoked certificates. Ordinary issuance is in the panel; certificates for someone else's account are in the alerts section."),
            new() { Domains = [], Categories = [Categories.Certificate], Actions = CertActions, ExcludeMachineActors = true }, ct, r => r.Action.StartsWith("ca_", StringComparison.Ordinal), c.T("zmiany ustawień urzędów", "CA settings changes")),
        ReportPacks.Privileged => Privileged(c, ct), ReportPacks.PasswordPolicy => PasswordPolicy(c, ct), ReportPacks.Failed => Failed(c, ct), ReportPacks.Gpo => Gpo(c, ct), ReportPacks.Dormant => Dormant(c, ct),
        ReportPacks.Alerts => Alerts(c, ct), ReportPacks.Completeness => Completeness(c, ct), ReportPacks.PanelAccess => PanelAccess(c, ct), _ => throw new ArgumentException(id),
    };

    private static readonly string[] CertActions = ["object_created", "object_modified", "object_deleted", "object_moved", "object_undeleted", "cert_revoked", "ca_permissions_changed", "ca_audit_changed", "ca_manager_settings_changed", "ca_config_changed", "ca_rows_deleted", "ca_key_retrieved", "ca_restore"];

    private async Task<ReportTable> CertTemplates(Ctx c, CancellationToken ct)
    {
        var pki = await PkiAudit.LoadAsync(store, c.Domains, ct); var sids = await names.ForSidsAsync(pki.All.SelectMany(o => o.Risks).SelectMany(r => r.Sids), ct); string N(string s) => WellKnownSids.Name(s, c.En) ?? (sids.TryGetValue(s, out var n) ? n.Name : s);
        string Level(string s) => s switch { "critical" => c.T("krytyczne", "critical"), "high" => c.T("wysokie", "high"), "medium" => c.T("średnie", "medium"), _ => c.T("niskie (nikt go nie wydaje)", "low (not issued by any CA)") };
        var rows = pki.All.SelectMany(o => o.Risks.Select(r => (o, r))).OrderByDescending(x => PkiAudit.Level(x.r.Severity)).ToList();
        return new("", "", c.T("Szablony certyfikatów, które dają cudze uprawnienia", "Certificate templates that give away other accounts' rights"), c.T($"Stan z ostatniej synchronizacji katalogu przed utworzeniem raportu ({c.Time(c.Now)}). Sprawdzono szablonów: {pki.Templates.Count}, urzędów: {pki.Authorities.Count}. Ustawień zapisanych tylko na serwerze urzędu (ESC6, ESC7, ESC8, ESC11) raport nie ocenia.", $"State from the last directory synchronization before the report was created ({c.Time(c.Now)}). Templates checked: {pki.Templates.Count}, CAs: {pki.Authorities.Count}. Settings stored only on the CA server (ESC6, ESC7, ESC8, ESC11) are not evaluated."),
            [c.T("Domena", "Domain"), c.T("Szablon lub obiekt", "Template or object"), c.T("Słabość", "Weakness"), c.T("Waga", "Severity"), c.T("Kto może skorzystać", "Who can use it"), c.T("Wydają go", "Issued by")],
            [.. rows.Select(x => new string?[] { x.o.Row.Domain, x.o.Name, PkiAudit.Title(x.r.Code).For(c.En) + (x.r.Extra is null ? "" : $": {Rdn(x.r.Extra)}"), Level(x.r.Severity), string.Join(", ", x.r.Sids.Select(N)), x.o is PkiTemplate t ? string.Join(", ", t.PublishedOn) : "" })],
            rows.Count(x => PkiAudit.Level(x.r.Severity) >= 3), c.T("słabości krytyczne i wysokie", "critical and high weaknesses"));
    }

    /// <summary>Od najnowszego; true = było ich więcej, niż mieści raport.</summary>
    private async Task<(List<EventRow> Rows, bool More)> Load(Ctx c, EventQuery q, CancellationToken ct)
    {
        q = q with { Domains = c.Domains, From = c.From, To = c.To }; var all = new List<EventRow>(); Cursor? at = null; var archive = c.From < c.Now.AddDays(-27);
        while (true)
        {
            var page = await store.EventsAsync(q, at, 2000, archive, ct); all.AddRange(page);
            if (all.Count > MaxRows) return ([.. all.Take(MaxRows)], true); if (page.Count < 2000) return (all, false); at = new(page[^1].Time, page[^1].Id);
        }
    }
    private static string Who(EventRow e) => string.IsNullOrEmpty(e.ActorDomain) ? e.ActorName ?? e.ActorSid ?? "" : $"{e.ActorDomain}\\{e.ActorName}";
    private static string Rdn(string? dn) => dn is null ? "" : dn.Split(',')[0] is var r && r.IndexOf('=') is > 0 and var i ? r[(i + 1)..] : dn;
    private string[] EventColumns(Ctx c) => [c.T("Czas", "Time"), c.T("Domena", "Domain"), c.T("Zdarzenie", "Event"), c.T("Wykonawca", "Actor"), c.T("Czego dotyczy", "Target"), c.T("Członek", "Member"), c.T("Zapisane na", "Recorded on"), c.T("Nr zdarzenia", "Event ID")];
    private async Task<List<string?[]>> Rows(Ctx c, List<EventRow> ev, CancellationToken ct)
    {
        var sid = await names.ForSidsAsync(ev.SelectMany(e => new[] { e.MemberSid, e.TargetSid }), ct); string N(string? s, string? fallback) => s is not null && sid.TryGetValue(s, out var n) ? n.Name : string.IsNullOrEmpty(fallback) ? s ?? "" : fallback;
        return [.. ev.Select(e => new string?[] { c.Time(e.Time), e.Domain, Action(e, c.En), Who(e), e.TargetName ?? (e.TargetSid is not null ? N(e.TargetSid, null) : Rdn(e.ObjectDn)), e.MemberSid is null && e.MemberName is null ? "" : N(e.MemberSid, Rdn(e.MemberName)), e.Computer, $"{e.EventId}/{e.RecordId}" })];
    }
    private async Task<ReportTable> Events(Ctx c, string title, string text, EventQuery q, CancellationToken ct, Func<EventRow, bool>? bad = null, string? badText = null)
    {
        var (ev, more) = await Load(c, q, ct); return new("", "", title, text, EventColumns(c), await Rows(c, ev, ct), bad is null ? 0 : ev.Count(bad), badText, more);
    }

    private async Task<ReportTable> PrivilegedChanges(Ctx c, CancellationToken ct)
    {
        var groups = await store.DirectoryAsync(new() { Domains = c.Domains, Types = [DirectoryTypes.Group], IncludeDeleted = true, Limit = 20_000 }, ct);
        string[] sids = [.. groups.Where(g => WellKnownSids.IsPrivilegedGroup(g.Sid, g.SamName)).Select(g => g.Sid!).Concat(["S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"]).Distinct()];
        return await Events(c, c.T("Zmiany w grupach uprzywilejowanych", "Changes to privileged groups"), c.T("Każde dodanie powinno mieć zatwierdzone zgłoszenie. Dodanie do grupy zagnieżdżonej w uprzywilejowanej jest w sekcji o wszystkich grupach.", "Every addition should have an approved request. Additions to a group nested in a privileged one are listed in the section on all groups."),
            new() { Domains = [], Actions = ["member_added", "member_removed", "group_deleted", "group_type_changed"], TargetSids = sids }, ct, e => e.Action == "member_added", c.T("dodane konta", "added accounts"));
    }

    private async Task<ReportTable> Privileged(Ctx c, CancellationToken ct)
    {
        var all = (await DirectoryApi.PrivilegedAsync(store, c.Domains, ct)).Select(x => x with { Member = DirectoryApi.Visible(x.Member, c.Domains) }).OrderBy(x => x.Group.Domain).ThenBy(x => x.Group.SamName).ThenBy(x => x.Member.SamName).ToList();
        bool Bad(DirectoryRow m) => m.Enabled == false || m.LastLogonAt is null || m.LastLogonAt < c.Now.AddDays(-90);
        return new("", "", c.T("Kto ma uprawnienia administracyjne", "Who has administrative rights"), c.T($"Stan z ostatniej synchronizacji katalogu przed utworzeniem raportu ({c.Time(c.Now)}), nie z końca okresu. Obejmuje grupy zagnieżdżone. Przegląd polega na potwierdzeniu, że każde konto nadal potrzebuje tych praw.", $"State from the last directory synchronization before the report was created ({c.Time(c.Now)}), not from the end of the period. Includes nested groups. The review confirms that each account still needs these rights."),
            [c.T("Domena", "Domain"), c.T("Grupa", "Group"), c.T("Konto", "Account"), c.T("Przez grupy", "Through groups"), c.T("Włączone", "Enabled"), c.T("Ostatnie logowanie", "Last logon"), c.T("Zmiana hasła", "Password set"), "SID"],
            [.. all.Select(x => new string?[] { x.Group.Domain, x.Group.SamName ?? x.Group.Name, x.Member.Domain + "\\" + (x.Member.SamName ?? x.Member.Name), x.Via, c.YesNo(x.Member.Enabled), c.Time(x.Member.LastLogonAt), c.Time(x.Member.PasswordSetAt), x.Member.Sid })],
            all.Where(x => Bad(x.Member)).Select(x => x.Member.Guid).Distinct().Count(), c.T("konta wyłączone lub bez logowania od 90 dni", "accounts disabled or without logon for 90 days"));
    }

    private async Task<ReportTable> PasswordPolicy(Ctx c, CancellationToken ct)
    {
        var rows = new List<string?[]>(); var bad = 0;
        foreach (var d in (await store.DomainsAsync(ct)).Where(d => c.Domains.Contains(d.Domain, StringComparer.OrdinalIgnoreCase)))
        {
            var v = JsonSerializer.Deserialize<Dictionary<string, string>>(d.Data, Json.Options) ?? []; long? L(string k) => long.TryParse(v.GetValueOrDefault(k), out var x) ? x : null;
            // czasy w AD to ujemne liczby setek nanosekund; minimalna wartość long i zero oznaczają „bez końca”
            double? Days(string k) => L(k) is not { } x ? null : x is 0 or long.MinValue ? double.PositiveInfinity : -x / (double)TimeSpan.TicksPerDay;
            void Add(string name, string? value, bool? ok, string want) { rows.Add([d.Domain, name, value ?? c.T("brak danych", "no data"), want, ok is null ? "" : ok.Value ? c.T("spełnia", "meets") : c.T("nie spełnia", "does not meet")]); if (ok == false) bad++; }
            var len = L("minPwdLength"); Add(c.T("Minimalna długość hasła", "Minimum password length"), len?.ToString(CultureInfo.InvariantCulture), len >= 12, c.T("co najmniej 12 (PCI DSS 8.3.6)", "at least 12 (PCI DSS 8.3.6)"));
            var cx = L("pwdProperties"); Add(c.T("Złożoność hasła", "Password complexity"), c.YesNo(cx is null ? null : (cx & 1) == 1), cx is null ? null : (cx & 1) == 1, c.T("włączona (PCI DSS 8.3.6)", "enabled (PCI DSS 8.3.6)"));
            var h = L("pwdHistoryLength"); Add(c.T("Pamiętane poprzednie hasła", "Password history"), h?.ToString(CultureInfo.InvariantCulture), h is null ? null : h >= 4, c.T("co najmniej 4 (PCI DSS 8.3.7)", "at least 4 (PCI DSS 8.3.7)"));
            var a = Days("maxPwdAge"); Add(c.T("Maksymalny wiek hasła", "Maximum password age"), a is null ? null : double.IsInfinity(a.Value) ? c.T("bez ograniczenia", "unlimited") : $"{a:0} {c.T("dni", "days")}", a is null ? null : a <= 90, c.T("najwyżej 90 dni, gdy hasło jest jedynym składnikiem (PCI DSS 8.3.9)", "at most 90 days when the password is the only factor (PCI DSS 8.3.9)"));
            var lt = L("lockoutThreshold"); Add(c.T("Blokada po błędnych próbach", "Lockout after failed attempts"), lt is null ? null : lt == 0 ? c.T("wyłączona", "off") : lt.Value.ToString(CultureInfo.InvariantCulture), lt is null ? null : lt is > 0 and <= 10, c.T("od 1 do 10 prób (PCI DSS 8.3.4)", "1 to 10 attempts (PCI DSS 8.3.4)"));
            var ld = Days("lockoutDuration"); var min = ld * 1440; Add(c.T("Czas blokady", "Lockout duration"), lt == 0 ? c.T("nie dotyczy", "not applicable") : min is null ? null : double.IsInfinity(min.Value) ? c.T("do odblokowania przez administratora", "until unlocked by an administrator") : $"{min:0} min", lt == 0 || min is null ? null : min >= 29.99, c.T("co najmniej 30 minut (PCI DSS 8.3.4)", "at least 30 minutes (PCI DSS 8.3.4)"));
        }
        return new("", "", c.T("Zasady haseł domeny", "Domain password policy"), c.T("Domyślna polityka domeny z ostatniej synchronizacji, porównana z progami PCI DSS 4.0.1 jako wspólnym punktem odniesienia. Osobne polityki haseł (PSO) nie są uwzględnione; inne normy nie podają konkretnych liczb.", "The default domain policy from the last synchronization, compared with PCI DSS 4.0.1 thresholds as a common reference. Fine-grained policies (PSO) are not included; other standards do not give specific numbers."),
            [c.T("Domena", "Domain"), c.T("Ustawienie", "Setting"), c.T("Wartość", "Value"), c.T("Punkt odniesienia", "Reference"), c.T("Ocena", "Result")], rows, bad, c.T("ustawienia poniżej punktu odniesienia", "settings below the reference"));
    }

    private async Task<ReportTable> Failed(Ctx c, CancellationToken ct)
    {
        var q = new EventQuery { Domains = c.Domains, From = c.From, To = c.To, Categories = [Categories.Logon], Success = false }; var top = await store.TopAsync(q, "actor", 200, ct); var ip = await store.TopAsync(q, "ip", 100, ct);
        var (locked, more) = await Load(c, new() { Domains = [], Actions = ["user_locked"] }, ct);
        string?[] Count(string kind, GroupCount g) => [kind, g.Label ?? g.Key, g.Count.ToString(CultureInfo.InvariantCulture), c.Time(g.First), c.Time(g.Last), ""];
        List<string?[]> rows = [.. locked.GroupBy(e => (e.Domain, e.TargetSid, e.TargetName)).OrderByDescending(g => g.Count()).Select(g => new string?[] { c.T("blokada konta", "account lockout"), $"{g.Key.Domain}\\{g.Key.TargetName}", g.Count().ToString(CultureInfo.InvariantCulture), c.Time(g.Min(e => e.Time)), c.Time(g.Max(e => e.Time)), string.Join(", ", g.Select(e => e.SourceHost).OfType<string>().Distinct().Take(5)) }),
            .. top.Select(g => Count(c.T("błędne logowania, konto", "failed logons, account"), g)), .. ip.Select(g => Count(c.T("błędne logowania, adres", "failed logons, address"), g))];
        return new("", "", c.T("Błędne logowania i blokady", "Failed logons and lockouts"), c.T("Blokady kont oraz 200 kont i 100 adresów z największą liczbą nieudanych prób. Jedna próba zapisuje czasem kilka zdarzeń. Liczby nie obejmują eventów przeniesionych do archiwum.", "Account lockouts plus the 200 accounts and 100 addresses with the most failed attempts. One attempt may write several events. The counts exclude events moved to the archive."),
            [c.T("Rodzaj", "Type"), c.T("Konto lub adres", "Account or address"), c.T("Liczba", "Count"), c.T("Pierwsze", "First"), c.T("Ostatnie", "Last"), c.T("Skąd", "Source")], rows, locked.Count, c.T("blokady kont", "account lockouts"), more);
    }

    private async Task<ReportTable> Permissions(Ctx c, CancellationToken ct)
    {
        var (ev, more) = await Load(c, new() { Domains = [], Categories = [Categories.Permission] }, ct); var sids = (await store.DomainsAsync(ct)).ToDictionary(d => d.Domain, d => d.Sid); var rows = new List<(EventRow E, List<AceChange> Ch)>();
        foreach (var g in ev.Where(e => string.Equals(e.Attribute, "nTSecurityDescriptor", StringComparison.OrdinalIgnoreCase)).GroupBy(e => (e.CorrelationId, e.ObjectGuid)))
            if (g.FirstOrDefault(e => e.ValueChange == "added") is { } a) rows.Add((a, [.. Sddl.Diff(g.FirstOrDefault(e => e.ValueChange == "deleted")?.AttributeValue, a.AttributeValue, sids.GetValueOrDefault(a.Domain), c.En).Where(x => !x.Inherited)]));
        var n = await names.ForSidsAsync(rows.SelectMany(r => r.Ch).Select(x => x.Trustee), ct);
        return new("", "", c.T("Zmiany uprawnień w AD", "AD permission changes"), c.T("Kto dostał albo stracił prawa do obiektów katalogu. Bez wpisów odziedziczonych.", "Who gained or lost rights to directory objects. Inherited entries are excluded."),
            [c.T("Czas", "Time"), c.T("Domena", "Domain"), c.T("Obiekt", "Object"), c.T("Wykonawca", "Actor"), c.T("Zmiana", "Change"), c.T("Komu", "Trustee"), c.T("Prawa", "Rights"), c.T("Niebezpieczne", "Dangerous")],
            [.. rows.SelectMany(r => r.Ch.Select(x => new string?[] { c.Time(r.E.Time), r.E.Domain, r.E.ObjectDn, Who(r.E), x.Added ? c.T("dodane", "added") : c.T("usunięte", "removed"), n.TryGetValue(x.Trustee, out var t) ? t.Name : x.Trustee, (x.Allow ? "" : c.T("odmowa: ", "deny: ")) + x.Rights, c.YesNo(x.Critical) }))],
            rows.Sum(r => r.Ch.Count(x => x.Critical)), c.T("nadane niebezpieczne prawa", "dangerous rights granted"), more);
    }

    private async Task<ReportTable> Gpo(Ctx c, CancellationToken ct)
    {
        var (ev, more) = await Load(c, new() { Domains = [], Categories = [Categories.Gpo] }, ct); var gpos = await names.AllGposAsync(ct); var dcs = await DomainControllers.NamesAsync(store, await store.DomainsAsync(ct), ct);
        string Name(string? id, string? dn) => id is null ? Rdn(dn) : gpos.GetValueOrDefault(id)?.Name ?? id; var rows = new List<(DateTime Time, string?[] Row, bool Bad)>();
        string[] cols = [c.T("Czas", "Time"), c.T("Domena", "Domain"), "GPO", c.T("Wykonawca", "Actor"), c.T("Zmiana", "Change"), c.T("Przed", "Before"), c.T("Po", "After")];
        foreach (var g in ev.Where(e => e.EventId != GpoContent.EventId && !(e.ActorName ?? "$").EndsWith('$')).GroupBy(e => (e.Domain, Id: NameResolver.GpoId(e.ObjectDn), Link: e.Attribute is "gPLink" or "gPOptions" ? e.ObjectDn : null, Who: Who(e), Minute: e.Time.Ticks / TimeSpan.TicksPerMinute)))
        {
            var e = g.First(); var what = g.Key.Link is not null ? c.T("linki GPO", "GPO links") : g.Any(x => x.Action == "object_created") ? c.T("utworzenie", "created") : g.Any(x => x.Action == "object_deleted") ? c.T("usunięcie", "deleted") : c.T("edycja", "edited");
            rows.Add((e.Time, [c.Time(e.Time), e.Domain, Name(g.Key.Id, e.ObjectDn), g.Key.Who, what, "", g.Key.Link], false));
        }
        // treść zmian jest tylko tam, gdzie działa gpo-tresc.ps1
        foreach (var g in ev.Where(e => e.EventId == GpoContent.EventId && NameResolver.GpoId(e.ObjectDn) is not null && GpoHistory.Trusted(e, dcs)).GroupBy(e => (e.Domain, Id: NameResolver.GpoId(e.ObjectDn)!)).Take(500))
        {
            var changes = GpoContent.Changes(GpoContent.Snapshots((await store.GpoContentAsync(g.Key.Domain, GpoHistory.Dn(g.Key.Domain, g.Key.Id), c.To, 300, ct)).Where(e => GpoHistory.Trusted(e, dcs)))).Where(x => x.Time >= c.From).ToList();
            var who = await GpoHistory.WhoAsync(store, g.Key.Domain, g.Key.Id, changes, ct); var text = await GpoHistory.SidNamesAsync(names, changes.SelectMany(x => x.Diffs).SelectMany(d => new[] { d.Name, d.Before, d.After }), ct);
            foreach (var x in changes) foreach (var d in x.Diffs)
                rows.Add((x.Time, [c.Time(x.Time), g.Key.Domain, Name(g.Key.Id, null), x.Bypass ? c.T("nieznany: pliki zmieniono poza edytorem", "unknown: files changed outside the editor") : string.Join(", ", who[x.Id].Select(w => w.Name)), text(d.Name), text(d.Before)?.Clip(1000), text(d.After)?.Clip(1000)], d.Sensitive || x.Bypass));
        }
        return new("", "", c.T("Zmiany zasad grupy (GPO)", "Group Policy changes"), c.T("Utworzenie, edycja, usunięcie i linkowanie zasad oraz, jeśli na kontrolerach działa gpo-tresc.ps1, każde zmienione ustawienie.", "Creation, editing, deletion and linking of policies and, if gpo-tresc.ps1 runs on the domain controllers, every changed setting."),
            cols, [.. rows.OrderByDescending(r => r.Time).Take(MaxRows).Select(r => r.Row)], rows.Count(r => r.Bad), c.T("zmiany ustawień ważnych dla bezpieczeństwa", "changes to security-relevant settings"), more || rows.Count > MaxRows);
    }

    private async Task<ReportTable> Dormant(Ctx c, CancellationToken ct)
    {
        (string Preset, int Days, string Text)[] checks = [(DirectoryPresets.Inactive, 90, c.T("włączone, bez logowania od 90 dni", "enabled, no logon for 90 days")), (DirectoryPresets.NeverLoggedOn, 90, c.T("włączone, nigdy niezalogowane", "enabled, never logged on")), (DirectoryPresets.PasswordNotRequired, 90, c.T("hasło niewymagane", "password not required")), (DirectoryPresets.PasswordNeverExpires, 90, c.T("hasło nigdy nie wygasa", "password never expires")),
            (DirectoryPresets.OldPassword, 365, c.T("hasło starsze niż rok", "password older than a year")), (DirectoryPresets.Kerberoastable, 90, c.T("SPN na koncie użytkownika (Kerberoasting)", "SPN on a user account (Kerberoasting)")), (DirectoryPresets.NoPreauth, 90, c.T("bez preauth Kerberos (AS-REP roasting)", "no Kerberos preauth (AS-REP roasting)")), (DirectoryPresets.UnconstrainedDelegation, 90, c.T("nieograniczona delegacja", "unconstrained delegation"))];
        var rows = new List<string?[]>(); var inactive = 0; var more = false;
        foreach (var x in checks)
        {
            var l = await store.DirectoryAsync(new() { Domains = c.Domains, Types = [DirectoryTypes.User, DirectoryTypes.Computer, DirectoryTypes.ServiceAccount], Preset = x.Preset, Days = x.Days, Limit = 5000 }, ct); more |= l.Count == 5000; if (x.Preset == DirectoryPresets.Inactive) inactive = l.Count;
            rows.AddRange(l.Select(o => new string?[] { x.Text, o.Domain, o.SamName ?? o.Name, o.Type, c.YesNo(o.Enabled), c.Time(o.LastLogonAt), c.Time(o.PasswordSetAt), o.Sid }));
        }
        return new("", "", c.T("Konta nieaktywne i ryzykowne", "Dormant and risky accounts"), c.T("Stan z ostatniej synchronizacji, nie z końca okresu. Jedno konto może wystąpić kilka razy. Data ostatniego logowania w AD bywa opóźniona do 14 dni.", "State from the last synchronization, not from the end of the period. One account may appear several times. The last logon date in AD may lag by up to 14 days."),
            [c.T("Powód", "Reason"), c.T("Domena", "Domain"), c.T("Konto", "Account"), c.T("Rodzaj", "Type"), c.T("Włączone", "Enabled"), c.T("Ostatnie logowanie", "Last logon"), c.T("Zmiana hasła", "Password set"), "SID"], rows, inactive, c.T("konta włączone, bez logowania od 90 dni", "enabled accounts without logon for 90 days"), more);
    }

    private async Task<ReportTable> Alerts(Ctx c, CancellationToken ct)
    {
        var custom = await CustomRules.AllAsync(store, ct); var all = (await store.AlertsAsync(c.Domains, null, c.From, 5000, ct)).Where(a => a.FirstEvent < c.To).OrderByDescending(a => a.LastEvent).ToList(); var rows = new List<string?[]>();
        foreach (var a in all)
        {
            var notes = a.Status == "open" ? [] : (await store.AlertNotesAsync(a.Id, ct)).OrderBy(n => n.CreatedAt).ToList(); var first = notes.FirstOrDefault();
            var status = a.Status switch { "open" => c.T("nowy", "new"), "closed" => c.T("zamknięty", "closed"), "false_positive" => c.T("fałszywy alarm", "false positive"), _ => c.T("w toku", "in progress") };
            rows.Add([c.Time(a.LastEvent), a.Domain, NotifySender.Sev(a.Severity, c.En), NotifyWorker.RuleTitle(a.Rule, custom, c.En), c.En ? a.TitleEn ?? a.Title : a.Title, status, a.AssignedTo ?? notes.LastOrDefault()?.Author, first is null ? "" : $"{Math.Max(0, (first.CreatedAt - a.CreatedAt).TotalHours):0.0} h", string.Join(" | ", notes.Where(n => n.Note.Length > 0).Select(n => $"{n.Author}: {n.Note}")).Clip(1000)]);
        }
        return new("", "", c.T("Alerty i ich obsługa", "Alerts and their handling"), c.T("Alerty ze zdarzeniami z tego okresu. Status, obsługujący i notatki są z chwili utworzenia raportu.", "Alerts with events in this period. Status, handler and notes are as of report creation."),
            [c.T("Ostatnie zdarzenie", "Last event"), c.T("Domena", "Domain"), c.T("Ważność", "Severity"), c.T("Reguła", "Rule"), c.T("Alert", "Alert"), c.T("Status", "Status"), c.T("Obsługuje", "Handled by"), c.T("Czas reakcji", "Response time"), c.T("Notatki", "Notes")],
            rows, all.Count(a => a.Status == "open" && (a.Severity is "high" or "critical")), c.T("ważne alerty, którymi nikt się nie zajął", "important alerts nobody has handled"), all.Count >= 5000);
    }

    private async Task<ReportTable> Completeness(Ctx c, CancellationToken ct)
    {
        var rows = new List<string?[]>(); var bad = 0; void Add(string what, string name, string? value, bool? ok) { rows.Add([what, name, value, ok is null ? "" : ok.Value ? c.T("w porządku", "OK") : c.T("wymaga uwagi", "needs attention")]); if (ok == false) bad++; }
        var policy = await store.PolicyAsync(ct); Add(c.T("Przechowywanie", "Retention"), c.T("polityka", "policy"), policy is null ? null : c.T($"archiwum po {policy.ArchiveAfterMonths} mies., usunięcie możliwe po {policy.DeleteAfterMonths} mies.", $"archived after {policy.ArchiveAfterMonths} months, deletion allowed after {policy.DeleteAfterMonths} months"), policy is null ? null : policy.DeleteAfterMonths >= 12);
        Add(c.T("Przechowywanie", "Retention"), c.T("najstarsze zdarzenie", "oldest event"), c.Time(await store.OldestEventAsync(ct)), null);
        var log = await store.MaintenanceLogAsync(ct); Add(c.T("Dziennik utrzymania", "Maintenance log"), c.T("ciągłość wpisów", "chain of entries"), c.T($"wpisów: {log.Count}", $"entries: {log.Count}"), LogChain.IsIntact(log));
        if (c.Admin) foreach (var x in log.Where(x => x.Time >= c.From && x.Time < c.To && (x.Operation is "purge" or "retention"))) Add(c.T("Usuwanie danych", "Data deletion"), c.Time(x.Time)!, x.Details, null);
        foreach (var a in await store.AgentsAsync(ct)) { Add(c.T("Agent", "Agent"), a.Agent, c.T($"ostatni raz: {c.Time(a.SentAt)}, w kolejce: {a.QueuedBatches}", $"last seen: {c.Time(a.SentAt)}, queued: {a.QueuedBatches}"), a.SentAt > c.Now.AddMinutes(-10)); Add(c.T("Agent", "Agent"), a.Agent, c.T($"zgubione zdarzenia od instalacji: {a.MissingEvents}, odrzucone: {a.RejectedEvents}", $"events lost since installation: {a.MissingEvents}, rejected: {a.RejectedEvents}"), a.MissingEvents == 0 && a.RejectedEvents == 0); }
        foreach (var s in (await store.SourcesAsync(ct)).Where(s => c.Domains.Contains(s.Computer[(s.Computer.IndexOf('.') + 1)..], StringComparer.OrdinalIgnoreCase)).OrderBy(s => s.Computer)) Add(c.T("Źródło", "Source"), s.Computer, c.T("ostatnie zdarzenie: ", "last event: ") + c.Time(s.LastEventTime), null);
        var dir = await store.DomainsAsync(ct);
        foreach (var n in c.Domains.Order()) { var x = dir.FirstOrDefault(d => d.Domain.Equals(n, StringComparison.OrdinalIgnoreCase)); Add(c.T("Katalog AD", "AD directory"), n, x is null ? c.T("nigdy nie zsynchronizowany", "never synchronized") : c.T("ostatnia synchronizacja: ", "last synchronization: ") + c.Time(x.SyncedAt), x?.SyncedAt > c.Now.AddDays(-1)); }
        // pełne doby UTC bez ani jednego zdarzenia; dni sprzed pierwszego zdarzenia domeny się nie liczą
        var first = c.From.TimeOfDay == TimeSpan.Zero ? c.From : c.From.Date.AddDays(1); var days = await store.TimelineAsync(new() { Domains = c.Domains, From = first, To = c.To }, "domain", true, ct);
        foreach (var d in days.GroupBy(b => b.Key))
        {
            var have = d.Select(b => b.Time.Date).ToHashSet(); var gaps = new List<DateTime>(); for (var t = have.Min(); t < c.To.Date && t < c.Now.Date; t = t.AddDays(1)) if (!have.Contains(t)) gaps.Add(t);
            Add(c.T("Dni bez zdarzeń", "Days without events"), d.Key, gaps.Count == 0 ? c.T("brak", "none") : string.Join(", ", gaps.Take(40).Select(g => g.ToString("yyyy-MM-dd"))) + (gaps.Count > 40 ? "…" : ""), gaps.Count == 0);
        }
        foreach (var d in c.Domains.Where(d => !days.Any(b => b.Key.Equals(d, StringComparison.OrdinalIgnoreCase)))) Add(c.T("Dni bez zdarzeń", "Days without events"), d, c.T("w tym okresie nie ma w głównej bazie żadnego zdarzenia", "no events in the main database for this period"), false);
        return new("", "", c.T("Kompletność zbierania", "Collection completeness"), c.T("Czy dane, na których stoi ten raport, są pełne. Stan agentów i źródeł jest z chwili utworzenia raportu.", "Whether the data behind this report is complete. Agent and source status is as of report creation."),
            [c.T("Co", "What"), c.T("Element", "Item"), c.T("Wartość", "Value"), c.T("Ocena", "Result")], rows, bad, c.T("elementy wymagające uwagi", "items needing attention"));
    }

    private static readonly Dictionary<string, Txt> PanelActions = new()
    {
        ["assignment_add"] = new("nadanie roli", "role granted"), ["assignment_delete"] = new("odebranie roli", "role removed"), ["rule_change"] = new("zmiana reguły", "rule changed"), ["rule_custom_save"] = new("zapis własnej reguły", "custom rule saved"), ["rule_import"] = new("import reguł", "rules imported"), ["rule_export"] = new("eksport reguł", "rules exported"), ["rule_custom_delete"] = new("usunięcie własnej reguły", "custom rule deleted"),
        ["directory_config"] = new("synchronizacja katalogu", "directory synchronization"), ["notify_save"] = new("zapis powiadomień", "notifications saved"), ["notify_delete"] = new("usunięcie powiadomień", "notifications deleted"), ["report_run"] = new("utworzenie raportu", "report created"), ["report_sign"] = new("podpis raportu", "report signed"),
        ["report_save"] = new("zapis raportu cyklicznego", "recurring report saved"), ["report_delete"] = new("usunięcie raportu cyklicznego", "recurring report deleted"), ["export"] = new("eksport", "export"), ["login_denied"] = new("odmowa wejścia", "access denied"),
    };
    private async Task<ReportTable> PanelAccess(Ctx c, CancellationToken ct)
    {
        var rows = new List<string?[]>(); string[] cols = [c.T("Rodzaj", "Type"), c.T("Czas", "Time"), c.T("Kto", "Who"), c.T("Szczegóły", "Details")]; var title = c.T("Dostęp do ADMonitoring", "Access to ADMonitoring");
        if (!c.Admin) return new("", "", title, c.T("Pominięte: role i dziennik panelu widzi tylko administrator ADMonitoring. Raport z tą sekcją musi utworzyć administrator albo harmonogram.", "Omitted: panel roles and the panel log are visible only to an ADMonitoring administrator. A report with this section must be created by an administrator or by the schedule."), cols, rows);
        string Doms(string d) => d == "*" ? d : string.Join(",", d.Split(',').Intersect(c.Domains, StringComparer.OrdinalIgnoreCase));
        foreach (var a in (await store.AssignmentsAsync(ct)).Where(a => a.Domains == "*" || a.Domains.Split(',').Intersect(c.Domains, StringComparer.OrdinalIgnoreCase).Any())) rows.Add([c.T("rola teraz", "current role"), c.Time(a.CreatedAt), a.CreatedBy, $"{a.GroupName}: {a.Role} ({Doms(a.Domains)})"]);
        long? before = null;
        while (c.AllDomains && rows.Count < MaxRows)
        {
            var page = await store.PanelAuditAsync(before, 1000, ct); rows.AddRange(page.Where(x => x.Time >= c.From && x.Time < c.To && PanelActions.ContainsKey(x.Action)).Select(x => new string?[] { PanelActions[x.Action].For(c.En), c.Time(x.Time), x.UserName, (c.En ? AuditText.En(x.Action, x.Details) : x.Details).Clip(500) }));
            if (page.Count < 1000 || page[^1].Time < c.From) break; before = page[^1].Id;
        }
        return new("", "", title, (c.AllDomains ? "" : c.T("Raport nie obejmuje wszystkich domen, więc ma tylko role, bez dziennika panelu. ", "This report does not cover all domains, so it lists only roles, without the panel log. ")) + c.T("Role w panelu oraz zmiany ról, reguł, powiadomień i raportów, eksporty i odmowy z tego okresu. Członkowie grupy administratorów mają zawsze pełne prawa.", "Panel roles, plus changes to roles, rules, notifications and reports, exports and denials in this period. Members of the administrators group always have full rights."),
            cols, rows);
    }

    private static readonly Dictionary<string, Txt> Actions = new()
    {
        ["user_created"] = new("utworzenie użytkownika", "user created"), ["user_deleted"] = new("usunięcie użytkownika", "user deleted"), ["user_enabled"] = new("włączenie konta", "account enabled"), ["user_disabled"] = new("wyłączenie konta", "account disabled"), ["account_renamed"] = new("zmiana nazwy konta", "account renamed"),
        ["computer_created"] = new("utworzenie komputera", "computer created"), ["computer_deleted"] = new("usunięcie komputera", "computer deleted"), ["member_added"] = new("dodanie do grupy", "member added"), ["member_removed"] = new("usunięcie z grupy", "member removed"), ["group_created"] = new("utworzenie grupy", "group created"),
        ["group_deleted"] = new("usunięcie grupy", "group deleted"), ["group_changed"] = new("zmiana grupy", "group changed"), ["group_type_changed"] = new("zmiana rodzaju grupy", "group type changed"), ["password_reset"] = new("reset hasła", "password reset"), ["dsrm_password_set"] = new("zmiana hasła DSRM", "DSRM password set"),
        ["cert_revoked"] = new("unieważnienie certyfikatu", "certificate revoked"), ["ca_permissions_changed"] = new("zmiana uprawnień urzędu", "CA permissions changed"), ["ca_audit_changed"] = new("zmiana audytu urzędu", "CA audit changed"), ["ca_manager_settings_changed"] = new("zmiana ograniczeń menedżerów urzędu", "CA manager restrictions changed"),
        ["ca_config_changed"] = new("zmiana konfiguracji urzędu", "CA configuration changed"), ["ca_rows_deleted"] = new("usunięcie wpisów z bazy urzędu", "CA database rows deleted"), ["ca_key_retrieved"] = new("odzyskanie klucza prywatnego", "private key recovered"), ["ca_restore"] = new("odtworzenie urzędu z kopii", "CA restored from backup"),
        ["trust_created"] = new("utworzenie zaufania", "trust created"), ["trust_removed"] = new("usunięcie zaufania", "trust removed"), ["trust_changed"] = new("zmiana zaufania", "trust changed"), ["kerberos_policy_changed"] = new("zmiana polityki Kerberos", "Kerberos policy changed"), ["domain_policy_changed"] = new("zmiana polityki domeny", "domain policy changed"),
        ["audit_policy_changed"] = new("zmiana polityki audytu", "audit policy changed"), ["user_right_assigned"] = new("nadanie prawa użytkownika", "user right assigned"), ["user_right_removed"] = new("odebranie prawa użytkownika", "user right removed"), ["system_access_granted"] = new("nadanie prawa logowania", "logon right granted"),
        ["system_access_removed"] = new("odebranie prawa logowania", "logon right removed"), ["security_log_cleared"] = new("wyczyszczenie dziennika zabezpieczeń", "security log cleared"), ["log_cleared"] = new("wyczyszczenie dziennika", "log cleared"),
    };
    private static string Action(EventRow e, bool en) => (Actions.TryGetValue(e.Action, out var t) ? t.For(en) : e.Action) + (e.Success ? "" : en ? " (failed)" : " (nieudane)");

    // ---------- zapis

    private static byte[] Csv(List<ReportTable> tables, Ctx c)
    {
        using var m = new MemoryStream(); using (var z = new ZipArchive(m, ZipArchiveMode.Create, true))
            for (var i = 0; i < tables.Count; i++)
            {
                var e = z.CreateEntry($"{i + 1:00}-{tables[i].Id}.csv", CompressionLevel.Optimal); e.LastWriteTime = new DateTimeOffset(c.Now); using var w = new StreamWriter(e.Open(), new UTF8Encoding(true));
                w.WriteLine(string.Join(';', tables[i].Columns.Select(EventsApi.Csv))); foreach (var r in tables[i].Rows) w.WriteLine(string.Join(';', r.Select(EventsApi.Csv)));
            }
        return m.ToArray();
    }

    private static string Html(string id, ReportPack pack, Ctx c, List<ReportTable> tables, string by)
    {
        static string E(string? s) => WebUtility.HtmlEncode(s ?? ""); var b = new StringBuilder();
        b.Append($"<!doctype html><html lang=\"{(c.En ? "en" : "pl")}\"><head><meta charset=\"utf-8\"><title>{E(c.Def.Name)}</title><style>").Append("""
            body{font:13px/1.45 "Segoe UI",Arial,sans-serif;color:#1c1c1a;margin:32px auto;max-width:1200px;padding:0 24px}h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 4px}p{margin:4px 0 10px;max-width:900px}
            table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #d5d4cf;padding:4px 7px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#f1f0ec;font-weight:600}
            .m{color:#5d5c57}.r{font-size:12px;color:#5d5c57}.a{font-weight:600;color:#a32020}.n td{border:0;border-bottom:1px solid #d5d4cf}.sig td{height:34px}thead{display:table-header-group}tr{break-inside:avoid}h2{break-after:avoid}a{color:#1a5fb4}
            @media print{body{margin:0;max-width:none;padding:0;font-size:10px}@page{margin:14mm;size:A4 landscape}}
            """).Append("</style></head><body>");
        b.Append($"<h1>{E(c.Def.Name)}</h1><p class=\"m\">{E(pack.Name.For(c.En))}</p><table class=\"n\"><tbody>");
        void Head(string k, string? v) => b.Append($"<tr><td style=\"width:190px\" class=\"m\">{E(k)}</td><td>{E(v)}</td></tr>");
        Head(c.T("Okres", "Period"), $"{c.Time(c.From)} – {c.Time(c.To)}"); Head(c.T("Strefa czasowa", "Time zone"), Zone.Id); Head(c.T("Domeny", "Domains"), string.Join(", ", c.Domains.Order())); Head(c.T("Utworzono", "Created"), $"{c.Time(c.Now)}, {by}"); Head(c.T("Numer raportu", "Report number"), id);
        b.Append($"</tbody></table><p>{E(pack.Purpose.For(c.En))}</p>");
        if (pack.Id != "general") b.Append($"<p><b>{E(c.T("To materiał dowodowy, nie potwierdzenie zgodności.", "This is evidence, not a statement of compliance."))}</b> {E(c.T("Odnośniki wskazują wymagania, do których sekcja może się przydać; o spełnieniu decyduje audytor.", "References show requirements a section may support; the auditor decides whether they are met."))}{(pack.OutOfScope is { } o ? " " + E(c.T("Poza zakresem: ", "Out of scope: ")) + E(o.For(c.En)) : "")}</p>");
        b.Append($"<h2>{E(c.T("Podsumowanie", "Summary"))}</h2><table><thead><tr><th>{E(c.T("Sekcja", "Section"))}</th><th>{E(c.T("Wymagania", "Requirements"))}</th><th>{E(c.T("Pozycji", "Items"))}</th><th>{E(c.T("Do sprawdzenia", "To review"))}</th></tr></thead><tbody>");
        foreach (var t in tables) b.Append($"<tr><td><a href=\"#{t.Id}\">{E(t.Title)}</a></td><td>{E(t.Refs)}</td><td>{t.Rows.Count}{(t.Truncated ? "+" : "")}</td><td>{(t.Attention > 0 ? $"<span class=\"a\">{t.Attention}</span> {E(t.AttentionText)}" : "")}</td></tr>");
        b.Append("</tbody></table>");
        foreach (var t in tables)
        {
            b.Append($"<h2 id=\"{t.Id}\">{E(t.Title)}</h2>{(t.Refs.Length > 0 ? $"<div class=\"r\">{E(t.Refs)}</div>" : "")}<p class=\"m\">{E(t.Text)}</p>{(t.Warning is null ? "" : $"<p class=\"a\">{E(t.Warning)}</p>")}");
            if (t.Rows.Count == 0 && t.Warning is not null) continue;
            if (t.Rows.Count == 0) { b.Append($"<p>{E(c.T("Brak pozycji w tym okresie.", "No items in this period."))}</p>"); continue; }
            b.Append("<table><thead><tr>").Append(string.Concat(t.Columns.Select(x => $"<th>{E(x)}</th>"))).Append("</tr></thead><tbody>");
            foreach (var r in t.Rows.Take(HtmlRows)) b.Append("<tr>").Append(string.Concat(r.Select(x => $"<td>{E(x)}</td>"))).Append("</tr>");
            b.Append("</tbody></table>");
            if (t.Rows.Count > HtmlRows) b.Append($"<p class=\"m\">{E(c.T($"Pokazano {HtmlRows} z {t.Rows.Count}. Reszta jest w plikach CSV.", $"Showing {HtmlRows} of {t.Rows.Count}. The rest is in the CSV files."))}</p>");
            if (t.Truncated) b.Append($"<p class=\"a\">{E(c.T("Pozycji było więcej, niż mieści raport. Zawęź okres albo domeny.", "There were more items than the report can hold. Narrow the period or domains."))}</p>");
        }
        b.Append($"<h2>{E(c.T("Przegląd", "Review"))}</h2><p class=\"m\">{E(c.T("Przegląd można też podpisać w panelu; zapisuje się wtedy osoba, czas i skrót raportu.", "The review can also be signed in the panel, which records the person, time and report hash."))}</p><table class=\"sig\"><tbody>");
        foreach (var x in new[] { c.T("Sprawdził(a)", "Reviewed by"), c.T("Data", "Date"), c.T("Uwagi", "Notes"), c.T("Podpis", "Signature") }) b.Append($"<tr><td style=\"width:190px\">{E(x)}</td><td></td></tr>");
        return b.Append("</tbody></table></body></html>").ToString();
    }
}
