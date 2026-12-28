using System.Text.RegularExpressions;

namespace ADMonitoring.Server;

/// <summary>Alerty sprzed wersji 1.1 mają tylko polski tekst. Panel po angielsku tłumaczy je przy wyświetlaniu według dawnych wzorców.</summary>
public static class LegacyAlerts
{
    private static readonly (Regex Pl, string En)[] Titles = Make(
        (@"^(?:Linki GPO|GPO linki): (.+)$", "GPO links: $1"),
        (@"^Wyczyszczono dziennik na (.+)$", "Event log cleared on $1"),
        (@"^Historia SID: (.+)$", "SID history: $1"),
        (@"^Hasło DSRM zmienione na (.+)$", "DSRM password changed on $1"),
        (@"^Relacja zaufania: utworzona$", "Trust created"), (@"^Relacja zaufania: usunięta$", "Trust removed"), (@"^Relacja zaufania: zmieniona$", "Trust changed"),
        (@"^Zmiana polityki na (.+)$", "Policy change on $1"),
        (@"^Usługa (.+) na (\S+)$", "Service $1 on $2"),
        (@"^Zadanie (.+) na (\S+)$", "Task $1 on $2"),
        (@"^Preauth wyłączone: (.+)$", "Preauthentication disabled: $1"),
        (@"^SPN dodany: (.+)$", "SPN added: $1"),
        (@"^Uprawnienia(?: do|:) (.+)$", "Permissions on $1"),
        (@"^Błędne hasła dla (\d+) kont ze źródła (.+)$", "Wrong passwords for $1 accounts from $2"),
        (@"^(\d+) błędnych haseł: (.+)$", "$1 wrong passwords: $2"),
        (@"^(.+): logowanie po (\d+) błędach$", "$1: logon after $2 failures"),
        (@"^(.+): bilety RC4 do wielu usług$", "$1: RC4 tickets for many services"),
        (@"^Zablokowane konta: (\d+)$", "Locked accounts: $1"),
        (@"^Konto (.+) istniało (\d+) min$", "Account $1 existed $2 min"),
        (@"^Agent (.+) nie zgłasza się$", "Agent $1 is not reporting"),
        (@"^Agent (.+): brakuje (\d+) eventów$", "Agent $1: $2 events missing"),
        (@"^Certyfikat agenta (.+) wygasa (.+)$", "Agent $1 certificate expires $2"),
        (@"^(.+) milczy$", "$1 is silent"),
        (@"^(.+) dodany do (.+)$", "$1 added to $2"));

    private static readonly (Regex Pl, string En)[] DetailRules = Make(
        (@"Wykonał: (.+?) na (\S+?)\.(?=\s|$)", "By $1 on $2."),
        (@"Wykonał: (.+?)\.(?=\s|$)", "By $1."),
        (@"Wynik: udane\.", "Result: success."), (@"Wynik: nieudane\.", "Result: failure."),
        (@"^Konta: ", "Accounts: "), (@"^Źródła: ", "Sources: "), (@"^Usługi: ", "Services: "),
        (@"^Udane z: (.+?)\. Błędy z: ", "Succeeded from: $1. Failures from: "),
        (@"^Utworzył: (.+), usunął: (.+)\.$", "Created by $1, deleted by $2."),
        (@"^Ostatni event: ", "Last event: "),
        (@"^Ostatni sygnał: (.+?) UTC\. Eventy czekają na WEC\.$", "Last signal: $1 UTC. Events are waiting on WEC."),
        (@"^Po wygaśnięciu agent przestanie wysyłać eventy\.$", "After it expires the agent will stop sending events."),
        (@"^Tych eventów nie było już w dzienniku WEC ani w jego archiwach\.$", "These events were no longer in the WEC log or its archives."));

    private static (Regex, string)[] Make(params (string Pl, string En)[] p) => [.. p.Select(x => (new Regex(x.Pl, RegexOptions.CultureInvariant), x.En))];

    public static string Title(string pl) => Titles.FirstOrDefault(t => t.Pl.IsMatch(pl)) is { Pl: not null } t ? t.Pl.Replace(pl, t.En) : pl;
    // nazwy praw z alertów o uprawnieniach; dłuższe najpierw, żeby „lista obiektu” nie stała się „list obiektu”
    private static readonly (Regex Pl, string En)[] Rights = [.. Sddl.Words.Where(w => w.Pl != w.En).DistinctBy(w => w.Pl).OrderByDescending(w => w.Pl.Length).Select(w => (new Regex($@"(?<=[:,]\s|\()({Regex.Escape(w.Pl)})(?=,|;|\.|\)|$)", RegexOptions.CultureInvariant), w.En))];
    public static string Details(string? pl) => pl is null ? "" : Rights.Aggregate(DetailRules.Aggregate(pl, (s, d) => d.Pl.Replace(s, d.En)), (s, d) => d.Pl.Replace(s, d.En));
}

/// <summary>Dziennik panelu zapisuje szczegóły po polsku i ich nie zmienia (wpisy są tylko dopisywane); po angielsku tłumaczymy je przy wyświetlaniu.</summary>
public static class AuditText
{
    private static readonly (Regex Pl, string En)[] Common = [.. new (string, string)[]
    {
        (@"^formularz: błędna nazwa lub hasło$", "form: wrong user name or password"),
        (@"^SSO: wymagany Kerberos$", "SSO: Kerberos required"),
        (@"^zbyt wiele prób$", "too many attempts"),
        (@": brak dostępu \(grupa lub konto wyłączone\)$", ": no access (group or disabled account)"),
        (@"^formularz\b", "form"),
        (@"\bWYŁĄCZONA\b", "DISABLED"), (@"\bwłączona\b", "enabled"),
        (@", próg (\d+), okno (\d+)$", ", threshold $1, window $2"),
        (@"^dodane: (\d+), zastąpione: (\d+), pominięte: (\d+)$", "added: $1, replaced: $2, skipped: $3"),
        (@"\bco (\d+) min;", "every $1 min;"),
        (@"; nowe hasło: ", "; new password: "),
        (@"; powód: ", "; reason: "),
        (@"^(.+): (\w+) na (.+)$", "$1: $2 on $3"),
    }.Select(x => (new Regex(x.Item1, RegexOptions.CultureInvariant), x.Item2))];

    public static string En(string action, string details)
    {
        switch (action)
        {
            case "alert_update" when details.LastIndexOf(": ", StringComparison.Ordinal) is > 0 and var i:
                return LegacyAlerts.Title(details[..i]) + details[i..];
            case "rule_change" when details.IndexOf(": ", StringComparison.Ordinal) is > 0 and var i && AlertRules.All.FirstOrDefault(r => r.Title.Pl == details[..i]) is { } r:
                details = r.Title.En + details[i..]; break;
            case "login" or "logout" or "login_failed" or "login_denied" or "login_throttled" or "rule_change" or "rule_custom_save" or "rule_import" or "directory_config" or "report_run" or "report_open" or "report_sign" or "report_save" or "report_delete" or "notify_save" or "notify_delete" or "notify_test" or "request_create" or "assignment_add" or "assignment_delete": break;
            default: return details;
        }
        if (action is not ("assignment_add" or "assignment_delete")) return Common.Where(c => !c.Pl.ToString().Contains(" na ")).Aggregate(details, (s, c) => c.Pl.Replace(s, c.En));
        return Common.Aggregate(details, (s, c) => c.Pl.Replace(s, c.En));
    }
}
