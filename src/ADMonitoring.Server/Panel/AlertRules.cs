using ADMonitoring.Core;

namespace ADMonitoring.Server;

public sealed record RuleInfo(string Id, string Severity, Txt Title, Txt Description, Txt? ThresholdLabel = null, int DefaultThreshold = 0, int DefaultMinutes = 0)
{
    /// <summary>Postać dla panelu, w jego języku.</summary>
    public object View(bool en) => new { Id, Severity, Title = Title.For(en), Description = Description.For(en), ThresholdLabel = ThresholdLabel?.For(en), DefaultThreshold, DefaultMinutes };
}
public sealed record RuleConfig(bool Enabled, int Threshold, int Minutes);

public static class AlertRules
{
    public static readonly RuleInfo[] All =
    [
        new("privileged_member_added", "critical", new("Dodanie do grupy uprzywilejowanej", "Member added to a privileged group"), new("Nowy członek grupy dającej kontrolę nad domeną, np. Domain Admins.", "A new member of a group that controls the domain, e.g. Domain Admins.")),
        new("dangerous_acl", "critical", new("Niebezpieczne uprawnienia w AD", "Dangerous AD permissions"), new("Nadanie pełnej kontroli, zmiany uprawnień, resetu hasła albo replikacji katalogu (DCSync).", "Full control, permission changes, password reset or directory replication (DCSync) granted.")),
        new("log_cleared", "critical", new("Wyczyszczony dziennik", "Event log cleared"), new("Ktoś wyczyścił dziennik Security lub inny dziennik Windows.", "Someone cleared the Security log or another Windows event log.")),
        new("sid_history", "critical", new("Zmiana historii SID", "SID history change"), new("Dopisanie sIDHistory pozwala przejąć uprawnienia innego konta.", "Adding sIDHistory lets an account take over the permissions of another account.")),
        new("gpo_sensitive", "high", new("Groźna zmiana w treści GPO", "Sensitive change in GPO content"), new("W GPO zmieniono skrypt, zadanie, usługę, prawa użytkowników, członków grup, audyt, instalację programu albo ustawienie zabezpieczeń. Wymaga skryptu gpo-tresc.ps1 na kontrolerach.", "A script, task, service, user right, group membership, audit, software installation or security setting changed in a GPO. Requires the gpo-tresc.ps1 script on domain controllers.")),
        new("gpo_bypass", "critical", new("Zmiana plików GPO z pominięciem edytora", "GPO files changed outside the editor"), new("Pliki zasady w SYSVOL zmieniły się, a jej numer wersji nie. Edytor zasad zawsze go podnosi. Wymaga skryptu gpo-tresc.ps1 na kontrolerach.", "The policy files in SYSVOL changed but the version number did not. The policy editor always raises it. Requires the gpo-tresc.ps1 script on domain controllers.")),
        new("password_spray", "high", Txt.Same("Password spray"), new("Wiele różnych kont z błędnym hasłem z jednego źródła w krótkim czasie.", "Many different accounts with a wrong password from one source in a short time."), new("Liczba kont", "Accounts"), 8, 15),
        new("brute_force", "high", new("Zgadywanie hasła", "Password guessing"), new("Wiele błędnych haseł dla jednego konta.", "Many wrong passwords for one account."), new("Liczba prób", "Attempts"), 10, 10),
        new("success_after_failures", "high", new("Udane logowanie po serii błędów", "Successful logon after failures"), new("Konto zalogowało się zaraz po wielu błędnych hasłach.", "The account signed in right after many wrong passwords."), new("Liczba błędów", "Failures"), 8, 15),
        new("kerberoasting", "high", new("Możliwy Kerberoasting", "Possible Kerberoasting"), new("Jedno konto pobrało bilety RC4 do wielu usług.", "One account requested RC4 tickets for many services."), new("Liczba usług", "Services"), 5, 10),
        new("mass_lockout", "high", new("Masowe blokady kont", "Mass account lockouts"), new("Wiele zablokowanych kont w jednej domenie.", "Many locked accounts in one domain."), new("Liczba kont", "Accounts"), 5, 15),
        new("preauth_disabled", "high", new("Wyłączone preauth Kerberos", "Kerberos preauthentication disabled"), new("Hasło takiego konta można łamać bez logowania (AS-REP roasting).", "The password of such an account can be cracked without signing in (AS-REP roasting).")),
        new("password_age_reset", "high", new("Odnowiony wiek hasła bez zmiany hasła", "Password age reset without a password change"), new("Ktoś zaznaczył i zaraz odznaczył „Użytkownik musi zmienić hasło” (albo ustawił pwdLastSet = -1). Stare hasło liczy się od nowa jak świeże i omija politykę wygasania.", "Someone set and then cleared \"User must change password\" (or set pwdLastSet = -1). The old password counts as new again and bypasses the expiry policy.")),
        new("short_lived_account", "high", new("Konto utworzone i szybko usunięte", "Account created and quickly deleted"), new("Konto istniało krótko, co bywa śladem ataku.", "The account existed only briefly, which can be a sign of an attack."), new("Maks. godzin", "Max hours"), 24, 0),
        new("service_on_dc", "high", new("Nowa usługa na kontrolerze domeny", "New service on a domain controller"), new("Instalacja usługi na serwerze z rolą DC.", "A service was installed on a domain controller.")),
        new("dsrm_password", "high", new("Zmiana hasła DSRM", "DSRM password change"), new("DSRM to lokalny administrator kontrolera domeny.", "DSRM is the local administrator of a domain controller.")),
        new("trust_changed", "high", new("Zmiana relacji zaufania", "Trust change"), new("Utworzenie, zmiana lub usunięcie zaufania między domenami.", "A trust between domains was created, changed or removed.")),
        new("policy_changed", "high", new("Zmiana polityki domeny lub audytu", "Domain or audit policy change"), new("Zmiana wykonana przez użytkownika, a nie przez samo stosowanie GPO.", "A change made by a user, not by Group Policy processing.")),
        new("gpo_changed", "medium", new("Zmiana GPO", "GPO change"), new("Utworzenie, edycja, podlinkowanie lub usunięcie zasady grupy.", "A Group Policy object was created, edited, linked or deleted.")),
        new("spn_added", "medium", new("SPN dodany do konta użytkownika", "SPN added to a user account"), new("Konto staje się celem Kerberoastingu.", "The account becomes a Kerberoasting target.")),
        new("task_on_dc", "medium", new("Zadanie harmonogramu na kontrolerze domeny", "Scheduled task on a domain controller"), new("Nowe zadanie utworzone przez użytkownika.", "A new task created by a user.")),
        new("source_silent", "high", new("Serwer przestał przesyłać eventy", "Server stopped sending events"), new("Od dłuższego czasu nie przyszedł żaden event z serwera.", "No event has arrived from the server for a long time."), new("Maks. minut ciszy", "Max silent minutes"), 60, 0),
        new("notify_failed", "high", new("Powiadomienia nie wychodzą", "Notifications are not going out"), new("Kanał powiadomień nie działa po trzech próbach. Alerty są w panelu, ale nikt ich nie dostał tym kanałem.", "A notification channel failed three times. The alerts are in the panel, but nobody received them through this channel.")),
        new("agent_problem", "critical", new("Problem z agentem WEC", "WEC agent problem"), new("Agent nie zgłasza się, zgubił eventy albo jego certyfikat wygasa.", "The agent is not reporting, lost events or its certificate is expiring.")),
    ];
    public static RuleInfo Get(string id) => All.First(r => r.Id == id);
}

/// <summary>Reguły działające na pojedynczym evencie. Progowe są w AlertEngine, bo potrzebują zapytań.</summary>
public static class SingleEventRules
{
    public sealed record Hit(string Rule, Txt Title, Txt Details, string? SubjectSid, string? SubjectName, string Key, Dictionary<string, string> Query);

    private static string Who(EventRow e) => e.ActorName is null ? "?" : string.IsNullOrEmpty(e.ActorDomain) ? e.ActorName : $"{e.ActorDomain}\\{e.ActorName}";
    /// <summary>„Wykonał: X na Y.” w obu językach.</summary>
    private static Txt By(EventRow e, bool where = true) => where ? new($"Wykonał: {Who(e)} na {e.Computer}.", $"By {Who(e)} on {e.Computer}.") : new($"Wykonał: {Who(e)}.", $"By {Who(e)}.");
    private static bool ByMachine(EventRow e) => e.ActorName is null || e.ActorName.EndsWith('$') || e.ActorSid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20";
    private static Dictionary<string, string> Corr(EventRow e) => e.CorrelationId is not null ? new() { ["correlationId"] = e.CorrelationId } : new() { ["computer"] = e.Computer, ["eventId"] = e.EventId.ToString(), ["sid"] = e.TargetSid ?? e.ActorSid ?? "" };
    private static string Member(EventRow e) => Rdn(e.MemberName) switch { "?" => e.MemberSid ?? "?", var n => n };
    private static string Rdn(string? dn) => dn is null ? "?" : dn.Split(',')[0] is var r && r.IndexOf('=') is > 0 and var i ? r[(i + 1)..] : dn;

    public static IEnumerable<Hit> Check(EventFull e, ISet<string> domainControllers, Func<string, string?> gpoName)
    {
        var key = $"{e.Computer}|{e.Channel}|{e.RecordId}|{e.Time.Ticks}";
        switch (e.Action)
        {
            case "member_added" when WellKnownSids.IsPrivilegedGroup(e.TargetSid, e.TargetName) && !(e.TargetSid ?? "").EndsWith("-516"):
                yield return new("privileged_member_added", new($"{Member(e)} dodany do {e.TargetName}", $"{Member(e)} added to {e.TargetName}"), By(e), e.MemberSid, Rdn(e.MemberName), key, new() { ["targetSid"] = e.TargetSid ?? "", ["category"] = "group" }); break;
            case "security_log_cleared" or "log_cleared":
                yield return new("log_cleared", new($"Wyczyszczono dziennik na {e.Computer}", $"Event log cleared on {e.Computer}"), By(e, false), e.ActorSid, e.ActorName, key, new() { ["computer"] = e.Computer, ["action"] = e.Action }); break;
            case "sid_history_added" or "sid_history_failed":
                yield return new("sid_history", new($"Historia SID: {e.TargetName}", $"SID history: {e.TargetName}"), By(e) + (e.Success ? new Txt(" Wynik: udane.", " Result: success.") : new Txt(" Wynik: nieudane.", " Result: failure.")), e.TargetSid, e.TargetName, key, Corr(e)); break;
            case "dsrm_password_set":
                yield return new("dsrm_password", new($"Hasło DSRM zmienione na {e.Computer}", $"DSRM password changed on {e.Computer}"), By(e, false), e.ActorSid, e.ActorName, key, Corr(e)); break;
            case "trust_created" or "trust_removed" or "trust_changed":
                yield return new("trust_changed", e.Action switch { "trust_created" => new("Relacja zaufania: utworzona", "Trust created"), "trust_removed" => new("Relacja zaufania: usunięta", "Trust removed"), _ => new Txt("Relacja zaufania: zmieniona", "Trust changed") }, By(e), e.ActorSid, e.ActorName, key, Corr(e)); break;
            case "audit_policy_changed" or "domain_policy_changed" or "kerberos_policy_changed" or "user_right_assigned" when !ByMachine(e):
                yield return new("policy_changed", new($"Zmiana polityki na {e.Computer}", $"Policy change on {e.Computer}"), By(e, false), e.ActorSid, e.ActorName, key, new() { ["category"] = "policy", ["computer"] = e.Computer }); break;
            case "service_installed" when domainControllers.Contains(e.Computer) && e.Channel == "Security":
                yield return new("service_on_dc", new($"Usługa {e.TargetName} na {e.Computer}", $"Service {e.TargetName} on {e.Computer}"), By(e, false), e.ActorSid, e.ActorName, key, new() { ["action"] = "service_installed", ["computer"] = e.Computer }); break;
            case "task_created" when domainControllers.Contains(e.Computer) && !ByMachine(e):
                yield return new("task_on_dc", new($"Zadanie {e.TargetName} na {e.Computer}", $"Task {e.TargetName} on {e.Computer}"), By(e, false), e.ActorSid, e.ActorName, key, new() { ["action"] = "task_created", ["computer"] = e.Computer }); break;
            // %%2096: „Don't Require Preauth” - Enabled
            case "user_changed" when e.Data.Contains("%%2096"):
                yield return new("preauth_disabled", new($"Preauth wyłączone: {e.TargetName}", $"Preauthentication disabled: {e.TargetName}"), By(e), e.TargetSid, e.TargetName, key, new() { ["sid"] = e.TargetSid ?? "", ["category"] = "account" }); break;
        }
        if (e.EventId == 5136 && e.ValueChange == "added" && e.Attribute == "servicePrincipalName" && e.ObjectClass == "user")
            yield return new("spn_added", new($"SPN dodany: {Rdn(e.ObjectDn)}", $"SPN added: {Rdn(e.ObjectDn)}"), $"{e.AttributeValue}. " + By(e, false), null, Rdn(e.ObjectDn), $"{e.ObjectGuid}|{e.AttributeValue}|{e.Time:yyyyMMdd}", Corr(e));
        if (e.Category == Categories.Gpo && !ByMachine(e))
        {
            // edycja GPO to seria eventów, także w podkontenerach Machine i User; jeden alert na GPO i wykonawcę na godzinę
            var id = NameResolver.GpoId(e.ObjectDn); var link = e.Attribute == "gPLink";
            if (link || id is not null)
                yield return new("gpo_changed", link ? new($"Linki GPO: {Rdn(e.ObjectDn)}", $"GPO links: {Rdn(e.ObjectDn)}") : Txt.Same($"GPO {gpoName(id!) ?? id}"), By(e), e.ActorSid, e.ActorName, $"{(link ? e.ObjectDn : id)}|{e.ActorSid}|{e.Time:yyyyMMddHH}", new() { ["category"] = "gpo", ["text"] = link ? e.ObjectDn!.Clip(400) : id!, ["domain"] = e.Domain });
        }
    }
}
