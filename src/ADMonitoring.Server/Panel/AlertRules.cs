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
    /// <summary>Alerty o trwającym stanie, a nie o zdarzeniach: ich czas przesuwa zegar, więc nowszy czas nie znaczy, że coś doszło.</summary>
    public static readonly string[] States = ["agent_problem", "source_silent", "files_server_silent"];

    public static readonly RuleInfo[] All =
    [
        new("privileged_member_added", "critical", new("Dodanie do grupy uprzywilejowanej", "Member added to a privileged group"), new("Nowy członek grupy dającej kontrolę nad domeną, np. Domain Admins, albo grupy administratorów lub czyszczenia ADMonitoring.", "A new member of a group that controls the domain, e.g. Domain Admins, or of the ADMonitoring administrators or deletion group.")),
        new("dangerous_acl", "critical", new("Niebezpieczne uprawnienia w AD", "Dangerous AD permissions"), new("Nadanie pełnej kontroli, zmiany uprawnień, resetu hasła albo replikacji katalogu (DCSync).", "Full control, permission changes, password reset or directory replication (DCSync) granted.")),
        new("log_cleared", "critical", new("Wyczyszczony dziennik", "Event log cleared"), new("Ktoś wyczyścił dziennik Security lub inny dziennik Windows.", "Someone cleared the Security log or another Windows event log.")),
        new("sid_history", "critical", new("Zmiana historii SID", "SID history change"), new("Dopisanie sIDHistory pozwala przejąć uprawnienia innego konta.", "Adding sIDHistory lets an account take over the permissions of another account.")),
        new("gpo_sensitive", "high", new("Groźna zmiana w treści GPO", "Sensitive change in GPO content"), new("W GPO zmieniono skrypt, zadanie, usługę, prawa użytkowników, członków grup, audyt, instalację programu albo ustawienie zabezpieczeń. Wymaga skryptu gpo-tresc.ps1 na kontrolerach.", "A script, task, service, user right, group membership, audit, software installation or security setting changed in a GPO. Requires the gpo-tresc.ps1 script on domain controllers.")),
        new("gpo_bypass", "critical", new("Zmiana plików GPO z pominięciem edytora", "GPO files changed outside the editor"), new("Pliki zasady w SYSVOL zmieniły się, a jej numer wersji nie. Edytor zasad zawsze go podnosi. Wymaga skryptu gpo-tresc.ps1 na kontrolerach.", "The policy files in SYSVOL changed but the version number did not. The policy editor always raises it. Requires the gpo-tresc.ps1 script on domain controllers.")),
        new("cert_impersonation", "critical", new("Certyfikat na cudze konto", "Certificate for someone else's account"), new("Urząd wydał certyfikat, którym wnioskodawca zaloguje się jako ktoś inny. Zwykłe wydania nie dają alertu. Krytyczny, gdy celem jest administrator albo kontroler domeny. Wymaga eventów z urzędu certyfikacji.", "The CA issued a certificate that lets the requester log on as someone else. Ordinary issuance raises no alert. Critical when the target is an administrator or a domain controller. Requires events from the CA.")),
        new("cert_powerful", "high", new("Certyfikat, który pozwala działać za innych", "Certificate that allows acting for others"), new("Wydano certyfikat agenta rejestracji albo bez ograniczenia zastosowań (np. podrzędnego urzędu).", "An enrollment agent certificate or one without purpose limits (e.g. a subordinate CA) was issued.")),
        new("cert_template_risk", "critical", new("Niebezpieczny szablon certyfikatu", "Dangerous certificate template"), new("Szablon wydawany przez urząd albo obiekt PKI pozwala zwykłemu kontu zdobyć cudze uprawnienia. Sprawdzany po każdej synchronizacji katalogu; alert powstaje raz, gdy słabość się pojawi albo zmieni.", "A template issued by a CA or a PKI object lets an ordinary account gain someone else's rights. Checked after every directory synchronization; the alert is raised once, when a weakness appears or changes.")),
        new("pki_trust_changed", "critical", new("Nowy urząd zaufany do logowania", "New CA trusted for logon"), new("Zmieniono NTAuthCertificates. Certyfikaty urzędów z tej listy służą do logowania w całym lesie.", "NTAuthCertificates was changed. Certificates of the CAs on this list can be used to log on across the forest.")),
        new("ca_config_changed", "high", new("Zmiana ustawień urzędu certyfikacji", "CA settings changed"), new("Uprawnienia, konfiguracja, audyt lub usunięcie wpisów z bazy urzędu. Krytyczny, gdy urząd zaczyna przyjmować dowolną nazwę z wniosku albo wnioski bez szyfrowania. Wymaga eventów z urzędu.", "CA permissions, configuration, audit or deletion of database rows. Critical when the CA starts accepting any name from the request or unencrypted requests. Requires events from the CA.")),
        new("pki_object_changed", "medium", new("Zmiana szablonu certyfikatu", "Certificate template change"), new("Utworzenie, edycja, usunięcie lub opublikowanie szablonu albo innego obiektu PKI w AD.", "A template or another PKI object in AD was created, edited, deleted or published.")),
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
        new("files_mass_change", "critical", new("Pliki: masowa zmiana lub usuwanie", "Files: mass change or deletion"), new("Jedna osoba zmienia, usuwa albo przenosi wiele plików w krótkim czasie. Tak wygląda szyfrowanie okupem i kasowanie danych.", "One person changes, deletes or moves many files in a short time. This is what ransomware and data wiping look like."), new("Różnych plików", "Distinct files"), 200, 5),
        new("files_mass_read", "high", new("Pliki: masowy odczyt", "Files: mass read"), new("Jedna osoba otwiera wiele plików w krótkim czasie, np. kopiuje folder. Działa tylko tam, gdzie włączono audyt odczytu.", "One person opens many files in a short time, e.g. copies a folder. Works only where read auditing is on."), new("Różnych plików", "Distinct files"), 100, 10),
        new("files_watched", "high", new("Pliki: folder pod nadzorem", "Files: watched folder"), new("Ktoś spoza listy dozwolonych działa w folderze pod nadzorem, np. otwiera plik z wynagrodzeniami. Foldery ustawia się na stronie Pliki.", "Someone outside the allowed list acts in a watched folder, e.g. opens a payroll file. Folders are configured on the Files page.")),
        new("files_denied", "medium", new("Pliki: wiele odmów dostępu", "Files: many access denials"), new("Jedna osoba próbuje otworzyć wiele plików, do których nie ma prawa.", "One person tries to open many files without permission."), new("Różnych plików", "Distinct files"), 20, 10),
        new("files_broad_access", "high", new("Pliki: dostęp dla wszystkich", "Files: access for everyone"), new("Folder, plik lub udział otwarto dla grupy typu Everyone, Authenticated Users albo Domain Users.", "A folder, file or share was opened to a group such as Everyone, Authenticated Users or Domain Users.")),
        new("files_audit_off", "high", new("Pliki: ograniczony audyt", "Files: auditing reduced"), new("Ktoś zawęził audyt pliku lub folderu albo wyczyścił dziennik na serwerze plików.", "Someone narrowed file or folder auditing or cleared the log on a file server.")),
        new("files_share_changed", "medium", new("Pliki: zmiana udziału", "Files: share changed"), new("Utworzono, zmieniono albo usunięto udział sieciowy.", "A network share was created, changed or deleted.")),
        new("files_server_silent", "medium", new("Pliki: serwer milczy", "Files: silent server"), new("Z serwera plików od dawna nie ma żadnej operacji.", "No operation from a file server for a long time."), new("Godzin bez zdarzeń", "Hours without events"), 72),
    ];
    public static RuleInfo Get(string id) => All.First(r => r.Id == id);
}

/// <summary>Reguły działające na pojedynczym evencie. Progowe są w AlertEngine, bo potrzebują zapytań.</summary>
public static class SingleEventRules
{
    public sealed record Hit(string Rule, Txt Title, Txt Details, string? SubjectSid, string? SubjectName, string Key, Dictionary<string, string> Query, string? Severity = null);

    // ustawienia urzędu, które decydują, na kogo i jak wydaje certyfikaty; reszta (np. adresy list CRL) jest mniej ważna
    private static readonly string[] CaKeys = ["EditFlags", "InterfaceFlags", "Security", "AuditFilter", "RequestDisposition", "OfficerRights", "EnrollmentAgentRights", "DisableExtensionList", "Active"];
    private static IEnumerable<Hit> Pki(EventRow e, string key)
    {
        Dictionary<string, string> ca = new() { ["category"] = Categories.Certificate, ["computer"] = e.Computer };
        if (e.Action is "ca_permissions_changed" or "ca_audit_changed" or "ca_manager_settings_changed" or "ca_config_changed" or "ca_rows_deleted" or "ca_key_retrieved")
        {
            var value = long.TryParse(e.AttributeValue, out var v) ? v : (long?)null;
            // 0x40000 (EDITF_ATTRIBUTESUBJECTALTNAME2): SAN z atrybutów wniosku; 0x200 (IF_ENFORCEENCRYPTICERTREQUEST): wymagane szyfrowanie wniosków
            var danger = e.Action != "ca_config_changed" ? (Txt?)null : e.Attribute == "EditFlags" && (value & 0x40000) != 0 ? new Txt(" Urząd przyjmuje teraz dowolną nazwę z wniosku: z każdego szablonu do logowania można dostać certyfikat na każde konto (ESC6).", " The CA now accepts any name from the request: every logon template can give a certificate for any account (ESC6).")
                : e.Attribute == "InterfaceFlags" && (value & 0x200) == 0 ? new Txt(" Urząd przyjmuje wnioski bez szyfrowania, co pozwala je przechwytywać i przekazywać (ESC11).", " The CA accepts unencrypted requests, which allows relaying them (ESC11).") : null;
            var what = e.Action switch { "ca_permissions_changed" => new Txt("uprawnienia", "permissions"), "ca_audit_changed" => new("zakres audytu", "audit scope"), "ca_manager_settings_changed" => new("ograniczenia menedżerów", "manager restrictions"), "ca_rows_deleted" => new("usunięte wpisy z bazy", "deleted database rows"), "ca_key_retrieved" => new("odzyskany klucz prywatny", "private key recovered"), _ => Txt.Same(e.Attribute ?? "?") };
            yield return new("ca_config_changed", new Txt("Urząd certyfikacji ", "CA ") + $"{e.Computer.Split('.')[0]}: " + what, By(e) + (e.AttributeValue is { Length: > 0 and <= 200 } a ? new Txt($" Wartość: {a}.", $" Value: {a}.") : Txt.Same("")) + (danger ?? Txt.Same("")),
                e.ActorSid, e.ActorName, key, ca, danger is not null ? "critical" : e.Action == "ca_config_changed" && !CaKeys.Contains(e.Attribute) ? "medium" : "high");
        }
        if (e.EventId is not (5136 or 5137 or 5139 or 5141)) yield break;
        if (e.ObjectDn!.StartsWith("CN=NTAuthCertificates,", StringComparison.OrdinalIgnoreCase) && e.Attribute == "cACertificate" && e.ValueChange == "added")
            yield return new("pki_trust_changed", new("Zmieniono listę urzędów zaufanych do logowania", "The list of CAs trusted for logon was changed"), By(e), e.ActorSid, e.ActorName, $"{e.CorrelationId}|{e.ObjectGuid}", Corr(e));
        if (ByMachine(e)) yield break;     // urząd sam zapisuje w AD listy CRL i swój certyfikat
        if (e.Attribute == "certificateTemplates")
            yield return new("pki_object_changed", e.ValueChange == "deleted" ? new($"{Rdn(e.ObjectDn)} przestał wydawać szablon {e.AttributeValue}", $"{Rdn(e.ObjectDn)} stopped issuing template {e.AttributeValue}") : new($"{Rdn(e.ObjectDn)} wydaje szablon {e.AttributeValue}", $"{Rdn(e.ObjectDn)} now issues template {e.AttributeValue}"), By(e), e.ActorSid, e.ActorName, $"{e.ObjectGuid}|{e.AttributeValue}|{e.ValueChange}|{e.Time:yyyyMMddHH}", Corr(e));
        else
            yield return new("pki_object_changed", new($"Obiekt PKI {Rdn(e.ObjectDn)}: {(e.EventId switch { 5137 => "utworzony", 5141 => "usunięty", _ => "zmieniony" })}", $"PKI object {Rdn(e.ObjectDn)}: {(e.EventId switch { 5137 => "created", 5141 => "deleted", _ => "changed" })}"), By(e), e.ActorSid, e.ActorName, $"{e.ObjectGuid}|{e.EventId == 5141}|{e.ActorSid}|{e.Time:yyyyMMddHH}", new() { ["objectGuid"] = e.ObjectGuid ?? "", ["domain"] = e.Domain });
    }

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
        if (e.Category == Categories.Certificate) foreach (var h in Pki(e, key)) yield return h;
        if (e.Category == Categories.Gpo && !ByMachine(e))
        {
            // edycja GPO to seria eventów, także w podkontenerach Machine i User; jeden alert na GPO i wykonawcę na godzinę
            var id = NameResolver.GpoId(e.ObjectDn); var link = e.Attribute == "gPLink";
            if (link || id is not null)
                yield return new("gpo_changed", link ? new($"Linki GPO: {Rdn(e.ObjectDn)}", $"GPO links: {Rdn(e.ObjectDn)}") : Txt.Same($"GPO {gpoName(id!) ?? id}"), By(e), e.ActorSid, e.ActorName, $"{(link ? e.ObjectDn : id)}|{e.ActorSid}|{e.Time:yyyyMMddHH}", new() { ["category"] = "gpo", ["text"] = link ? e.ObjectDn!.Clip(400) : id!, ["domain"] = e.Domain });
        }
    }
}
