using ADMonitoring.Core;

namespace ADMonitoring.Server;

public sealed record PackSection(string Id, string Refs = "");
/// <summary>Zestaw sekcji z odnośnikami do wymagań. Raport jest materiałem dowodowym dla tych wymagań, a nie potwierdzeniem zgodności.</summary>
public sealed record ReportPack(string Id, Txt Name, Txt Purpose, PackSection[] Sections, Txt? OutOfScope = null);

public static class ReportPacks
{
    public const string Accounts = "accounts", Privileged = "privileged", PrivilegedChanges = "privileged_changes", GroupChanges = "group_changes", Permissions = "permissions", Passwords = "passwords", PasswordPolicy = "password_policy", Failed = "failed", Gpo = "gpo",
        Policy = "policy", Dormant = "dormant", Alerts = "alerts", Completeness = "completeness", PanelAccess = "panel_access", CertTemplates = "cert_templates", CertChanges = "cert_changes";

    public static readonly IReadOnlyList<ReportPack> All =
    [
        new("general", new("Ogólny", "General"), new("Pełny przegląd zmian i stanu Active Directory.", "A complete overview of Active Directory changes and state."),
            [new(Alerts), new(Privileged), new(PrivilegedChanges), new(Accounts), new(GroupChanges), new(Permissions), new(Passwords), new(PasswordPolicy), new(Failed), new(Gpo), new(Policy), new(CertTemplates), new(CertChanges), new(Dormant), new(Completeness), new(PanelAccess)]),
        new("sox", new("SOX (kontrole ogólne IT)", "SOX (IT general controls)"), new("Dostęp i zmiany w AD jako materiał do kontroli ITGC (sekcja 404), z odnośnikami do COBIT 2019. SOX nie wymienia kontroli technicznych z nazwy; zakres ustala firma z audytorem.", "AD access and changes as evidence for ITGC (section 404), referenced to COBIT 2019. SOX does not name technical controls; the scope is agreed between the company and its auditor."),
            [new(Privileged, "COBIT DSS05.04, DSS06.03"), new(PrivilegedChanges, "COBIT DSS05.04, DSS06.03"), new(Accounts, "COBIT DSS05.04"), new(GroupChanges, "COBIT DSS05.04, DSS06.03"), new(Permissions, "COBIT DSS05.04, DSS06.03"), new(Dormant, "COBIT DSS05.04"), new(PasswordPolicy, "COBIT DSS05.04"), new(Gpo, "COBIT BAI06.01"), new(Policy, "COBIT BAI06.01, DSS05.07"), new(CertTemplates, "COBIT DSS05.04"), new(CertChanges, "COBIT BAI06.01"), new(Alerts, "COBIT DSS05.07"), new(Completeness, "COBIT DSS05.07"), new(PanelAccess, "COBIT DSS05.04")],
            new("Uprawnienia w systemach finansowych, zatwierdzanie zmian i rozdział obowiązków poza AD.", "Access in financial systems, change approvals and segregation of duties outside AD.")),
        new("iso27001", Txt.Same("ISO/IEC 27001:2022"), new("Zabezpieczenia z załącznika A, dla których AD daje dowody.", "Annex A controls for which AD provides evidence."),
            [new(Accounts, "A.5.16"), new(Privileged, "A.5.18, A.8.2"), new(PrivilegedChanges, "A.5.18, A.8.2"), new(GroupChanges, "A.5.15, A.5.18"), new(Permissions, "A.5.15, A.5.18"), new(Passwords, "A.5.17"), new(PasswordPolicy, "A.5.17, A.8.5"), new(Failed, "A.8.5, A.8.16"), new(Dormant, "A.5.16, A.5.18"), new(Gpo, "A.8.9, A.8.32"), new(Policy, "A.8.9, A.8.32"), new(CertTemplates, "A.5.17, A.8.24"), new(CertChanges, "A.8.24, A.8.32"), new(Alerts, "A.5.25, A.5.26, A.8.16"), new(Completeness, "A.5.28, A.8.15"), new(PanelAccess, "A.5.18, A.8.15")],
            new("Polityki, analiza ryzyka i zabezpieczenia fizyczne.", "Policies, risk assessment and physical controls.")),
        new("pci", Txt.Same("PCI DSS 4.0.1"), new("Wymagania 7, 8 i 10 w części, którą realizuje Active Directory.", "Requirements 7, 8 and 10 for the part implemented by Active Directory."),
            [new(Privileged, "7.2.4, 7.2.5"), new(PrivilegedChanges, "7.2.4, 10.2.1.5"), new(Accounts, "8.2.4, 8.2.5, 10.2.1.5"), new(GroupChanges, "8.2.4"), new(Dormant, "8.2.6"), new(PasswordPolicy, "8.3.4, 8.3.6, 8.3.7, 8.3.9"), new(Passwords, "10.2.1.5"), new(Failed, "8.3.4, 10.2.1.4"), new(Policy, "10.2.1.6, 10.2.1.7"), new(Gpo, "6.5.1"), new(Alerts, "10.4.1, 12.10.5"), new(Completeness, "10.5.1, 10.7.2"), new(PanelAccess, "7.2.4")],
            new("Dostęp do danych kart w aplikacjach i bazach, MFA, segmentacja sieci oraz konta spoza AD. Wszystkie działania administratorów (10.2.1.2) są w panelu, zdarzenie po zdarzeniu, a nie w tym raporcie.", "Access to cardholder data in applications and databases, MFA, network segmentation and accounts outside AD. The full record of administrator actions (10.2.1.2) is in the panel, event by event, not in this report.")),
        new("nis2", new("NIS2 (dyrektywa 2022/2555)", "NIS2 (Directive 2022/2555)"), new("Środki z art. 21 ust. 2 i zdarzenia, które mogą wymagać oceny pod kątem zgłoszenia z art. 23.", "Measures from Article 21(2) and events that may need assessment for reporting under Article 23."),
            [new(Alerts, "art. 21(2)(b), art. 23"), new(Completeness, "art. 21(2)(b), (f)"), new(Privileged, "art. 21(2)(i)"), new(PrivilegedChanges, "art. 21(2)(i)"), new(Accounts, "art. 21(2)(i)"), new(GroupChanges, "art. 21(2)(i)"), new(Dormant, "art. 21(2)(g), (i)"), new(PasswordPolicy, "art. 21(2)(g)"), new(Failed, "art. 21(2)(b)"), new(Gpo, "art. 21(2)(e)"), new(Policy, "art. 21(2)(e)"), new(CertTemplates, "art. 21(2)(h), (i)"), new(CertChanges, "art. 21(2)(e), (h)"), new(PanelAccess, "art. 21(2)(i)")],
            new("Ciągłość działania, łańcuch dostaw, szkolenia i MFA. O tym, czy zdarzenie jest poważnym incydentem, decyduje organizacja, a szczegóły określa prawo krajowe.", "Business continuity, supply chain, training and MFA. Whether an event is a significant incident is decided by the organisation; details are set by national law.")),
        new("gdpr", new("RODO", "GDPR"), new("Kontrola dostępu i rozliczalność w systemie, który decyduje o dostępie do danych osobowych.", "Access control and accountability in the system that governs access to personal data."),
            [new(Privileged, "art. 5(2), 32(1)(b)"), new(PrivilegedChanges, "art. 5(2), 32(1)(b)"), new(Accounts, "art. 32(1)(b)"), new(GroupChanges, "art. 32(1)(b)"), new(Permissions, "art. 32(1)(b)"), new(Dormant, "art. 32(1)(b)"), new(PasswordPolicy, "art. 32(1)(b)"), new(Alerts, "art. 32(1)(d), 33"), new(Completeness, "art. 5(2), 32(1)(d)"), new(PanelAccess, "art. 5(2), 32(1)(b)")],
            new("Rejestr czynności, podstawy przetwarzania i dostęp do samych plików i baz z danymi osobowymi. Raport sam zawiera dane osobowe (nazwy kont), więc podlega tym samym zasadom.", "Records of processing, legal bases and access to the files and databases holding personal data. This report itself contains personal data (account names), so the same rules apply to it.")),
    ];
    public static ReportPack? Get(string id) => All.FirstOrDefault(p => p.Id == id);
}

public sealed record ReportDefinition
{
    public string Id { get; init; } = "";
    public string Name { get; init; } = "";
    public string Pack { get; init; } = "general";
    /// <summary>Puste = wszystkie.</summary>
    public string[] Domains { get; init; } = [];
    /// <summary>daily, weekly, monthly albo quarterly.</summary>
    public string Frequency { get; init; } = "monthly";
    public string Language { get; init; } = "pl";
    public bool Enabled { get; init; } = true;
    /// <summary>Kanał e-mail z Powiadomień, przez który raport wychodzi; pusty = tylko w panelu.</summary>
    public string? ChannelId { get; init; }
    public string[] Recipients { get; init; } = [];
    /// <summary>false: w wiadomości jest tylko podsumowanie i odnośnik do panelu.</summary>
    public bool Attach { get; init; }
    /// <summary>Raporty powstają za okresy, które kończą się po tej chwili.</summary>
    public DateTime Since { get; init; }

    public static readonly string[] Frequencies = ["daily", "weekly", "monthly", "quarterly"];

    /// <summary>Pełne okresy według czasu serwera, zakończone po Since i co najmniej 6 godzin temu (spóźnione eventy zdążą dojść). Od najstarszego.</summary>
    public IEnumerable<(DateTime From, DateTime To)> Due(DateTime nowUtc, TimeZoneInfo zone)
    {
        var local = TimeZoneInfo.ConvertTimeFromUtc(nowUtc.AddHours(-6), zone).Date;
        var end = Frequency switch { "daily" => local, "weekly" => local.AddDays(-(((int)local.DayOfWeek + 6) % 7)), "quarterly" => new(local.Year, (local.Month - 1) / 3 * 3 + 1, 1), _ => new DateTime(local.Year, local.Month, 1) };
        DateTime Back(DateTime d) => Frequency switch { "daily" => d.AddDays(-1), "weekly" => d.AddDays(-7), "quarterly" => d.AddMonths(-3), _ => d.AddMonths(-1) };
        DateTime Utc(DateTime d) { d = DateTime.SpecifyKind(d, DateTimeKind.Unspecified); return TimeZoneInfo.ConvertTimeToUtc(zone.IsInvalidTime(d) ? d.AddHours(1) : d, zone); }
        var r = new List<(DateTime, DateTime)>();
        for (var i = 0; i < 400 && Utc(end) > Since; i++) { var start = Back(end); r.Add((Utc(start), Utc(end))); end = start; }
        r.Reverse(); return r;
    }
}
