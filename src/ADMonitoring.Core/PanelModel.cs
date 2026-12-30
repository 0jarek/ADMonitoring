namespace ADMonitoring.Core;

/// <summary>Filtr eventów. Domains jest zawsze ograniczone do domen, do których użytkownik ma prawo; pusta lista = nic.</summary>
public sealed record EventQuery
{
    public DateTime? From { get; init; }
    public DateTime? To { get; init; }
    public required IReadOnlyCollection<string> Domains { get; init; }
    public string[] Categories { get; init; } = [];
    public string[] Actions { get; init; } = [];
    public int[] EventIds { get; init; } = [];
    public bool? Success { get; init; }
    /// <summary>SID w dowolnej roli: wykonawca, cel lub członek.</summary>
    public string? Sid { get; init; }
    public string? ActorSid { get; init; }
    public string? Actor { get; init; }
    public string? Target { get; init; }
    public string[] TargetSids { get; init; } = [];
    public string? Computer { get; init; }
    public string? Ip { get; init; }
    public string? Host { get; init; }
    public string? LogonId { get; init; }
    public string? CorrelationId { get; init; }
    public string? ObjectGuid { get; init; }
    public string? ObjectDn { get; init; }
    public string[] Attributes { get; init; } = [];
    public string[] Statuses { get; init; } = [];
    public int[] LogonTypes { get; init; } = [];
    /// <summary>Szukanie po fragmencie w nazwach, obiektach, wartościach i adresach.</summary>
    public string? Text { get; init; }
    public bool ExcludeMachineActors { get; init; }
    /// <summary>Pole z danych eventu o dokładnie tej wartości (tylko nazwy i wartości bez znaków specjalnych JSON).</summary>
    public KeyValuePair<string, string>? DataField { get; init; }
}

public record EventRow
{
    public long Id { get; init; }
    public DateTime Time { get; init; }
    public string Computer { get; init; } = "";
    public string Domain { get; init; } = "";
    public string Channel { get; init; } = "";
    public long RecordId { get; init; }
    public int EventId { get; init; }
    public string Category { get; init; } = "";
    public string Action { get; init; } = "";
    public bool Success { get; init; }
    public string? ActorSid { get; init; }
    public string? ActorSidSource { get; init; }
    public string? ActorName { get; init; }
    public string? ActorDomain { get; init; }
    public string? ActorLogonId { get; init; }
    public string? TargetSid { get; init; }
    public string? TargetName { get; init; }
    public string? TargetDomain { get; init; }
    public string? MemberSid { get; init; }
    public string? MemberName { get; init; }
    public string? ObjectDn { get; init; }
    public string? ObjectClass { get; init; }
    public string? ObjectGuid { get; init; }
    public string? Attribute { get; init; }
    public string? AttributeValue { get; init; }
    public string? ValueChange { get; init; }
    public string? CorrelationId { get; init; }
    public string? SourceIp { get; init; }
    public string? SourceHost { get; init; }
    public int? LogonType { get; init; }
    public string? Status { get; init; }
}
public sealed record EventFull : EventRow { public string Data { get; init; } = "{}"; public string Xml { get; init; } = ""; public DateTime ReceivedAt { get; init; } }

/// <summary>Skąd zalogował się wykonawca: event 4624 tej samej sesji na tym samym komputerze.</summary>
public sealed record SessionOrigin(string Computer, string LogonId, DateTime Time, string? Ip, string? Host, int? LogonType, long Id);

public sealed record Cursor(DateTime Time, long Id);
public sealed record Bucket(DateTime Time, string Key, long Count);
public sealed record GroupCount(string? Key, string? Label, long Count, DateTime First, DateTime Last);
public sealed record NameUse(string Name, string? Domain, DateTime First, DateTime Last, long Count);

public record DirectoryRow
{
    public string Guid { get; init; } = "";
    public string Domain { get; init; } = "";
    public string Type { get; init; } = "";
    public string? Sid { get; init; }
    public string? SamName { get; init; }
    public string Name { get; init; } = "";
    public string? Upn { get; init; }
    public string Dn { get; init; } = "";
    public bool? Enabled { get; init; }
    public int? Uac { get; init; }
    public bool AdminCount { get; init; }
    public DateTime? CreatedAt { get; init; }
    public DateTime? ChangedAt { get; init; }
    public DateTime? PasswordSetAt { get; init; }
    public DateTime? LastLogonAt { get; init; }
    public DateTime? ExpiresAt { get; init; }
    public string? PrimaryGroupSid { get; init; }
    public DateTime FirstSeen { get; init; }
    public DateTime? DeletedAt { get; init; }
    public string Data { get; init; } = "{}";
}
public sealed record DomainRow { public string Domain { get; init; } = ""; public string Netbios { get; init; } = ""; public string Sid { get; init; } = ""; public DateTime SyncedAt { get; init; } public int ObjectCount { get; init; } public string Data { get; init; } = "{}"; }
public sealed record SourceRow(string Computer, DateTime LastSeen, DateTime LastEventTime);

public sealed record GroupMatch(IReadOnlyCollection<string> Sids, IReadOnlyCollection<string> Rids, IReadOnlyCollection<string> Names);
public sealed record DirectoryQuery
{
    public required IReadOnlyCollection<string> Domains { get; init; }
    public string[] Types { get; init; } = [];
    public string? Text { get; init; }
    /// <summary>Nazwa gotowego warunku, zob. DirectoryPresets.</summary>
    public string? Preset { get; init; }
    public int Days { get; init; } = 90;
    public bool IncludeDeleted { get; init; }
    /// <summary>Tylko grupy o tych SID-ach, końcówkach SID domenowego albo nazwach. Warunek jest w bazie, więc limit wierszy ich nie ukryje.</summary>
    public GroupMatch? Groups { get; init; }
    public int Limit { get; init; } = 500;
    public int Offset { get; init; }
}

public static class DirectoryPresets
{
    public const string Disabled = "disabled", Inactive = "inactive", NeverLoggedOn = "never_logged_on", PasswordNeverExpires = "password_never_expires", PasswordNotRequired = "password_not_required",
        NoPreauth = "no_preauth", Kerberoastable = "kerberoastable", UnconstrainedDelegation = "unconstrained_delegation", OldPassword = "old_password", AdminCount = "admin_count",
        RecentlyCreated = "recently_created", Deleted = "deleted", Expired = "expired", Weak = "weak_encryption", DomainControllers = "domain_controllers";
}

public sealed record RoleAssignment { public string Id { get; init; } = ""; public string GroupSid { get; init; } = ""; public string GroupName { get; init; } = ""; public string Role { get; init; } = ""; public string Domains { get; init; } = ""; public string CreatedBy { get; init; } = ""; public DateTime CreatedAt { get; init; } }
public sealed record Setting(string Key, string Value, string UpdatedBy, DateTime UpdatedAt);
public sealed record SavedSearch { public string Id { get; init; } = ""; public string OwnerSid { get; init; } = ""; public string Name { get; init; } = ""; public string Query { get; init; } = ""; public bool Shared { get; init; } public DateTime CreatedAt { get; init; } }
public sealed record Alert
{
    public string Id { get; init; } = ""; public string DedupeKey { get; init; } = ""; public string Rule { get; init; } = ""; public string Severity { get; init; } = ""; public string Domain { get; init; } = "";
    public string Title { get; init; } = ""; public string Details { get; init; } = "";
    /// <summary>Angielska wersja tytułu i opisu; brak w alertach sprzed wersji 2 schematu.</summary>
    public string? TitleEn { get; init; } public string? DetailsEn { get; init; } public string? SubjectSid { get; init; } public string? SubjectName { get; init; }
    public DateTime FirstEvent { get; init; } public DateTime LastEvent { get; init; } public int EventCount { get; init; } public string Query { get; init; } = "{}";
    public string Status { get; init; } = "open"; public string? AssignedTo { get; init; } public DateTime CreatedAt { get; init; } public DateTime UpdatedAt { get; init; }
    /// <summary>Kiedy alert ostatnio stał się nowy: utworzenie albo ponowne otwarcie.</summary>
    public DateTime OpenedAt { get; init; }
}
/// <summary>Gotowy raport bez treści. Sha256 obejmuje HTML i paczkę CSV.</summary>
public sealed record ReportRun
{
    public string Id { get; init; } = ""; public string? DefinitionId { get; init; } public string Name { get; init; } = ""; public string Pack { get; init; } = ""; public string Domains { get; init; } = "";
    public DateTime PeriodFrom { get; init; } public DateTime PeriodTo { get; init; } public DateTime CreatedAt { get; init; } public string CreatedBy { get; init; } = ""; public string Language { get; init; } = ""; public string Summary { get; init; } = "[]"; public string Sha256 { get; init; } = "";
}
public sealed record ReportFiles { public byte[] Html { get; init; } = []; public byte[] Csv { get; init; } = []; }
public sealed record ReportSignoff { public string Id { get; init; } = ""; public string RunId { get; init; } = ""; public DateTime SignedAt { get; init; } public string UserSid { get; init; } = ""; public string UserName { get; init; } = ""; public string Decision { get; init; } = ""; public string Note { get; init; } = ""; public string Sha256 { get; init; } = ""; }
public sealed record ReportDelivery { public string RunId { get; init; } = ""; public string Status { get; init; } = ""; public int Attempts { get; init; } public string? Error { get; init; } public DateTime UpdatedAt { get; init; } }
/// <summary>Stan kanału powiadomień: ile wysłano, ile czeka, ostatni błąd.</summary>
public sealed record ChannelState { public string Channel { get; init; } = ""; public string Status { get; init; } = ""; public long Count { get; init; } public DateTime Last { get; init; } public string? Error { get; init; } }
public sealed record AlertNote { public string Id { get; init; } = ""; public string AlertId { get; init; } = ""; public string Author { get; init; } = ""; public string Status { get; init; } = ""; public string Note { get; init; } = ""; public DateTime CreatedAt { get; init; } }
public sealed record PanelAuditRow { public long Id { get; init; } public DateTime Time { get; init; } public string? UserSid { get; init; } public string UserName { get; init; } = ""; public string? Ip { get; init; } public string Action { get; init; } = ""; public string Details { get; init; } = ""; }

/// <summary>Panel: czyta eventy i katalog, pisze wyłącznie do własnych tabel.</summary>
/// <summary>Wpis do dziennika panelu, zapisywany razem ze zmianą, której dotyczy.</summary>
public sealed record AuditEntry(string? UserSid, string UserName, string? Ip, string Action, string Details);

/// <summary>Nowa wartość i ta, którą widział zapisujący; null, gdy ustawienia nie było.</summary>
public sealed record SettingChange(Setting New, Setting? Old);
public sealed record AlertChange(Alert Alert, bool SameEvents);
public sealed record AlertCount { public string Rule { get; init; } = ""; public string Severity { get; init; } = ""; public long Count { get; init; } }

public interface IPanelStore
{
    Task<bool> IsReadyAsync(CancellationToken ct);

    Task<IReadOnlyList<EventRow>> EventsAsync(EventQuery q, Cursor? after, int limit, bool archive, CancellationToken ct);
    Task<EventFull?> EventAsync(long id, DateTime time, IReadOnlyCollection<string> domains, CancellationToken ct);
    Task<IReadOnlyList<SessionOrigin>> OriginsAsync(IReadOnlyCollection<(string Computer, string LogonId, DateTime Before)> sessions, CancellationToken ct);
    Task<IReadOnlyList<Bucket>> TimelineAsync(EventQuery q, string by, bool daily, CancellationToken ct);
    Task<IReadOnlyList<GroupCount>> TopAsync(EventQuery q, string by, int limit, CancellationToken ct);
    Task<long> CountAsync(EventQuery q, CancellationToken ct);
    Task<IReadOnlyList<NameUse>> NamesOfSidAsync(string sid, IReadOnlyCollection<string> domains, CancellationToken ct);
    /// <summary>Eventy zapisane po podanym numerze, dla reguł alertów.</summary>
    Task<IReadOnlyList<EventFull>> NewEventsAsync(long afterId, int limit, CancellationToken ct);
    /// <summary>Części treści jednego GPO (event 9101) z danymi, bez XML, od najnowszej.</summary>
    Task<IReadOnlyList<EventFull>> GpoContentAsync(string domain, string dn, DateTime to, int limit, CancellationToken ct);
    Task<long> MaxEventIdAsync(CancellationToken ct);

    Task<IReadOnlyList<DirectoryRow>> DirectoryAsync(DirectoryQuery q, CancellationToken ct);
    Task<IReadOnlyList<DirectoryRow>> DirectoryBySidAsync(IReadOnlyCollection<string> sids, CancellationToken ct);
    Task<IReadOnlyList<DirectoryRow>> DirectoryByGuidAsync(IReadOnlyCollection<string> guids, CancellationToken ct);
    /// <summary>Bezpośredni członkowie grup: z listy członków (także z innych domen i lasów) oraz ci, dla których to grupa podstawowa.</summary>
    Task<IReadOnlyList<DirectoryRow>> MembersAsync(IReadOnlyCollection<string> groupGuids, CancellationToken ct);
    /// <summary>Grupy, do których obiekty należą bezpośrednio: przez listę członków (także w innych domenach i lasach) i jako grupa podstawowa.</summary>
    Task<IReadOnlyList<DirectoryRow>> ParentsAsync(IReadOnlyCollection<DirectoryRow> of, CancellationToken ct);
    Task<IReadOnlyList<DomainRow>> DomainsAsync(CancellationToken ct);
    Task<IReadOnlyList<AgentStatus>> AgentsAsync(CancellationToken ct);
    Task<IReadOnlyList<SourceRow>> SourcesAsync(CancellationToken ct);

    Task<IReadOnlyList<RoleAssignment>> AssignmentsAsync(CancellationToken ct);
    Task AddAssignmentAsync(RoleAssignment a, CancellationToken ct);
    Task<bool> DeleteAssignmentAsync(string id, CancellationToken ct);
    Task<IReadOnlyList<Setting>> SettingsAsync(CancellationToken ct);
    Task SetSettingAsync(Setting s, CancellationToken ct);
    /// <summary>Kilka ustawień i wpisy o nich w jednej transakcji: wszystko albo nic. false: któreś zmieniło się od odczytu (Old) i nic nie zapisano.</summary>
    Task<bool> SetSettingsAsync(IReadOnlyCollection<SettingChange> changes, IReadOnlyCollection<AuditEntry> audit, CancellationToken ct);
    Task<IReadOnlyList<SavedSearch>> SavedSearchesAsync(string ownerSid, CancellationToken ct);
    Task AddSavedSearchAsync(SavedSearch s, CancellationToken ct);
    Task<bool> DeleteSavedSearchAsync(string id, string ownerSid, CancellationToken ct);

    Task<IReadOnlyList<Alert>> AlertsAsync(IReadOnlyCollection<string> domains, string? status, DateTime? from, int limit, CancellationToken ct, string? severity = null, string? rule = null, int offset = 0);
    /// <summary>Ile alertów jest w każdej regule i ważności, bez limitu listy.</summary>
    Task<IReadOnlyList<AlertCount>> AlertCountsAsync(IReadOnlyCollection<string> domains, string? status, DateTime? from, CancellationToken ct);
    Task<Alert?> AlertAsync(string id, CancellationToken ct);
    /// <summary>Nowy alert albo dopisanie do istniejącego z tym samym kluczem. true = nowy. reopen: nowsze zdarzenia otwierają alert już zamknięty.</summary>
    Task<bool> RaiseAlertAsync(Alert a, CancellationToken ct, bool reopen = true);
    Task<IReadOnlyList<Alert>> AlertsByIdAsync(IReadOnlyCollection<string> ids, CancellationToken ct);
    /// <summary>Ta sama zmiana dla podanych alertów w jednej transakcji, razem z wpisem w dzienniku. Alert zmieniony od odczytu zostaje bez zmian: liczy się status, a przy SameEvents także czas i liczba zdarzeń. Zwraca zmienione.</summary>
    Task<IReadOnlyList<Alert>> UpdateAlertsAsync(IReadOnlyCollection<AlertChange> seen, string status, string author, string note, DateTime now, Func<IReadOnlyList<Alert>, AuditEntry> audit, CancellationToken ct);
    Task<IReadOnlyList<AlertNote>> AlertNotesAsync(string alertId, CancellationToken ct);

    /// <summary>Nowe alerty (status open) otwarte od podanej chwili, których ten kanał jeszcze nie wysłał. Puste listy = bez ograniczenia.</summary>
    Task<IReadOnlyList<Alert>> AlertsToNotifyAsync(string channel, DateTime since, string[] severities, string[] rules, string[] domains, int limit, CancellationToken ct);
    Task SaveNotificationsAsync(IReadOnlyCollection<Alert> alerts, string channel, string status, string? error, DateTime now, CancellationToken ct);
    /// <summary>Niewysłane alerty otwarte przed podaną chwilą uznaje za nieudane.</summary>
    Task ExpireNotificationsAsync(DateTime before, DateTime now, CancellationToken ct);
    Task<IReadOnlyList<ChannelState>> NotificationStateAsync(CancellationToken ct);

    /// <summary>false: raport tej definicji za ten okres już jest. Zlecenie wysyłki powstaje w tej samej transakcji.</summary>
    Task<bool> AddReportAsync(ReportRun r, ReportFiles f, CancellationToken ct, ReportDelivery? delivery = null);
    Task<IReadOnlyList<ReportRun>> ReportsAsync(int limit, CancellationToken ct);
    Task<ReportRun?> ReportAsync(string id, CancellationToken ct);
    Task<ReportFiles?> ReportFilesAsync(string id, CancellationToken ct);
    /// <summary>Początki okresów, za które definicja ma już raport.</summary>
    Task<IReadOnlyList<DateTime>> ReportPeriodsAsync(string definitionId, CancellationToken ct);
    Task AddSignoffAsync(ReportSignoff s, CancellationToken ct);
    Task<IReadOnlyList<ReportSignoff>> SignoffsAsync(IReadOnlyCollection<string> runIds, CancellationToken ct);
    Task SaveDeliveryAsync(ReportDelivery d, CancellationToken ct);
    Task<IReadOnlyList<ReportDelivery>> PendingDeliveriesAsync(CancellationToken ct);
    Task<IReadOnlyList<ReportDelivery>> DeliveriesAsync(IReadOnlyCollection<string> runIds, CancellationToken ct);

    Task AuditAsync(string? userSid, string userName, string? ip, string action, string details, CancellationToken ct);
    Task<IReadOnlyList<PanelAuditRow>> PanelAuditAsync(long? beforeId, int limit, CancellationToken ct);

    Task<RetentionPolicy?> PolicyAsync(CancellationToken ct);
    /// <summary>Najstarszy event w bazie głównej i w archiwum.</summary>
    Task<DateTime?> OldestEventAsync(CancellationToken ct);
    Task<IReadOnlyList<MaintenanceLogEntry>> MaintenanceLogAsync(CancellationToken ct);
    /// <summary>Usunięcia z archiwum: osobna baza, więc osobny dziennik.</summary>
    Task<IReadOnlyList<MaintenanceLogEntry>> ArchiveLogAsync(CancellationToken ct);
}
