-- Wykonuje usługa utrzymania (członek db_owner). Role usług są rolami bazy, konta gMSA dodaje do nich instalator:
--   admon_ingest  dopisuje eventy; nie czyta ich, nie zmienia i nie usuwa
--   admon_panel   czyta eventy; pisze tylko do tabel panelu; nie zmienia polityki retencji
-- Porównania tekstu nie rozróżniają wielkości liter dzięki sortowaniu (collation) bazy: Latin1_General_100_CI_AS_SC.
IF DATABASE_PRINCIPAL_ID('admon_ingest') IS NULL CREATE ROLE admon_ingest;
IF DATABASE_PRINCIPAL_ID('admon_panel') IS NULL CREATE ROLE admon_panel;
GO
-- Granice partycji: pierwszy dzień miesiąca (UTC). Dopisuje je admon_ensure_partition.
CREATE PARTITION FUNCTION pf_events (datetime2(6)) AS RANGE RIGHT FOR VALUES ();
GO
CREATE PARTITION SCHEME ps_events AS PARTITION pf_events ALL TO ([PRIMARY]);
GO
CREATE TABLE events (
    time datetime2(6) NOT NULL, computer nvarchar(255) NOT NULL, channel nvarchar(128) NOT NULL, record_id bigint NOT NULL, id bigint IDENTITY NOT NULL, domain nvarchar(255) NOT NULL, event_id int NOT NULL, provider nvarchar(256),
    category nvarchar(64) NOT NULL, action nvarchar(64) NOT NULL, success bit NOT NULL, actor_sid nvarchar(190), actor_sid_source nvarchar(16), actor_name nvarchar(256), actor_domain nvarchar(256), actor_logon_id nvarchar(64),
    target_sid nvarchar(190), target_name nvarchar(256), target_domain nvarchar(256), member_sid nvarchar(190), member_name nvarchar(4000), object_dn nvarchar(4000), object_class nvarchar(256), object_guid nvarchar(64),
    attribute nvarchar(256), attribute_value nvarchar(max), value_change nvarchar(64), correlation_id nvarchar(64), source_ip nvarchar(64), source_host nvarchar(256), logon_type int, status nvarchar(64),
    data nvarchar(max) NOT NULL, xml nvarchar(max) NOT NULL, received_at datetime2(6) NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT pk_events PRIMARY KEY CLUSTERED (time, computer, channel, record_id) WITH (IGNORE_DUP_KEY = ON) ON ps_events (time)
) ON ps_events (time);
CREATE INDEX ix_events_id ON events (id);
CREATE INDEX ix_events_domain ON events (domain, time DESC);
CREATE INDEX ix_events_category ON events (category, action, time DESC);
CREATE INDEX ix_events_actor_sid ON events (actor_sid, time DESC);
CREATE INDEX ix_events_target_sid ON events (target_sid, time DESC);
CREATE INDEX ix_events_actor_name ON events (actor_name, time DESC);
CREATE INDEX ix_events_target_name ON events (target_name, time DESC);
CREATE INDEX ix_events_object_guid ON events (object_guid, time DESC) WHERE object_guid IS NOT NULL;
CREATE INDEX ix_events_correlation ON events (correlation_id, time) WHERE correlation_id IS NOT NULL;
CREATE INDEX ix_events_event_id ON events (event_id, time DESC);
CREATE INDEX ix_events_member_sid ON events (member_sid, time DESC) WHERE member_sid IS NOT NULL;
CREATE INDEX ix_events_source_ip ON events (source_ip, time DESC) WHERE source_ip IS NOT NULL;
CREATE INDEX ix_events_logon ON events (computer, actor_logon_id, time) WHERE actor_logon_id IS NOT NULL;
GO
-- Zapisanego eventu nikt nie zmienia ani nie kasuje pojedynczo, także właściciel. Retencja usuwa wyłącznie całe partycje.
CREATE TRIGGER events_immutable ON events INSTEAD OF UPDATE, DELETE AS THROW 51000, N'ADMonitoring: zmiana i usuwanie wpisów jest zabronione', 1;
GO
CREATE PROCEDURE admon_ensure_partition @month date WITH EXECUTE AS OWNER AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @m date = DATEFROMPARTS(YEAR(@month), MONTH(@month), 1), @i int = 0;
    IF @m < '20000101' OR @m > DATEADD(month, 2, SYSUTCDATETIME()) THROW 51000, N'ADMonitoring: miesiąc poza zakresem', 1;
    BEGIN TRAN;
    EXEC sp_getapplock @Resource = 'admon_partition', @LockMode = 'Exclusive', @LockTimeout = 60000;
    WHILE @i < 2
    BEGIN
        DECLARE @b datetime2(6) = DATEADD(month, @i, @m);
        IF NOT EXISTS (SELECT 1 FROM sys.partition_range_values v JOIN sys.partition_functions f ON f.function_id = v.function_id WHERE f.name = 'pf_events' AND CAST(v.value AS datetime2(6)) = @b)
        BEGIN
            ALTER PARTITION SCHEME ps_events NEXT USED [PRIMARY];
            ALTER PARTITION FUNCTION pf_events() SPLIT RANGE (@b);
        END
        SET @i += 1;
    END
    COMMIT;
END
GO
CREATE TABLE agent_status (
    agent nvarchar(255) PRIMARY KEY, version nvarchar(64) NOT NULL, sent_at datetime2(6) NOT NULL, position bigint NOT NULL, last_event_time datetime2(6),
    queued_batches int NOT NULL, queued_bytes bigint NOT NULL, missing_events bigint NOT NULL, rejected_events bigint NOT NULL, certificate_expires datetime2(6));
CREATE TABLE source_status (computer nvarchar(255) PRIMARY KEY, last_seen datetime2(6) NOT NULL, last_event_time datetime2(6) NOT NULL);

-- katalog AD (synchronizowany z WEC); usunięte obiekty zostają z datą usunięcia, żeby stare SID-y dało się rozpoznać
CREATE TABLE directory_domains (
    domain nvarchar(255) PRIMARY KEY, netbios nvarchar(64) NOT NULL, sid nvarchar(190) NOT NULL, synced_at datetime2(6) NOT NULL, object_count int NOT NULL, data nvarchar(max) NOT NULL);
CREATE TABLE directory_objects (
    guid nvarchar(64) PRIMARY KEY, domain nvarchar(255) NOT NULL, type nvarchar(32) NOT NULL, sid nvarchar(190), sam_name nvarchar(256), name nvarchar(1024) NOT NULL, upn nvarchar(1024), dn nvarchar(4000) NOT NULL,
    enabled bit, uac int, admin_count bit NOT NULL DEFAULT 0, created_at datetime2(6), changed_at datetime2(6), password_set_at datetime2(6), last_logon_at datetime2(6), expires_at datetime2(6),
    primary_group_sid nvarchar(190), data nvarchar(max) NOT NULL, snapshot_id nvarchar(64) NOT NULL, first_seen datetime2(6) NOT NULL, last_seen datetime2(6) NOT NULL, deleted_at datetime2(6));
CREATE INDEX ix_directory_sid ON directory_objects (sid);
CREATE INDEX ix_directory_domain ON directory_objects (domain, type);
CREATE INDEX ix_directory_sam ON directory_objects (sam_name);
-- DN jest za długi na klucz indeksu, więc w kluczu stoi jego skrót
CREATE TABLE directory_members (group_guid nvarchar(64) NOT NULL, member_dn nvarchar(4000) NOT NULL, domain nvarchar(255) NOT NULL, snapshot_id nvarchar(64) NOT NULL,
    member_hash AS ISNULL(CONVERT(binary(32), HASHBYTES('SHA2_256', LOWER(member_dn))), 0x00) PERSISTED NOT NULL, CONSTRAINT pk_directory_members PRIMARY KEY (group_guid, member_hash));
CREATE INDEX ix_members_domain ON directory_members (domain);

-- tabele panelu
CREATE TABLE role_assignments (id nvarchar(64) PRIMARY KEY, group_sid nvarchar(190) NOT NULL, group_name nvarchar(256) NOT NULL, role nvarchar(32) NOT NULL, domains nvarchar(4000) NOT NULL, created_by nvarchar(256) NOT NULL, created_at datetime2(6) NOT NULL);
CREATE TABLE panel_settings ("key" nvarchar(256) PRIMARY KEY, value nvarchar(max) NOT NULL, updated_by nvarchar(256) NOT NULL, updated_at datetime2(6) NOT NULL);
CREATE TABLE saved_searches (id nvarchar(64) PRIMARY KEY, owner_sid nvarchar(190) NOT NULL, name nvarchar(256) NOT NULL, query nvarchar(max) NOT NULL, shared bit NOT NULL, created_at datetime2(6) NOT NULL);
CREATE TABLE alerts (
    id nvarchar(64) PRIMARY KEY, dedupe_key nvarchar(850) NOT NULL, "rule" nvarchar(64) NOT NULL, severity nvarchar(16) NOT NULL, domain nvarchar(255) NOT NULL, title nvarchar(max) NOT NULL, details nvarchar(max) NOT NULL,
    subject_sid nvarchar(190), subject_name nvarchar(1024), first_event datetime2(6) NOT NULL, last_event datetime2(6) NOT NULL, event_count int NOT NULL, query nvarchar(max) NOT NULL,
    status nvarchar(16) NOT NULL, assigned_to nvarchar(256), created_at datetime2(6) NOT NULL, updated_at datetime2(6) NOT NULL);
CREATE UNIQUE INDEX ix_alerts_dedupe ON alerts (dedupe_key);
CREATE INDEX ix_alerts_status ON alerts (status, created_at DESC);
CREATE TABLE alert_notes (id nvarchar(64) PRIMARY KEY, alert_id nvarchar(64) NOT NULL REFERENCES alerts, author nvarchar(256) NOT NULL, status nvarchar(16) NOT NULL, note nvarchar(max) NOT NULL, created_at datetime2(6) NOT NULL);
CREATE TABLE panel_audit (id bigint IDENTITY PRIMARY KEY, time datetime2(6) NOT NULL DEFAULT SYSUTCDATETIME(), user_sid nvarchar(190), user_name nvarchar(256) NOT NULL, ip nvarchar(64), action nvarchar(64) NOT NULL, details nvarchar(max) NOT NULL);

-- ustawienia z instalacji: zapisywane raz, potem niezmienne
CREATE TABLE install_settings ("key" nvarchar(64) PRIMARY KEY, value nvarchar(256) NOT NULL, set_at datetime2(6) NOT NULL DEFAULT SYSUTCDATETIME());

-- polityka retencji: zmienia ją tylko usługa utrzymania, po zatwierdzonym wniosku
CREATE TABLE retention_policy (id int PRIMARY KEY CHECK (id = 1), archive_after_months int CHECK (archive_after_months >= 1), delete_after_months int CHECK (delete_after_months >= 1), updated_at datetime2(6) NOT NULL, request_id nvarchar(64));

-- wnioski wymagające dwóch administratorów
CREATE TABLE maintenance_requests (
    id nvarchar(64) PRIMARY KEY, kind nvarchar(32) NOT NULL CHECK (kind IN ('change_retention', 'purge')), parameters nvarchar(max) NOT NULL, reason nvarchar(max) NOT NULL,
    requested_by_sid nvarchar(190) NOT NULL, requested_by nvarchar(256) NOT NULL, requested_at datetime2(6) NOT NULL, expires_at datetime2(6) NOT NULL,
    decided_by_sid nvarchar(190), decided_by nvarchar(256), decided_at datetime2(6),
    status nvarchar(16) NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'failed', 'expired')), result nvarchar(max), finished_at datetime2(6));

-- dziennik utrzymania: tylko dopisywanie, każdy wpis zawiera skrót poprzedniego
CREATE TABLE maintenance_log (id bigint PRIMARY KEY, time datetime2(6) NOT NULL, operation nvarchar(64) NOT NULL, details nvarchar(max) NOT NULL, request_id nvarchar(64), previous_hash nvarchar(64) NOT NULL, hash nvarchar(64) NOT NULL);
GO
CREATE TRIGGER panel_audit_immutable ON panel_audit INSTEAD OF UPDATE, DELETE AS THROW 51000, N'ADMonitoring: zmiana i usuwanie wpisów jest zabronione', 1;
GO
CREATE TRIGGER install_settings_immutable ON install_settings INSTEAD OF UPDATE, DELETE AS THROW 51000, N'ADMonitoring: zmiana i usuwanie wpisów jest zabronione', 1;
GO
CREATE TRIGGER maintenance_log_immutable ON maintenance_log INSTEAD OF UPDATE, DELETE AS THROW 51000, N'ADMonitoring: zmiana i usuwanie wpisów jest zabronione', 1;
GO
CREATE PROCEDURE admon_request @id nvarchar(64), @kind nvarchar(32), @parameters nvarchar(max), @reason nvarchar(max), @sid nvarchar(190), @name nvarchar(256) AS
BEGIN
    IF LEN(TRIM(@reason)) < 5 THROW 51000, N'ADMonitoring: podaj uzasadnienie', 1;
    INSERT INTO maintenance_requests (id, kind, parameters, reason, requested_by_sid, requested_by, requested_at, expires_at, status)
    VALUES (@id, @kind, @parameters, @reason, @sid, @name, SYSUTCDATETIME(), DATEADD(day, 7, SYSUTCDATETIME()), CASE WHEN EXISTS (SELECT 1 FROM install_settings WHERE "key" = 'four_eyes' AND value = 'off') THEN 'approved' ELSE 'pending' END);
END
GO
CREATE PROCEDURE admon_decide @id nvarchar(64), @approve bit, @sid nvarchar(190), @name nvarchar(256) AS
BEGIN
    SET XACT_ABORT ON; BEGIN TRAN;
    DECLARE @by nvarchar(190), @status nvarchar(16), @expires datetime2(6);
    SELECT @by = requested_by_sid, @status = status, @expires = expires_at FROM maintenance_requests WITH (UPDLOCK, HOLDLOCK) WHERE id = @id;
    IF @status IS NULL OR @status <> 'pending' OR @expires < SYSUTCDATETIME() THROW 51000, N'ADMonitoring: wniosek nie czeka na decyzję', 1;
    IF @approve = 1 AND @by = @sid THROW 51000, N'ADMonitoring: wniosek musi zatwierdzić inny administrator', 1;
    UPDATE maintenance_requests SET status = CASE WHEN @approve = 1 THEN 'approved' ELSE 'rejected' END, decided_by_sid = @sid, decided_by = @name, decided_at = SYSUTCDATETIME() WHERE id = @id;
    COMMIT;
END
GO
GRANT INSERT ON events TO admon_ingest;
GRANT EXECUTE ON admon_ensure_partition TO admon_ingest;
GRANT SELECT, INSERT, UPDATE ON agent_status TO admon_ingest;
GRANT SELECT, INSERT, UPDATE ON source_status TO admon_ingest;
GRANT SELECT, INSERT, UPDATE ON directory_domains TO admon_ingest;
GRANT SELECT, INSERT, UPDATE ON directory_objects TO admon_ingest;
GRANT SELECT, INSERT, UPDATE, DELETE ON directory_members TO admon_ingest;
GRANT SELECT ON schema_version TO admon_ingest;
GRANT SELECT ON events TO admon_panel;
GRANT SELECT ON agent_status TO admon_panel;
GRANT SELECT ON source_status TO admon_panel;
GRANT SELECT ON directory_domains TO admon_panel;
GRANT SELECT ON directory_objects TO admon_panel;
GRANT SELECT ON directory_members TO admon_panel;
GRANT SELECT ON install_settings TO admon_panel;
GRANT SELECT ON retention_policy TO admon_panel;
GRANT SELECT ON maintenance_requests TO admon_panel;
GRANT SELECT ON maintenance_log TO admon_panel;
GRANT SELECT ON schema_version TO admon_panel;
GRANT SELECT, INSERT, UPDATE, DELETE ON role_assignments TO admon_panel;
GRANT SELECT, INSERT, UPDATE, DELETE ON panel_settings TO admon_panel;
GRANT SELECT, INSERT, UPDATE, DELETE ON saved_searches TO admon_panel;
GRANT SELECT, INSERT, UPDATE ON alerts TO admon_panel;
GRANT SELECT, INSERT ON alert_notes TO admon_panel;
GRANT SELECT, INSERT ON panel_audit TO admon_panel;
GRANT EXECUTE ON admon_request TO admon_panel;
GRANT EXECUTE ON admon_decide TO admon_panel;
