-- Baza operacji na plikach, oddzielna od bazy zdarzeń AD: jej rozmiar, ruch i awarie nie dotykają tamtej.
-- Ścieżki, konta i serwery są w słownikach, więc wiersz operacji zajmuje ok. 100 bajtów, a szukanie po ścieżce czyta słownik, nie operacje.
CREATE TABLE file_servers (id int IDENTITY PRIMARY KEY, name nvarchar(255) NOT NULL UNIQUE, domain nvarchar(255) NOT NULL, last_seen datetime2(6) NOT NULL, last_event_time datetime2(6) NOT NULL);
CREATE TABLE file_paths (id bigint IDENTITY PRIMARY KEY, hash binary(16) NOT NULL CONSTRAINT uq_file_paths UNIQUE, path nvarchar(4000) NOT NULL);
CREATE TABLE file_actors (id int IDENTITY PRIMARY KEY, sid nvarchar(190) NOT NULL, name nvarchar(256) NOT NULL, domain nvarchar(256) NOT NULL, CONSTRAINT uq_file_actors UNIQUE (sid, name, domain));
GO
CREATE PARTITION FUNCTION pf_file_events (datetime2(6)) AS RANGE RIGHT FOR VALUES ();
GO
CREATE PARTITION SCHEME ps_file_events AS PARTITION pf_file_events ALL TO ([PRIMARY]);
GO
CREATE TABLE file_events (
    time datetime2(6) NOT NULL, id bigint IDENTITY NOT NULL, record_id bigint NOT NULL, path_id bigint NOT NULL, target_id bigint, last_time datetime2(6) NOT NULL,
    server_id int NOT NULL, actor_id int, repeats int NOT NULL, action smallint NOT NULL, success bit NOT NULL, source_ip nvarchar(64), share nvarchar(256), process nvarchar(512), detail nvarchar(max),
    CONSTRAINT pk_file_events PRIMARY KEY CLUSTERED (time, server_id, record_id, action) WITH (IGNORE_DUP_KEY = ON, DATA_COMPRESSION = PAGE) ON ps_file_events (time)
) ON ps_file_events (time);
CREATE INDEX ix_file_events_id ON file_events (id);
CREATE INDEX ix_file_events_path ON file_events (path_id, time DESC);
CREATE INDEX ix_file_events_actor ON file_events (actor_id, time DESC);
CREATE INDEX ix_file_events_action ON file_events (action, time DESC);
CREATE INDEX ix_file_events_target ON file_events (target_id, time DESC) WHERE target_id IS NOT NULL;
CREATE TABLE file_hourly (hour datetime2(0) NOT NULL, server_id int NOT NULL, action smallint NOT NULL, events bigint NOT NULL, CONSTRAINT pk_file_hourly PRIMARY KEY CLUSTERED (hour, server_id, action));
GO
CREATE TRIGGER file_events_immutable ON file_events INSTEAD OF UPDATE, DELETE AS THROW 51000, N'ADMonitoring: zmiana i usuwanie wpisów jest zabronione', 1;
GO
CREATE TRIGGER file_events_count ON file_events AFTER INSERT AS
BEGIN
    IF NOT EXISTS (SELECT 1 FROM inserted) RETURN;
    SET NOCOUNT ON;
    SELECT DATEADD(hour, DATEDIFF(hour, 0, time), CAST('19000101' AS datetime2(0))) AS hour, server_id, action, COUNT_BIG(*) AS events INTO #added FROM inserted GROUP BY DATEADD(hour, DATEDIFF(hour, 0, time), CAST('19000101' AS datetime2(0))), server_id, action;
    UPDATE h SET events = h.events + a.events FROM file_hourly h WITH (UPDLOCK, SERIALIZABLE) JOIN #added a ON h.hour = a.hour AND h.server_id = a.server_id AND h.action = a.action;
    INSERT INTO file_hourly (hour, server_id, action, events) SELECT hour, server_id, action, events FROM #added a WHERE NOT EXISTS (SELECT 1 FROM file_hourly h WITH (UPDLOCK, SERIALIZABLE) WHERE h.hour = a.hour AND h.server_id = a.server_id AND h.action = a.action);
END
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
        IF NOT EXISTS (SELECT 1 FROM sys.partition_range_values v JOIN sys.partition_functions f ON f.function_id = v.function_id WHERE f.name = 'pf_file_events' AND CAST(v.value AS datetime2(6)) = @b)
        BEGIN
            ALTER PARTITION SCHEME ps_file_events NEXT USED [PRIMARY];
            ALTER PARTITION FUNCTION pf_file_events() SPLIT RANGE (@b);
        END
        SET @i += 1;
    END
    COMMIT;
END
GO
CREATE TABLE agent_status (
    agent nvarchar(255) PRIMARY KEY, version nvarchar(128) NOT NULL, sent_at datetime2(6) NOT NULL, position bigint NOT NULL, last_event_time datetime2(6), queued_batches int NOT NULL, queued_bytes bigint NOT NULL,
    missing_events bigint NOT NULL, rejected_events bigint NOT NULL, certificate_expires datetime2(6));
CREATE TABLE retention_policy (id int PRIMARY KEY CHECK (id = 1), archive_after_months int CHECK (archive_after_months IS NULL), delete_after_months int CHECK (delete_after_months >= 1), updated_at datetime2(6) NOT NULL);
CREATE TABLE maintenance_log (id bigint PRIMARY KEY, time datetime2(6) NOT NULL, operation nvarchar(64) NOT NULL, details nvarchar(max) NOT NULL, request_id nvarchar(64), previous_hash nvarchar(64) NOT NULL, hash nvarchar(64) NOT NULL);
IF DATABASE_PRINCIPAL_ID('admon_purge') IS NULL CREATE ROLE admon_purge;
GO
CREATE TRIGGER maintenance_log_immutable ON maintenance_log INSTEAD OF UPDATE, DELETE AS THROW 51000, N'ADMonitoring: zmiana i usuwanie wpisów jest zabronione', 1;
GO
CREATE PROCEDURE admon_set_policy @archive int, @delete int WITH EXECUTE AS OWNER AS
    UPDATE retention_policy SET archive_after_months = @archive, delete_after_months = @delete, updated_at = SYSUTCDATETIME();
GO
CREATE PROCEDURE admon_purge_months WITH EXECUTE AS OWNER AS
    SELECT CAST(v.value AS date) AS month, p.rows AS events FROM sys.partition_range_values v JOIN sys.partition_functions f ON f.function_id = v.function_id AND f.name = 'pf_file_events'
    JOIN sys.partitions p ON p.object_id = OBJECT_ID('file_events') AND p.index_id = 1 AND p.partition_number = v.boundary_id + 1 WHERE p.rows > 0 ORDER BY 1;
GO
CREATE PROCEDURE admon_purge_month @month date WITH EXECUTE AS OWNER AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @m date = DATEFROMPARTS(YEAR(@month), MONTH(@month), 1), @n bigint, @r int;
    IF @m >= DATEFROMPARTS(YEAR(SYSUTCDATETIME()), MONTH(SYSUTCDATETIME()), 1) THROW 51000, N'ADMonitoring: bieżącego miesiąca nie można usunąć', 1;
    EXEC admon_ensure_partition @m;
    DECLARE @from datetime2(6) = @m, @to datetime2(6) = DATEADD(month, 1, @m); DECLARE @p int = $PARTITION.pf_file_events(@from);
    BEGIN TRAN;
    -- odbiór czeka: inaczej mógłby użyć ścieżki, którą właśnie usuwamy
    EXEC @r = sp_getapplock @Resource = 'admon_files_ingest', @LockMode = 'Exclusive', @LockTimeout = 300000; IF @r < 0 THROW 51001, N'ADMonitoring: zapis zajęty', 1;
    SELECT @n = COUNT_BIG(*) FROM file_events WITH (TABLOCK, HOLDLOCK) WHERE time >= @from AND time < @to;
    TRUNCATE TABLE file_events WITH (PARTITIONS (@p));
    DELETE FROM file_hourly WHERE hour >= @from AND hour < @to;
    -- nazwy plików i kont też są danymi: znikają razem z ostatnią operacją, która ich używa
    DELETE p FROM file_paths p WHERE NOT EXISTS (SELECT 1 FROM file_events e WHERE e.path_id = p.id) AND NOT EXISTS (SELECT 1 FROM file_events e WHERE e.target_id = p.id);
    DELETE a FROM file_actors a WHERE NOT EXISTS (SELECT 1 FROM file_events e WHERE e.actor_id = a.id);
    COMMIT;
    SELECT @n;
END
GO
GRANT INSERT ON file_events TO admon_ingest;
GRANT SELECT, INSERT ON file_paths TO admon_ingest;
GRANT SELECT, INSERT ON file_actors TO admon_ingest;
GRANT SELECT, INSERT, UPDATE ON file_servers TO admon_ingest;
GRANT SELECT, INSERT, UPDATE ON agent_status TO admon_ingest;
GRANT EXECUTE ON admon_ensure_partition TO admon_ingest;
GRANT SELECT ON schema_version TO admon_ingest;
GRANT SELECT ON schema_version TO admon_panel;
GRANT SELECT ON file_events TO admon_panel;
GRANT SELECT ON file_paths TO admon_panel;
GRANT SELECT ON file_actors TO admon_panel;
GRANT SELECT ON file_servers TO admon_panel;
GRANT SELECT ON file_hourly TO admon_panel;
GRANT SELECT ON agent_status TO admon_panel;
GRANT SELECT ON retention_policy TO admon_panel;
GRANT SELECT ON maintenance_log TO admon_panel;
GRANT EXECUTE ON admon_purge_months TO admon_purge;
GRANT EXECUTE ON admon_purge_month TO admon_purge;
GRANT EXECUTE ON admon_set_policy TO admon_purge;
GRANT SELECT ON retention_policy TO admon_purge;
GRANT SELECT, INSERT ON maintenance_log TO admon_purge;
