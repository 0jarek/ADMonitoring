-- Baza archiwum: te same kolumny, pisze tylko usługa utrzymania, panel czyta
IF DATABASE_PRINCIPAL_ID('admon_panel') IS NULL CREATE ROLE admon_panel;
GO
-- Granice partycji: pierwszy dzień miesiąca (UTC). Dopisuje je admon_ensure_partition.
CREATE PARTITION FUNCTION pf_events (datetime2(6)) AS RANGE RIGHT FOR VALUES ();
GO
CREATE PARTITION SCHEME ps_events AS PARTITION pf_events ALL TO ([PRIMARY]);
GO
CREATE TABLE events (
    time datetime2(6) NOT NULL, computer nvarchar(255) NOT NULL, channel nvarchar(128) NOT NULL, record_id bigint NOT NULL, id bigint  NOT NULL, domain nvarchar(255) NOT NULL, event_id int NOT NULL, provider nvarchar(256),
    category nvarchar(64) NOT NULL, action nvarchar(64) NOT NULL, success bit NOT NULL, actor_sid nvarchar(190), actor_sid_source nvarchar(16), actor_name nvarchar(256), actor_domain nvarchar(256), actor_logon_id nvarchar(64),
    target_sid nvarchar(190), target_name nvarchar(256), target_domain nvarchar(256), member_sid nvarchar(190), member_name nvarchar(4000), object_dn nvarchar(4000), object_class nvarchar(256), object_guid nvarchar(64),
    attribute nvarchar(256), attribute_value nvarchar(max), value_change nvarchar(64), correlation_id nvarchar(64), source_ip nvarchar(64), source_host nvarchar(256), logon_type int, status nvarchar(64),
    data nvarchar(max) NOT NULL, xml nvarchar(max) NOT NULL, received_at datetime2(6) NOT NULL,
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
GO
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
GRANT SELECT ON events TO admon_panel;
GRANT SELECT ON schema_version TO admon_panel;
