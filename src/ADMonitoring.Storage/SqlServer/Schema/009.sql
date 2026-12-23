-- 9: liczby eventów na godzinę, żeby wykresy i liczniki nie czytały całej tabeli. Uzupełnia je wyzwalacz w tej samej transakcji co zapis,
-- więc zawsze zgadzają się z events, a konta usług nie mają prawa ich zmieniać. Obejmują tylko główną bazę: miesiąc znika razem z eventami.
CREATE TABLE event_hourly (
    hour datetime2(0) NOT NULL, domain nvarchar(255) NOT NULL, category nvarchar(64) NOT NULL, action nvarchar(64) NOT NULL, event_id int NOT NULL, success bit NOT NULL, machine bit NOT NULL, events bigint NOT NULL,
    CONSTRAINT pk_event_hourly PRIMARY KEY CLUSTERED (hour, domain, category, action, event_id, success, machine));
GO
CREATE TRIGGER events_count ON events AFTER INSERT AS
BEGIN
    IF NOT EXISTS (SELECT 1 FROM inserted) RETURN;
    SET NOCOUNT ON;
    SELECT DATEADD(hour, DATEDIFF(hour, 0, time), CAST('19000101' AS datetime2(0))) AS hour, domain, category, action, event_id, success, machine, COUNT_BIG(*) AS events INTO #added
    FROM (SELECT time, domain, category, action, event_id, success, CAST(CASE WHEN actor_name LIKE '%$' OR actor_sid IN ('S-1-5-18', 'S-1-5-19', 'S-1-5-20') THEN 1 ELSE 0 END AS bit) AS machine FROM inserted) x
    GROUP BY DATEADD(hour, DATEDIFF(hour, 0, time), CAST('19000101' AS datetime2(0))), domain, category, action, event_id, success, machine;
    UPDATE h SET events = h.events + a.events FROM event_hourly h WITH (UPDLOCK, SERIALIZABLE) JOIN #added a
        ON h.hour = a.hour AND h.domain = a.domain AND h.category = a.category AND h.action = a.action AND h.event_id = a.event_id AND h.success = a.success AND h.machine = a.machine;
    INSERT INTO event_hourly (hour, domain, category, action, event_id, success, machine, events) SELECT hour, domain, category, action, event_id, success, machine, events FROM #added a
        WHERE NOT EXISTS (SELECT 1 FROM event_hourly h WITH (UPDLOCK, SERIALIZABLE) WHERE h.hour = a.hour AND h.domain = a.domain AND h.category = a.category AND h.action = a.action AND h.event_id = a.event_id AND h.success = a.success AND h.machine = a.machine);
END
GO
-- blokada po założeniu wyzwalacza wstrzymuje zapis do końca migracji, więc żaden event nie umknie ani nie policzy się dwa razy
INSERT INTO event_hourly (hour, domain, category, action, event_id, success, machine, events)
    SELECT DATEADD(hour, DATEDIFF(hour, 0, time), CAST('19000101' AS datetime2(0))), domain, category, action, event_id, success, machine, COUNT_BIG(*)
    FROM (SELECT time, domain, category, action, event_id, success, CAST(CASE WHEN actor_name LIKE '%$' OR actor_sid IN ('S-1-5-18', 'S-1-5-19', 'S-1-5-20') THEN 1 ELSE 0 END AS bit) AS machine FROM events) x
    GROUP BY DATEADD(hour, DATEDIFF(hour, 0, time), CAST('19000101' AS datetime2(0))), domain, category, action, event_id, success, machine;
-- nieudane zdarzenia to mały ułamek całości, a pytają o nie Przegląd, Logowania i reguły
CREATE INDEX ix_events_failed ON events (domain, time DESC) WHERE success = 0;
GO
ALTER PROCEDURE admon_purge_month @month date WITH EXECUTE AS OWNER AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @m date = DATEFROMPARTS(YEAR(@month), MONTH(@month), 1), @n bigint;
    IF @m >= DATEFROMPARTS(YEAR(SYSUTCDATETIME()), MONTH(SYSUTCDATETIME()), 1) THROW 51000, N'ADMonitoring: bieżącego miesiąca nie można usunąć', 1;
    EXEC admon_ensure_partition @m;
    DECLARE @from datetime2(6) = @m, @to datetime2(6) = DATEADD(month, 1, @m); DECLARE @p int = $PARTITION.pf_events(@from);
    BEGIN TRAN;
    SELECT @n = COUNT_BIG(*) FROM events WITH (TABLOCK, HOLDLOCK) WHERE time >= @from AND time < @to;
    TRUNCATE TABLE events WITH (PARTITIONS (@p));
    DELETE FROM event_hourly WHERE hour >= @from AND hour < @to;
    COMMIT;
    SELECT @n;
END
GO
GRANT SELECT ON event_hourly TO admon_panel;
