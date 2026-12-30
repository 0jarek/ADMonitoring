-- 2: dziennik utrzymania prowadzi baza i wąskie prawa usługi utrzymania (zob. 010.sql)
IF DATABASE_PRINCIPAL_ID('admon_maintenance') IS NULL CREATE ROLE admon_maintenance;
ALTER TABLE maintenance_log ADD login nvarchar(256);
GO
-- usuwać i zmieniać politykę może tylko osoba: SYSTEM i usługi przedstawiają się kontem komputera albo gMSA, z $ na końcu
CREATE PROCEDURE admon_person @who nvarchar(256) = NULL OUTPUT AS
BEGIN
    SET @who = ORIGINAL_LOGIN();
    DECLARE @m nvarchar(400) = CONCAT(N'ADMonitoring: ', @who, N' nie jest kontem osoby. Uruchom polecenie na własnym koncie');
    IF RIGHT(@who, 1) = '$' OR @who LIKE N'NT AUTHORITY\%' OR @who LIKE N'NT SERVICE\%' THROW 51002, @m, 1;
END
GO
-- jedyna droga do dziennika: numer, czas, konto i skrót nadaje baza (format skrótu: LogChain.Hash)
CREATE PROCEDURE admon_log @operation nvarchar(64), @details nvarchar(max) WITH EXECUTE AS OWNER AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    BEGIN TRAN;
    DECLARE @id bigint = 0, @p nvarchar(64) = N'', @w nvarchar(256) = ORIGINAL_LOGIN(), @lf nchar(1) = NCHAR(10);
    SELECT TOP 1 @id = id, @p = hash FROM maintenance_log WITH (TABLOCKX, HOLDLOCK) ORDER BY id DESC;
    DECLARE @t datetime2(6) = SYSUTCDATETIME(); SET @id += 1;
    DECLARE @s nvarchar(max) = CAST(@id AS nvarchar(max)) + @lf + CONVERT(nvarchar(10), @t, 23) + N'T' + CAST(CAST(@t AS time(6)) AS nvarchar(15)) + N'Z' + @lf + @operation + @lf + @details + @lf + @lf + @p + @lf + @w;
    INSERT INTO maintenance_log (id, time, operation, details, previous_hash, hash, login)
        VALUES (@id, @t, @operation, @details, @p, LOWER(CONVERT(varchar(64), HASHBYTES('SHA2_256', CAST(@s COLLATE Latin1_General_100_BIN2_UTF8 AS varchar(max))), 2)), @w);
    COMMIT;
END
GO
CREATE PROCEDURE admon_reason @reason nvarchar(max) AS
    IF @reason IS NULL OR LEN(TRIM(@reason)) NOT BETWEEN 5 AND 500 THROW 51000, N'ADMonitoring: podaj powód, od 5 do 500 znaków', 1;
GO
ALTER PROCEDURE admon_set_policy @archive int, @delete int, @reason nvarchar(max) WITH EXECUTE AS OWNER AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    EXEC admon_person; EXEC admon_reason @reason;
    BEGIN TRAN;
    DECLARE @d nvarchar(max);
    SELECT @d = CONCAT(N'archiwum ', CASE WHEN archive_after_months IS NULL THEN N'nigdy' ELSE CONCAT(N'po ', archive_after_months, N' mies.') END, N' -> ', CASE WHEN @archive IS NULL THEN N'nigdy' ELSE CONCAT(N'po ', @archive, N' mies.') END,
        N', usuwanie ', CASE WHEN delete_after_months IS NULL THEN N'nigdy' ELSE CONCAT(N'po ', delete_after_months, N' mies.') END, N' -> ', CASE WHEN @delete IS NULL THEN N'nigdy' ELSE CONCAT(N'po ', @delete, N' mies.') END, N'; powód: ', TRIM(@reason)) FROM retention_policy WITH (UPDLOCK, HOLDLOCK);
    UPDATE retention_policy SET archive_after_months = @archive, delete_after_months = @delete, updated_at = SYSUTCDATETIME();
    EXEC admon_log N'retention', @d;
    COMMIT;
END
GO
CREATE PROCEDURE admon_purge_note @details nvarchar(max) WITH EXECUTE AS OWNER AS
BEGIN EXEC admon_person; EXEC admon_log N'purge', @details; END
GO
ALTER PROCEDURE admon_purge_month @month date, @reason nvarchar(max) WITH EXECUTE AS OWNER AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    EXEC admon_person; EXEC admon_reason @reason;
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
    DECLARE @d nvarchar(max) = CONCAT(CONVERT(nchar(7), @m, 23), N' (baza plików): usunięto ', @n, N' eventów; powód: ', TRIM(@reason));
    EXEC admon_log N'purge', @d;
    COMMIT;
    SELECT @n;
END
GO
REVOKE SELECT, INSERT ON maintenance_log FROM admon_purge;
GRANT EXECUTE ON admon_person TO admon_purge;
GRANT EXECUTE ON admon_purge_note TO admon_purge;
GRANT EXECUTE ON admon_ensure_partition TO admon_maintenance;
GRANT SELECT ON retention_policy TO admon_maintenance;
GRANT SELECT ON schema_version TO admon_maintenance;
