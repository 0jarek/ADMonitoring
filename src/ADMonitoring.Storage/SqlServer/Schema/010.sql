-- 10: dziennik utrzymania prowadzi sama baza, razem z kontem z logowania. Usługa utrzymania (rola admon_maintenance) nie ma już db_owner;
-- db_owner ma tylko konto aktualizacji schematu, używane podczas instalacji i aktualizacji. Konta: deploy/sqlserver-bazy.sql.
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
    DECLARE @from datetime2(6) = @m, @to datetime2(6) = DATEADD(month, 1, @m); DECLARE @p int = $PARTITION.pf_events(@from);
    BEGIN TRAN;
    SELECT @n = COUNT_BIG(*) FROM events WITH (TABLOCK, HOLDLOCK) WHERE time >= @from AND time < @to;
    TRUNCATE TABLE events WITH (PARTITIONS (@p));
    DELETE FROM event_hourly WHERE hour >= @from AND hour < @to;
    DECLARE @d nvarchar(max) = CONCAT(CONVERT(nchar(7), @m, 23), N' (baza główna): usunięto ', @n, N' eventów; powód: ', TRIM(@reason));
    EXEC admon_log N'purge', @d;
    COMMIT;
    SELECT @n;
END
GO
-- przeniesienie miesiąca do archiwum: tylko taki, któremu według polityki minął termin; inne miesiące są poza zasięgiem usługi
CREATE PROCEDURE admon_archive_due @month date AS
BEGIN
    DECLARE @a int = (SELECT archive_after_months FROM retention_policy);
    IF @a IS NULL OR DATEADD(month, @a + 1, DATEFROMPARTS(YEAR(@month), MONTH(@month), 1)) > SYSUTCDATETIME() THROW 51000, N'ADMonitoring: miesiąc nie podlega jeszcze archiwizacji', 1;
END
GO
-- wywoływana w transakcji usługi: do jej końca nikt nie dopisuje (agent trzyma kolejkę u siebie), czytać można
CREATE PROCEDURE admon_archive_begin @month date WITH EXECUTE AS OWNER AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    EXEC admon_archive_due @month;
    DECLARE @from datetime2(6) = DATEFROMPARTS(YEAR(@month), MONTH(@month), 1); DECLARE @to datetime2(6) = DATEADD(month, 1, @from);
    SELECT COUNT_BIG(*) FROM events WITH (TABLOCK, HOLDLOCK) WHERE time >= @from AND time < @to;
END
GO
CREATE PROCEDURE admon_archive_finish @month date, @count bigint WITH EXECUTE AS OWNER AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @m date = DATEFROMPARTS(YEAR(@month), MONTH(@month), 1), @n bigint;
    EXEC admon_archive_due @month;
    DECLARE @from datetime2(6) = @m, @to datetime2(6) = DATEADD(month, 1, @m); DECLARE @p int = $PARTITION.pf_events(@from);
    BEGIN TRAN;
    SELECT @n = COUNT_BIG(*) FROM events WITH (TABLOCKX, HOLDLOCK) WHERE time >= @from AND time < @to;
    IF @n <> @count THROW 51000, N'ADMonitoring: liczba eventów w bazie różni się od liczby przeniesionych', 1;
    TRUNCATE TABLE events WITH (PARTITIONS (@p));
    DELETE FROM event_hourly WHERE hour >= @from AND hour < @to;
    DECLARE @d nvarchar(max) = CONCAT(CONVERT(nchar(7), @m, 23), N': ', @n, N' eventów przeniesionych do archiwum');
    IF @n > 0 EXEC admon_log N'archive', @d;
    COMMIT;
END
GO
REVOKE SELECT, INSERT ON maintenance_log FROM admon_purge;
GRANT EXECUTE ON admon_person TO admon_purge;
GRANT EXECUTE ON admon_purge_note TO admon_purge;
GRANT EXECUTE ON admon_ensure_partition TO admon_maintenance;
GRANT EXECUTE ON admon_purge_months TO admon_maintenance;
GRANT EXECUTE ON admon_archive_begin TO admon_maintenance;
GRANT EXECUTE ON admon_archive_finish TO admon_maintenance;
GRANT SELECT ON events TO admon_maintenance;
GRANT SELECT ON retention_policy TO admon_maintenance;
GRANT SELECT ON schema_version TO admon_maintenance;
