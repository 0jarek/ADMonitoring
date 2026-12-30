-- 4: własny dziennik usunięć w archiwum i wąskie prawa usługi utrzymania (zob. 010.sql)
IF DATABASE_PRINCIPAL_ID('admon_maintenance') IS NULL CREATE ROLE admon_maintenance;
CREATE TABLE maintenance_log (id bigint PRIMARY KEY, time datetime2(6) NOT NULL, operation nvarchar(64) NOT NULL, details nvarchar(max) NOT NULL, request_id nvarchar(64), previous_hash nvarchar(64) NOT NULL, hash nvarchar(64) NOT NULL, login nvarchar(256));
GO
CREATE TRIGGER maintenance_log_immutable ON maintenance_log INSTEAD OF UPDATE, DELETE AS THROW 51000, N'ADMonitoring: zmiana i usuwanie wpisów jest zabronione', 1;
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
    DECLARE @d nvarchar(max) = CONCAT(CONVERT(nchar(7), @m, 23), N' (archiwum): usunięto ', @n, N' eventów; powód: ', TRIM(@reason));
    EXEC admon_log N'purge', @d;
    COMMIT;
    SELECT @n;
END
GO
GRANT EXECUTE ON admon_person TO admon_purge;
GRANT EXECUTE ON admon_ensure_partition TO admon_maintenance;
GRANT EXECUTE ON admon_purge_months TO admon_maintenance;
GRANT SELECT, INSERT ON events TO admon_maintenance;
GRANT SELECT ON schema_version TO admon_maintenance;
GRANT SELECT ON maintenance_log TO admon_panel;
