-- 3: usuwanie miesięcy z archiwum tylko dla roli admon_purge (zob. 006.sql)
IF DATABASE_PRINCIPAL_ID('admon_purge') IS NULL CREATE ROLE admon_purge;
GO
CREATE PROCEDURE admon_purge_months WITH EXECUTE AS OWNER AS
    SELECT CAST(v.value AS date) AS month, p.rows AS events FROM sys.partition_range_values v JOIN sys.partition_functions f ON f.function_id = v.function_id AND f.name = 'pf_events'
    JOIN sys.partitions p ON p.object_id = OBJECT_ID('events') AND p.index_id = 1 AND p.partition_number = v.boundary_id + 1 WHERE p.rows > 0 ORDER BY 1;
GO
CREATE PROCEDURE admon_purge_month @month date WITH EXECUTE AS OWNER AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @m date = DATEFROMPARTS(YEAR(@month), MONTH(@month), 1), @n bigint;
    IF @m >= DATEFROMPARTS(YEAR(SYSUTCDATETIME()), MONTH(SYSUTCDATETIME()), 1) THROW 51000, N'ADMonitoring: bieżącego miesiąca nie można usunąć', 1;
    EXEC admon_ensure_partition @m;
    DECLARE @from datetime2(6) = @m, @to datetime2(6) = DATEADD(month, 1, @m); DECLARE @p int = $PARTITION.pf_events(@from);
    BEGIN TRAN;
    SELECT @n = COUNT_BIG(*) FROM events WITH (TABLOCK, HOLDLOCK) WHERE time >= @from AND time < @to;
    TRUNCATE TABLE events WITH (PARTITIONS (@p));
    COMMIT;
    SELECT @n;
END
GO
GRANT EXECUTE ON admon_purge_months TO admon_purge;
GRANT EXECUTE ON admon_purge_month TO admon_purge;
