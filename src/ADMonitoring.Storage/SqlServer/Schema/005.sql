-- 5: poprawki po audycie 1.5.0
CREATE INDEX ix_directory_primary_group ON directory_objects (primary_group_sid) WHERE primary_group_sid IS NOT NULL;
GO
-- zgodę można cofnąć, dopóki wniosek czeka na wykonanie
ALTER PROCEDURE admon_decide @id nvarchar(64), @approve bit, @sid nvarchar(190), @name nvarchar(256) AS
BEGIN
    SET XACT_ABORT ON; BEGIN TRAN;
    DECLARE @by nvarchar(190), @status nvarchar(16), @expires datetime2(6), @approver nvarchar(256);
    SELECT @by = requested_by_sid, @status = status, @expires = expires_at, @approver = decided_by FROM maintenance_requests WITH (UPDLOCK, HOLDLOCK) WHERE id = @id;
    IF @status = 'approved' AND @approve = 0
    BEGIN
        UPDATE maintenance_requests SET status = 'rejected', result = N'cofnięto przed wykonaniem; zatwierdził ' + coalesce(@approver, N'-'), decided_by_sid = @sid, decided_by = @name, decided_at = SYSUTCDATETIME(), finished_at = SYSUTCDATETIME() WHERE id = @id;
        COMMIT; RETURN;
    END
    IF @status IS NULL OR @status <> 'pending' OR @expires < SYSUTCDATETIME() THROW 51000, N'ADMonitoring: wniosek nie czeka na decyzję', 1;
    IF @approve = 1 AND @by = @sid THROW 51000, N'ADMonitoring: wniosek musi zatwierdzić inny administrator', 1;
    UPDATE maintenance_requests SET status = CASE WHEN @approve = 1 THEN 'approved' ELSE 'rejected' END, decided_by_sid = @sid, decided_by = @name, decided_at = SYSUTCDATETIME() WHERE id = @id;
    COMMIT;
END
