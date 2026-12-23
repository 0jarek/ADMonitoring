-- 7: powiadomienia o alertach. opened_at: kiedy alert ostatnio stał się nowy (utworzenie albo ponowne otwarcie); jedno powiadomienie na kanał i otwarcie.
ALTER TABLE alerts ADD opened_at datetime2(6);
GO
UPDATE alerts SET opened_at = created_at;
ALTER TABLE alerts ALTER COLUMN opened_at datetime2(6) NOT NULL;
GO
CREATE INDEX ix_alerts_opened ON alerts (opened_at);
CREATE TABLE notifications (
    alert_id nvarchar(64) NOT NULL REFERENCES alerts, channel nvarchar(64) NOT NULL, opened_at datetime2(6) NOT NULL, status nvarchar(16) NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
    attempts int NOT NULL, error nvarchar(1000), updated_at datetime2(6) NOT NULL, PRIMARY KEY (channel, alert_id, opened_at));
GRANT SELECT, INSERT, UPDATE ON notifications TO admon_panel;
