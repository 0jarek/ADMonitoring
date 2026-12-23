-- 7: powiadomienia o alertach. opened_at: kiedy alert ostatnio stał się nowy (utworzenie albo ponowne otwarcie); jedno powiadomienie na kanał i otwarcie.
ALTER TABLE alerts ADD COLUMN opened_at timestamptz;
UPDATE alerts SET opened_at = created_at;
ALTER TABLE alerts ALTER COLUMN opened_at SET NOT NULL;
CREATE INDEX ON alerts (opened_at);
CREATE TABLE notifications (
    alert_id text NOT NULL REFERENCES alerts, channel text NOT NULL, opened_at timestamptz NOT NULL, status text NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
    attempts integer NOT NULL, error text, updated_at timestamptz NOT NULL, PRIMARY KEY (channel, alert_id, opened_at));
GRANT SELECT, INSERT, UPDATE ON notifications TO admon_panel;
