-- 8: raporty. Panel może je tylko dopisywać: gotowego raportu i podpisu pod nim nie da się z panelu zmienić ani usunąć.
CREATE TABLE report_runs (
    id text PRIMARY KEY, definition_id text, name text NOT NULL, pack text NOT NULL, domains text NOT NULL, period_from timestamptz NOT NULL, period_to timestamptz NOT NULL,
    created_at timestamptz NOT NULL, created_by text NOT NULL, language text NOT NULL, summary text NOT NULL, html bytea NOT NULL, csv bytea NOT NULL, sha256 text NOT NULL);
CREATE UNIQUE INDEX report_runs_once ON report_runs (definition_id, period_from) WHERE definition_id IS NOT NULL;
CREATE INDEX ON report_runs (created_at DESC);
CREATE TABLE report_signoffs (
    id text PRIMARY KEY, run_id text NOT NULL REFERENCES report_runs, signed_at timestamptz NOT NULL, user_sid text NOT NULL, user_name text NOT NULL, decision text NOT NULL CHECK (decision IN ('accepted', 'issues')), note text NOT NULL, sha256 text NOT NULL);
CREATE INDEX ON report_signoffs (run_id);
CREATE TABLE report_deliveries (run_id text PRIMARY KEY REFERENCES report_runs, status text NOT NULL CHECK (status IN ('pending', 'sent', 'failed')), attempts integer NOT NULL, error text, updated_at timestamptz NOT NULL);
GRANT SELECT, INSERT ON report_runs, report_signoffs TO admon_panel;
GRANT SELECT, INSERT, UPDATE ON report_deliveries TO admon_panel;
