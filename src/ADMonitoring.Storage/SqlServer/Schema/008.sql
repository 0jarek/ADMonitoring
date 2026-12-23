-- 8: raporty. Panel może je tylko dopisywać: gotowego raportu i podpisu pod nim nie da się z panelu zmienić ani usunąć.
CREATE TABLE report_runs (
    id nvarchar(64) PRIMARY KEY, definition_id nvarchar(64), name nvarchar(200) NOT NULL, pack nvarchar(32) NOT NULL, domains nvarchar(max) NOT NULL, period_from datetime2(6) NOT NULL, period_to datetime2(6) NOT NULL,
    created_at datetime2(6) NOT NULL, created_by nvarchar(400) NOT NULL, language nvarchar(8) NOT NULL, summary nvarchar(max) NOT NULL, html varbinary(max) NOT NULL, csv varbinary(max) NOT NULL, sha256 nvarchar(64) NOT NULL);
CREATE UNIQUE INDEX report_runs_once ON report_runs (definition_id, period_from) WHERE definition_id IS NOT NULL;
CREATE INDEX ix_report_runs_created ON report_runs (created_at DESC);
CREATE TABLE report_signoffs (
    id nvarchar(64) PRIMARY KEY, run_id nvarchar(64) NOT NULL REFERENCES report_runs, signed_at datetime2(6) NOT NULL, user_sid nvarchar(200) NOT NULL, user_name nvarchar(400) NOT NULL, decision nvarchar(16) NOT NULL CHECK (decision IN ('accepted', 'issues')), note nvarchar(4000) NOT NULL, sha256 nvarchar(64) NOT NULL);
CREATE INDEX ix_report_signoffs_run ON report_signoffs (run_id);
CREATE TABLE report_deliveries (run_id nvarchar(64) PRIMARY KEY REFERENCES report_runs, status nvarchar(16) NOT NULL CHECK (status IN ('pending', 'sent', 'failed')), attempts int NOT NULL, error nvarchar(1000), updated_at datetime2(6) NOT NULL);
GRANT SELECT, INSERT ON report_runs TO admon_panel;
GRANT SELECT, INSERT ON report_signoffs TO admon_panel;
GRANT SELECT, INSERT, UPDATE ON report_deliveries TO admon_panel;
