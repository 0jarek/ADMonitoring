-- 3: konfiguracja synchronizacji katalogu z panelu dla agenta; certyfikat agenta do szyfrowania hasła
ALTER TABLE agent_status ADD COLUMN certificate text;
-- usługa odbioru widzi tylko ten jeden wpis ustawień panelu
CREATE VIEW agent_settings AS SELECT key, value FROM panel_settings WHERE key = 'directory';
GRANT SELECT ON agent_settings TO admon_ingest;
