-- Wykonuje usługa utrzymania jako admon_owner (właściciel). Role usług:
--   admon_ingest  dopisuje eventy; nie czyta ich, nie zmienia i nie usuwa
--   admon_panel   czyta eventy; pisze tylko do tabel panelu; nie zmienia polityki retencji
--   admon_owner   tylko usługa utrzymania: schemat, partycje, archiwum, retencja

CREATE TABLE events (
    time            timestamptz NOT NULL,
    computer        text        NOT NULL,
    channel         text        NOT NULL,
    record_id       bigint      NOT NULL,
    id              bigint      GENERATED ALWAYS AS IDENTITY,
    domain          text        NOT NULL,
    event_id        integer     NOT NULL,
    provider        text,
    category        text        NOT NULL,
    action          text        NOT NULL,
    success         boolean     NOT NULL,
    actor_sid       text,
    actor_sid_source text,      -- event = SID był w evencie, directory = dopasowany po nazwie z katalogu
    actor_name      text,
    actor_domain    text,
    actor_logon_id  text,
    target_sid      text,
    target_name     text,
    target_domain   text,
    member_sid      text,
    member_name     text,
    object_dn       text,
    object_class    text,
    object_guid     text,
    attribute       text,
    attribute_value text,
    value_change    text,
    correlation_id  text,
    source_ip       text,
    source_host     text,
    logon_type      integer,
    status          text,
    data            jsonb       NOT NULL,
    xml             text        NOT NULL,
    received_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (time, computer, channel, record_id)    -- tożsamość eventu: nie dopuszcza dubli
) PARTITION BY RANGE (time);

CREATE INDEX ON events (id);
CREATE INDEX ON events (domain, time DESC);
CREATE INDEX ON events (category, action, time DESC);
CREATE INDEX ON events (event_id, time DESC);
CREATE INDEX ON events (actor_sid, time DESC);
CREATE INDEX ON events (target_sid, time DESC);
CREATE INDEX ON events (member_sid, time DESC) WHERE member_sid IS NOT NULL;
CREATE INDEX ON events (lower(actor_name), time DESC);
CREATE INDEX ON events (lower(target_name), time DESC);
CREATE INDEX ON events (object_guid, time DESC) WHERE object_guid IS NOT NULL;
CREATE INDEX ON events (correlation_id) WHERE correlation_id IS NOT NULL;
CREATE INDEX ON events (source_ip, time DESC) WHERE source_ip IS NOT NULL;
CREATE INDEX ON events (computer, actor_logon_id, time) WHERE actor_logon_id IS NOT NULL;

-- Zapisanego eventu nikt nie zmienia ani nie kasuje pojedynczo, także właściciel. Retencja usuwa wyłącznie całe partycje.
CREATE FUNCTION admon_forbid() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'ADMonitoring: % na % jest zabronione', TG_OP, TG_TABLE_NAME; END $$;
CREATE TRIGGER events_immutable BEFORE UPDATE OR DELETE ON events FOR EACH ROW EXECUTE FUNCTION admon_forbid();
CREATE TRIGGER events_no_truncate BEFORE TRUNCATE ON events FOR EACH STATEMENT EXECUTE FUNCTION admon_forbid();

-- Odbiór nie ma prawa tworzyć tabel; miesięczną partycję zakłada przez tę funkcję.
CREATE FUNCTION admon_ensure_partition(p_month date) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE m date := date_trunc('month', p_month)::date; n text := 'events_' || to_char(m, 'YYYYMM');
BEGIN
    IF m < date '2000-01-01' OR m > (now() + interval '2 months')::date THEN RAISE EXCEPTION 'ADMonitoring: miesiąc % poza zakresem', m; END IF;
    PERFORM pg_advisory_xact_lock(280382164814);
    IF to_regclass('public.' || n) IS NULL THEN
        EXECUTE format('CREATE TABLE public.%I PARTITION OF public.events FOR VALUES FROM (%L) TO (%L)', n, to_char(m, 'YYYY-MM-DD') || ' 00:00+00', to_char(m + interval '1 month', 'YYYY-MM-DD') || ' 00:00+00');
        EXECUTE format('CREATE TRIGGER no_truncate BEFORE TRUNCATE ON public.%I FOR EACH STATEMENT EXECUTE FUNCTION public.admon_forbid()', n);
    END IF;
END $$;
REVOKE ALL ON FUNCTION admon_ensure_partition(date) FROM PUBLIC;

CREATE TABLE agent_status (
    agent text PRIMARY KEY, version text NOT NULL, sent_at timestamptz NOT NULL, position bigint NOT NULL, last_event_time timestamptz,
    queued_batches integer NOT NULL, queued_bytes bigint NOT NULL, missing_events bigint NOT NULL, rejected_events bigint NOT NULL, certificate_expires timestamptz);
CREATE TABLE source_status (computer text PRIMARY KEY, last_seen timestamptz NOT NULL, last_event_time timestamptz NOT NULL);

-- katalog AD (synchronizowany z WEC); usunięte obiekty zostają z datą usunięcia, żeby stare SID-y dało się rozpoznać
CREATE TABLE directory_domains (
    domain text PRIMARY KEY, netbios text NOT NULL, sid text NOT NULL, synced_at timestamptz NOT NULL, object_count integer NOT NULL, data jsonb NOT NULL);
CREATE TABLE directory_objects (
    guid text PRIMARY KEY, domain text NOT NULL, type text NOT NULL, sid text, sam_name text, name text NOT NULL, upn text, dn text NOT NULL,
    enabled boolean, uac integer, admin_count boolean NOT NULL DEFAULT false, created_at timestamptz, changed_at timestamptz, password_set_at timestamptz, last_logon_at timestamptz, expires_at timestamptz,
    primary_group_sid text, data jsonb NOT NULL, snapshot_id text NOT NULL, first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL, deleted_at timestamptz);
CREATE INDEX ON directory_objects (sid);
CREATE INDEX ON directory_objects (domain, type);
CREATE INDEX ON directory_objects (lower(sam_name));
CREATE INDEX ON directory_objects (domain, lower(dn));
CREATE TABLE directory_members (group_guid text NOT NULL, member_dn text NOT NULL, domain text NOT NULL, snapshot_id text NOT NULL, PRIMARY KEY (group_guid, member_dn));
CREATE INDEX ON directory_members (domain, lower(member_dn));

-- tabele panelu
CREATE TABLE role_assignments (id text PRIMARY KEY, group_sid text NOT NULL, group_name text NOT NULL, role text NOT NULL, domains text NOT NULL, created_by text NOT NULL, created_at timestamptz NOT NULL);
CREATE TABLE panel_settings (key text PRIMARY KEY, value text NOT NULL, updated_by text NOT NULL, updated_at timestamptz NOT NULL);
CREATE TABLE saved_searches (id text PRIMARY KEY, owner_sid text NOT NULL, name text NOT NULL, query text NOT NULL, shared boolean NOT NULL, created_at timestamptz NOT NULL);
CREATE TABLE alerts (
    id text PRIMARY KEY, dedupe_key text NOT NULL UNIQUE, rule text NOT NULL, severity text NOT NULL, domain text NOT NULL, title text NOT NULL, details text NOT NULL,
    subject_sid text, subject_name text, first_event timestamptz NOT NULL, last_event timestamptz NOT NULL, event_count integer NOT NULL, query text NOT NULL,
    status text NOT NULL, assigned_to text, created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL);
CREATE INDEX ON alerts (status, created_at DESC);
CREATE TABLE alert_notes (id text PRIMARY KEY, alert_id text NOT NULL REFERENCES alerts, author text NOT NULL, status text NOT NULL, note text NOT NULL, created_at timestamptz NOT NULL);
CREATE TABLE panel_audit (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, time timestamptz NOT NULL DEFAULT now(), user_sid text, user_name text NOT NULL, ip text, action text NOT NULL, details text NOT NULL);
CREATE TRIGGER panel_audit_immutable BEFORE UPDATE OR DELETE ON panel_audit FOR EACH ROW EXECUTE FUNCTION admon_forbid();
CREATE TRIGGER panel_audit_no_truncate BEFORE TRUNCATE ON panel_audit FOR EACH STATEMENT EXECUTE FUNCTION admon_forbid();

-- ustawienia z instalacji: zapisywane raz, potem niezmienne
CREATE TABLE install_settings (key text PRIMARY KEY, value text NOT NULL, set_at timestamptz NOT NULL DEFAULT now());
CREATE TRIGGER install_settings_immutable BEFORE UPDATE OR DELETE ON install_settings FOR EACH ROW EXECUTE FUNCTION admon_forbid();
CREATE TRIGGER install_settings_no_truncate BEFORE TRUNCATE ON install_settings FOR EACH STATEMENT EXECUTE FUNCTION admon_forbid();

-- polityka retencji: zmienia ją tylko usługa utrzymania, po zatwierdzonym wniosku
CREATE TABLE retention_policy (id integer PRIMARY KEY CHECK (id = 1), archive_after_months integer CHECK (archive_after_months >= 1), delete_after_months integer CHECK (delete_after_months >= 1),
    updated_at timestamptz NOT NULL, request_id text);

-- wnioski wymagające dwóch administratorów
CREATE TABLE maintenance_requests (
    id text PRIMARY KEY, kind text NOT NULL CHECK (kind IN ('change_retention', 'purge')), parameters text NOT NULL, reason text NOT NULL,
    requested_by_sid text NOT NULL, requested_by text NOT NULL, requested_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
    decided_by_sid text, decided_by text, decided_at timestamptz,
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'failed', 'expired')), result text, finished_at timestamptz);

CREATE FUNCTION admon_request(p_id text, p_kind text, p_parameters text, p_reason text, p_sid text, p_name text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF length(trim(p_reason)) < 5 THEN RAISE EXCEPTION 'ADMonitoring: podaj uzasadnienie'; END IF;
    INSERT INTO maintenance_requests (id, kind, parameters, reason, requested_by_sid, requested_by, requested_at, expires_at, status)
    VALUES (p_id, p_kind, p_parameters, p_reason, p_sid, p_name, now(), now() + interval '7 days',
        CASE WHEN (SELECT value FROM install_settings WHERE key = 'four_eyes') = 'off' THEN 'approved' ELSE 'pending' END);
END $$;
CREATE FUNCTION admon_decide(p_id text, p_approve boolean, p_sid text, p_name text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r maintenance_requests;
BEGIN
    SELECT * INTO r FROM maintenance_requests WHERE id = p_id FOR UPDATE;
    IF NOT FOUND OR r.status <> 'pending' OR r.expires_at < now() THEN RAISE EXCEPTION 'ADMonitoring: wniosek nie czeka na decyzję'; END IF;
    IF p_approve AND r.requested_by_sid = p_sid THEN RAISE EXCEPTION 'ADMonitoring: wniosek musi zatwierdzić inny administrator'; END IF;
    UPDATE maintenance_requests SET status = CASE WHEN p_approve THEN 'approved' ELSE 'rejected' END, decided_by_sid = p_sid, decided_by = p_name, decided_at = now() WHERE id = p_id;
END $$;
REVOKE ALL ON FUNCTION admon_request(text, text, text, text, text, text), admon_decide(text, boolean, text, text) FROM PUBLIC;

-- dziennik utrzymania: tylko dopisywanie, każdy wpis zawiera skrót poprzedniego
CREATE TABLE maintenance_log (id bigint PRIMARY KEY, time timestamptz NOT NULL, operation text NOT NULL, details text NOT NULL, request_id text, previous_hash text NOT NULL, hash text NOT NULL);
CREATE TRIGGER maintenance_log_immutable BEFORE UPDATE OR DELETE ON maintenance_log FOR EACH ROW EXECUTE FUNCTION admon_forbid();
CREATE TRIGGER maintenance_log_no_truncate BEFORE TRUNCATE ON maintenance_log FOR EACH STATEMENT EXECUTE FUNCTION admon_forbid();

GRANT USAGE ON SCHEMA public TO admon_ingest, admon_panel;
GRANT INSERT ON events TO admon_ingest;
GRANT EXECUTE ON FUNCTION admon_ensure_partition(date) TO admon_ingest;
GRANT SELECT, INSERT, UPDATE ON agent_status, source_status, directory_domains, directory_objects TO admon_ingest;
GRANT SELECT, INSERT, UPDATE, DELETE ON directory_members TO admon_ingest;
GRANT SELECT ON events, agent_status, source_status, directory_domains, directory_objects, directory_members, install_settings, retention_policy, maintenance_requests, maintenance_log, panel_audit, schema_version TO admon_panel;
GRANT SELECT ON schema_version TO admon_ingest;
GRANT SELECT, INSERT, UPDATE, DELETE ON role_assignments, panel_settings, saved_searches TO admon_panel;
GRANT SELECT, INSERT, UPDATE ON alerts TO admon_panel;
GRANT SELECT, INSERT ON alert_notes TO admon_panel;
GRANT INSERT ON panel_audit TO admon_panel;
GRANT EXECUTE ON FUNCTION admon_request(text, text, text, text, text, text), admon_decide(text, boolean, text, text) TO admon_panel;
