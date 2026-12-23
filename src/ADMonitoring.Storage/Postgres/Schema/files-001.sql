-- Baza operacji na plikach, oddzielna od bazy zdarzeń AD: jej rozmiar, ruch i awarie nie dotykają tamtej.
-- Ścieżki, konta i serwery są w słownikach, więc wiersz operacji zajmuje ok. 100 bajtów, a szukanie po ścieżce czyta słownik, nie operacje.
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE TABLE file_servers (id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY, name text NOT NULL UNIQUE, domain text NOT NULL, last_seen timestamptz NOT NULL, last_event_time timestamptz NOT NULL);
CREATE TABLE file_paths (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, hash bytea NOT NULL UNIQUE, path text NOT NULL);
CREATE INDEX file_paths_text ON file_paths USING gin (lower(path) gin_trgm_ops);
CREATE TABLE file_actors (id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY, sid text NOT NULL, name text NOT NULL, domain text NOT NULL, UNIQUE (sid, name, domain));

CREATE TABLE file_events (
    time timestamptz NOT NULL, id bigint GENERATED ALWAYS AS IDENTITY, record_id bigint NOT NULL, path_id bigint NOT NULL, target_id bigint, last_time timestamptz NOT NULL,
    server_id integer NOT NULL, actor_id integer, repeats integer NOT NULL, action smallint NOT NULL, success boolean NOT NULL, source_ip text, share text, process text, detail text,
    PRIMARY KEY (time, server_id, record_id, action)
) PARTITION BY RANGE (time);
CREATE INDEX ON file_events (id);
CREATE INDEX ON file_events (path_id, time DESC);
CREATE INDEX ON file_events (actor_id, time DESC);
CREATE INDEX ON file_events (action, time DESC);
CREATE INDEX ON file_events (target_id, time DESC) WHERE target_id IS NOT NULL;

CREATE FUNCTION admon_forbid() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'ADMonitoring: % na % jest zabronione', TG_OP, TG_TABLE_NAME; END $$;
CREATE TRIGGER file_events_immutable BEFORE UPDATE OR DELETE ON file_events FOR EACH ROW EXECUTE FUNCTION admon_forbid();
CREATE TRIGGER file_events_no_truncate BEFORE TRUNCATE ON file_events FOR EACH STATEMENT EXECUTE FUNCTION admon_forbid();

-- sumy godzinowe do wykresów, jak event_hourly w głównej bazie
CREATE TABLE file_hourly (hour timestamptz NOT NULL, server_id integer NOT NULL, action smallint NOT NULL, events bigint NOT NULL, PRIMARY KEY (hour, server_id, action)) WITH (fillfactor = 70);
CREATE FUNCTION admon_count_files() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    INSERT INTO file_hourly AS h (hour, server_id, action, events) SELECT date_trunc('hour', time, 'UTC'), server_id, action, count(*) FROM added GROUP BY 1, 2, 3 ORDER BY 1, 2, 3
    ON CONFLICT (hour, server_id, action) DO UPDATE SET events = h.events + excluded.events;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION admon_count_files() FROM PUBLIC;
CREATE TRIGGER file_events_count AFTER INSERT ON file_events REFERENCING NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION admon_count_files();

CREATE FUNCTION admon_ensure_partition(p_month date) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE m date := date_trunc('month', p_month)::date; n text := 'file_events_' || to_char(m, 'YYYYMM');
BEGIN
    IF m < date '2000-01-01' OR m > (now() + interval '2 months')::date THEN RAISE EXCEPTION 'ADMonitoring: miesiąc % poza zakresem', m; END IF;
    PERFORM pg_advisory_xact_lock(280382164816);
    IF to_regclass('public.' || n) IS NULL THEN
        EXECUTE format('CREATE TABLE public.%I PARTITION OF public.file_events FOR VALUES FROM (%L) TO (%L)', n, to_char(m, 'YYYY-MM-DD') || ' 00:00+00', to_char(m + interval '1 month', 'YYYY-MM-DD') || ' 00:00+00');
        EXECUTE format('CREATE TRIGGER no_truncate BEFORE TRUNCATE ON public.%I FOR EACH STATEMENT EXECUTE FUNCTION public.admon_forbid()', n);
    END IF;
END $$;
REVOKE ALL ON FUNCTION admon_ensure_partition(date) FROM PUBLIC;

CREATE TABLE agent_status (
    agent text PRIMARY KEY, version text NOT NULL, sent_at timestamptz NOT NULL, position bigint NOT NULL, last_event_time timestamptz, queued_batches integer NOT NULL, queued_bytes bigint NOT NULL,
    missing_events bigint NOT NULL, rejected_events bigint NOT NULL, certificate_expires timestamptz);

-- przechowywanie: bez archiwum; całe miesiące usuwa tylko polecenie purge --files na roli admon_purge
CREATE TABLE retention_policy (id integer PRIMARY KEY CHECK (id = 1), archive_after_months integer CHECK (archive_after_months IS NULL), delete_after_months integer CHECK (delete_after_months >= 1), updated_at timestamptz NOT NULL);
CREATE TABLE maintenance_log (id bigint PRIMARY KEY, time timestamptz NOT NULL, operation text NOT NULL, details text NOT NULL, request_id text, previous_hash text NOT NULL, hash text NOT NULL);
CREATE TRIGGER maintenance_log_immutable BEFORE UPDATE OR DELETE ON maintenance_log FOR EACH ROW EXECUTE FUNCTION admon_forbid();
CREATE TRIGGER maintenance_log_no_truncate BEFORE TRUNCATE ON maintenance_log FOR EACH STATEMENT EXECUTE FUNCTION admon_forbid();
CREATE FUNCTION admon_set_policy(p_archive integer, p_delete integer) RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS
    $$ UPDATE retention_policy SET archive_after_months = p_archive, delete_after_months = p_delete, updated_at = now() $$;
CREATE FUNCTION admon_purge_months() RETURNS TABLE (month date, events bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r record;
BEGIN
    FOR r IN SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = 'public.file_events'::regclass ORDER BY 1 LOOP
        month := to_date(right(r.relname, 6), 'YYYYMM'); EXECUTE format('SELECT count(*) FROM public.%I', r.relname) INTO events;
        IF events > 0 THEN RETURN NEXT; END IF;
    END LOOP;
END $$;
CREATE FUNCTION admon_purge_month(p_month date) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE m date := date_trunc('month', p_month)::date; t text := 'file_events_' || to_char(m, 'YYYYMM'); n bigint;
BEGIN
    IF m >= date_trunc('month', now() AT TIME ZONE 'UTC')::date THEN RAISE EXCEPTION 'ADMonitoring: bieżącego miesiąca nie można usunąć'; END IF;
    IF to_regclass('public.' || t) IS NULL THEN RETURN 0; END IF;
    PERFORM pg_advisory_xact_lock(280382164817);        -- odbiór czeka: inaczej mógłby użyć ścieżki, którą właśnie usuwamy
    EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', t);
    EXECUTE format('SELECT count(*) FROM public.%I', t) INTO n; EXECUTE format('DROP TABLE public.%I', t);
    DELETE FROM file_hourly WHERE hour >= m::timestamp AT TIME ZONE 'UTC' AND hour < (m + interval '1 month') AT TIME ZONE 'UTC';
    -- nazwy plików i kont też są danymi: znikają razem z ostatnią operacją, która ich używa
    DELETE FROM file_paths p WHERE NOT EXISTS (SELECT 1 FROM file_events e WHERE e.path_id = p.id) AND NOT EXISTS (SELECT 1 FROM file_events e WHERE e.target_id = p.id);
    DELETE FROM file_actors a WHERE NOT EXISTS (SELECT 1 FROM file_events e WHERE e.actor_id = a.id);
    RETURN n;
END $$;
REVOKE ALL ON FUNCTION admon_purge_months(), admon_purge_month(date), admon_set_policy(integer, integer) FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO admon_ingest, admon_panel;
GRANT INSERT ON file_events TO admon_ingest;
GRANT SELECT, INSERT ON file_paths, file_actors TO admon_ingest;
GRANT SELECT, INSERT, UPDATE ON file_servers, agent_status TO admon_ingest;
GRANT EXECUTE ON FUNCTION admon_ensure_partition(date) TO admon_ingest;
GRANT SELECT ON schema_version TO admon_ingest, admon_panel;
GRANT SELECT ON file_events, file_paths, file_actors, file_servers, file_hourly, agent_status, retention_policy, maintenance_log TO admon_panel;
