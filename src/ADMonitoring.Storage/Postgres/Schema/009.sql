-- 9: liczby eventów na godzinę, żeby wykresy i liczniki nie czytały całej tabeli. Uzupełnia je wyzwalacz w tej samej transakcji co zapis,
-- więc zawsze zgadzają się z events, a konta usług nie mają prawa ich zmieniać. Obejmują tylko główną bazę: miesiąc znika razem z eventami.
CREATE TABLE event_hourly (
    hour timestamptz NOT NULL, domain text NOT NULL, category text NOT NULL, action text NOT NULL, event_id integer NOT NULL, success boolean NOT NULL, machine boolean NOT NULL, events bigint NOT NULL,
    PRIMARY KEY (hour, domain, category, action, event_id, success, machine)) WITH (fillfactor = 70);

CREATE FUNCTION admon_machine(p_name text, p_sid text) RETURNS boolean LANGUAGE sql IMMUTABLE AS
    $$ SELECT coalesce(p_name LIKE '%$', false) OR coalesce(p_sid IN ('S-1-5-18', 'S-1-5-19', 'S-1-5-20'), false) $$;

CREATE FUNCTION admon_count_events() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    INSERT INTO event_hourly AS h (hour, domain, category, action, event_id, success, machine, events)
    SELECT date_trunc('hour', time, 'UTC'), domain, category, action, event_id, success, admon_machine(actor_name, actor_sid), count(*) FROM added GROUP BY 1, 2, 3, 4, 5, 6, 7 ORDER BY 1, 2, 3, 4, 5, 6, 7
    ON CONFLICT (hour, domain, category, action, event_id, success, machine) DO UPDATE SET events = h.events + excluded.events;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION admon_count_events() FROM PUBLIC;
-- wyzwalacz przed zliczeniem: jego blokada wstrzymuje zapis do końca migracji, więc żaden event nie umknie ani nie policzy się dwa razy
CREATE TRIGGER events_count AFTER INSERT ON events REFERENCING NEW TABLE AS added FOR EACH STATEMENT EXECUTE FUNCTION admon_count_events();
INSERT INTO event_hourly SELECT date_trunc('hour', time, 'UTC'), domain, category, action, event_id, success, admon_machine(actor_name, actor_sid), count(*) FROM events GROUP BY 1, 2, 3, 4, 5, 6, 7;

-- nieudane zdarzenia to mały ułamek całości, a pytają o nie Przegląd, Logowania i reguły
CREATE INDEX events_failed ON events (domain, time DESC) WHERE NOT success;

CREATE OR REPLACE FUNCTION admon_purge_month(p_month date) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE m date := date_trunc('month', p_month)::date; t text := 'events_' || to_char(m, 'YYYYMM'); n bigint;
BEGIN
    IF m >= date_trunc('month', now() AT TIME ZONE 'UTC')::date THEN RAISE EXCEPTION 'ADMonitoring: bieżącego miesiąca nie można usunąć'; END IF;
    IF to_regclass('public.' || t) IS NULL THEN RETURN 0; END IF;
    EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', t);
    EXECUTE format('SELECT count(*) FROM public.%I', t) INTO n; EXECUTE format('DROP TABLE public.%I', t);
    DELETE FROM event_hourly WHERE hour >= m::timestamp AT TIME ZONE 'UTC' AND hour < (m + interval '1 month') AT TIME ZONE 'UTC';
    RETURN n;
END $$;
GRANT SELECT ON event_hourly TO admon_panel;
