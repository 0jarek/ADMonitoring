-- 4: własny dziennik usunięć w archiwum i wąskie prawa usługi utrzymania (zob. 010.sql)
CREATE TABLE maintenance_log (id bigint PRIMARY KEY, time timestamptz NOT NULL, operation text NOT NULL, details text NOT NULL, request_id text, previous_hash text NOT NULL, hash text NOT NULL, login text);
CREATE TRIGGER maintenance_log_immutable BEFORE UPDATE OR DELETE ON maintenance_log FOR EACH ROW EXECUTE FUNCTION admon_forbid();
CREATE TRIGGER maintenance_log_no_truncate BEFORE TRUNCATE ON maintenance_log FOR EACH STATEMENT EXECUTE FUNCTION admon_forbid();

-- osoba albo konto usługi tak, jak potwierdziło je logowanie (np. sspi:jan@FIRMA); wspólna rola bazy tego nie zmienia
CREATE FUNCTION admon_who() RETURNS text LANGUAGE sql STABLE AS $$ SELECT coalesce(system_user, session_user)::text $$;
-- usuwać i zmieniać politykę może tylko osoba: SYSTEM i usługi przedstawiają się kontem komputera albo gMSA, z $ na końcu
CREATE FUNCTION admon_person() RETURNS text LANGUAGE plpgsql STABLE AS $$
BEGIN
    IF admon_who() ~ '\$(@|$)' THEN RAISE EXCEPTION 'ADMonitoring: % nie jest kontem osoby. Uruchom polecenie na własnym koncie', admon_who(); END IF;
    RETURN admon_who();
END $$;
-- jedyna droga do dziennika: numer, czas, konto i skrót nadaje baza (format skrótu: LogChain.Hash)
CREATE FUNCTION admon_log(p_operation text, p_details text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE l record; t timestamptz := date_trunc('microseconds', clock_timestamp()); n bigint; p text; w text := admon_who();
BEGIN
    LOCK TABLE maintenance_log IN EXCLUSIVE MODE;
    SELECT id, hash INTO l FROM maintenance_log ORDER BY id DESC LIMIT 1; n := coalesce(l.id, 0) + 1; p := coalesce(l.hash, '');
    INSERT INTO maintenance_log (id, time, operation, details, previous_hash, hash, login) VALUES (n, t, p_operation, p_details, p,
        encode(sha256(convert_to(concat_ws(E'\n', n, to_char(t AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), p_operation, p_details, '', p, w), 'UTF8')), 'hex'), w);
END $$;
CREATE FUNCTION admon_reason(p_reason text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN IF p_reason IS NULL OR length(trim(p_reason)) NOT BETWEEN 5 AND 500 THEN RAISE EXCEPTION 'ADMonitoring: podaj powód, od 5 do 500 znaków'; END IF; RETURN trim(p_reason); END $$;
DROP FUNCTION admon_purge_month(date);
CREATE FUNCTION admon_purge_month(p_month date, p_reason text) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE m date := date_trunc('month', p_month)::date; t text := 'events_' || to_char(m, 'YYYYMM'); n bigint; r text := admon_reason(p_reason);
BEGIN
    PERFORM admon_person();
    IF m >= date_trunc('month', now() AT TIME ZONE 'UTC')::date THEN RAISE EXCEPTION 'ADMonitoring: bieżącego miesiąca nie można usunąć'; END IF;
    IF to_regclass('public.' || t) IS NULL THEN RETURN 0; END IF;
    EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', t);
    EXECUTE format('SELECT count(*) FROM public.%I', t) INTO n; EXECUTE format('DROP TABLE public.%I', t);
    PERFORM admon_log('purge', format('%s (archiwum): usunięto %s eventów; powód: %s', to_char(m, 'YYYY-MM'), n, r));
    RETURN n;
END $$;

CREATE FUNCTION admon_ensure_partition(p_month date) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE m date := date_trunc('month', p_month)::date; t text := 'events_' || to_char(m, 'YYYYMM');
BEGIN
    IF m < '2000-01-01' OR m >= date_trunc('month', now() AT TIME ZONE 'UTC') THEN RAISE EXCEPTION 'ADMonitoring: miesiąc poza zakresem'; END IF;
    IF to_regclass('public.' || t) IS NOT NULL THEN RETURN; END IF;
    EXECUTE format('CREATE TABLE public.%I PARTITION OF public.events FOR VALUES FROM (%L) TO (%L)', t, m::text || ' 00:00+00', (m + interval '1 month')::date::text || ' 00:00+00');
    EXECUTE format('CREATE TRIGGER no_truncate BEFORE TRUNCATE ON public.%I FOR EACH STATEMENT EXECUTE FUNCTION public.admon_forbid()', t);
END $$;

REVOKE ALL ON FUNCTION admon_log(text, text), admon_purge_month(date, text), admon_ensure_partition(date) FROM PUBLIC;
DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO admon_purge, admon_maintenance', current_database()); EXECUTE format('GRANT TEMP ON DATABASE %I TO admon_maintenance', current_database()); END $$;
GRANT USAGE ON SCHEMA public TO admon_purge, admon_maintenance;
GRANT SELECT ON schema_version TO admon_maintenance;
GRANT EXECUTE ON FUNCTION admon_purge_months(), admon_purge_month(date, text) TO admon_purge;
GRANT EXECUTE ON FUNCTION admon_ensure_partition(date) TO admon_maintenance;
GRANT SELECT, INSERT ON events TO admon_maintenance;
GRANT SELECT ON maintenance_log TO admon_panel;
