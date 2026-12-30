-- 10: dziennik utrzymania prowadzi sama baza, razem z kontem z logowania. Usługa utrzymania (admon_maintenance) nie jest już właścicielem;
-- właściciel (admon_owner) loguje się tylko podczas instalacji i aktualizacji. Role zakłada deploy/konta-bazy.ps1.
ALTER TABLE maintenance_log ADD COLUMN login text;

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
DROP FUNCTION admon_set_policy(integer, integer);
CREATE FUNCTION admon_set_policy(p_archive integer, p_delete integer, p_reason text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE o retention_policy;
BEGIN
    PERFORM admon_person(); SELECT * INTO o FROM retention_policy FOR UPDATE;
    UPDATE retention_policy SET archive_after_months = p_archive, delete_after_months = p_delete, updated_at = now();
    PERFORM admon_log('retention', format('archiwum %s -> %s, usuwanie %s -> %s; powód: %s', coalesce('po ' || o.archive_after_months || ' mies.', 'nigdy'), coalesce('po ' || p_archive || ' mies.', 'nigdy'),
        coalesce('po ' || o.delete_after_months || ' mies.', 'nigdy'), coalesce('po ' || p_delete || ' mies.', 'nigdy'), admon_reason(p_reason)));
END $$;
CREATE FUNCTION admon_purge_note(p_details text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$ BEGIN PERFORM admon_person(); PERFORM admon_log('purge', p_details); END $$;
DROP FUNCTION admon_purge_month(date);
CREATE FUNCTION admon_purge_month(p_month date, p_reason text) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE m date := date_trunc('month', p_month)::date; t text := 'events_' || to_char(m, 'YYYYMM'); n bigint; r text := admon_reason(p_reason);
BEGIN
    PERFORM admon_person();
    IF m >= date_trunc('month', now() AT TIME ZONE 'UTC')::date THEN RAISE EXCEPTION 'ADMonitoring: bieżącego miesiąca nie można usunąć'; END IF;
    IF to_regclass('public.' || t) IS NULL THEN RETURN 0; END IF;
    EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', t);
    EXECUTE format('SELECT count(*) FROM public.%I', t) INTO n; EXECUTE format('DROP TABLE public.%I', t);
    DELETE FROM event_hourly WHERE hour >= m::timestamp AT TIME ZONE 'UTC' AND hour < (m + interval '1 month') AT TIME ZONE 'UTC';
    PERFORM admon_log('purge', format('%s (baza główna): usunięto %s eventów; powód: %s', to_char(m, 'YYYY-MM'), n, r));
    RETURN n;
END $$;

-- przeniesienie miesiąca do archiwum: tylko taki, któremu według polityki minął termin; inne miesiące są poza zasięgiem usługi
CREATE FUNCTION admon_archive_due(p_month date) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE a integer := (SELECT archive_after_months FROM retention_policy); m date := date_trunc('month', p_month)::date;
BEGIN
    IF a IS NULL OR m + make_interval(months => a + 1) > now() AT TIME ZONE 'UTC' THEN RAISE EXCEPTION 'ADMonitoring: miesiąc % nie podlega jeszcze archiwizacji', to_char(m, 'YYYY-MM'); END IF;
    RETURN 'events_' || to_char(m, 'YYYYMM');
END $$;
CREATE FUNCTION admon_archive_begin(p_month date) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE t text := admon_archive_due(p_month); n bigint;
BEGIN
    -- do końca transakcji nikt nie dopisze do tego miesiąca; spóźniony event poczeka i trafi do nowej partycji
    EXECUTE format('LOCK TABLE public.%I IN SHARE ROW EXCLUSIVE MODE', t); EXECUTE format('SELECT count(*) FROM public.%I', t) INTO n; RETURN n;
END $$;
CREATE FUNCTION admon_archive_finish(p_month date, p_count bigint) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE m date := date_trunc('month', p_month)::date; t text := admon_archive_due(p_month); n bigint;
BEGIN
    EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', t); EXECUTE format('SELECT count(*) FROM public.%I', t) INTO n;
    IF n <> p_count THEN RAISE EXCEPTION 'ADMonitoring: w bazie jest % eventów, a przeniesiono %', n, p_count; END IF;
    EXECUTE format('DROP TABLE public.%I', t);
    DELETE FROM event_hourly WHERE hour >= m::timestamp AT TIME ZONE 'UTC' AND hour < (m + interval '1 month') AT TIME ZONE 'UTC';
    IF n > 0 THEN PERFORM admon_log('archive', format('%s: %s eventów przeniesionych do archiwum', to_char(m, 'YYYY-MM'), n)); END IF;
END $$;

REVOKE ALL ON FUNCTION admon_log(text, text), admon_set_policy(integer, integer, text), admon_purge_note(text), admon_purge_month(date, text), admon_archive_due(date), admon_archive_begin(date), admon_archive_finish(date, bigint) FROM PUBLIC;
REVOKE ALL ON maintenance_log FROM admon_purge;
DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO admon_purge, admon_maintenance', current_database()); END $$;
GRANT USAGE ON SCHEMA public TO admon_purge, admon_maintenance;
GRANT SELECT ON schema_version TO admon_maintenance;
GRANT EXECUTE ON FUNCTION admon_purge_months(), admon_purge_month(date, text), admon_set_policy(integer, integer, text), admon_purge_note(text) TO admon_purge;
GRANT EXECUTE ON FUNCTION admon_ensure_partition(date), admon_archive_begin(date), admon_archive_finish(date, bigint) TO admon_maintenance;
GRANT SELECT ON retention_policy TO admon_purge, admon_maintenance;
GRANT SELECT ON events TO admon_maintenance;
