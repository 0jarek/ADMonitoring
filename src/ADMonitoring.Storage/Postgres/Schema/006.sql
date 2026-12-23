-- 6: dane usuwa wyłącznie polecenie „purge” uruchamiane na serwerze, na roli admon_purge z własnym hasłem.
-- Panel nie składa już wniosków, a usługa utrzymania tylko archiwizuje. Stare wnioski zostają w tabeli jako historia.
UPDATE maintenance_requests SET status = 'expired', result = 'wnioski z panelu wyłączone w wersji 1.6; użyj polecenia purge', finished_at = now() WHERE status IN ('pending', 'approved');
DROP FUNCTION admon_request(text, text, text, text, text, text);
DROP FUNCTION admon_decide(text, boolean, text, text);

CREATE FUNCTION admon_purge_months() RETURNS TABLE (month date, events bigint) LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE n text;
BEGIN
    FOR n IN SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = 'public.events'::regclass ORDER BY 1 LOOP
        month := to_date(right(n, 6) || '01', 'YYYYMMDD'); EXECUTE format('SELECT count(*) FROM public.%I', n) INTO events;
        IF events > 0 THEN RETURN NEXT; END IF;
    END LOOP;
END $$;
CREATE FUNCTION admon_purge_month(p_month date) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE m date := date_trunc('month', p_month)::date; t text := 'events_' || to_char(m, 'YYYYMM'); n bigint;
BEGIN
    IF m >= date_trunc('month', now() AT TIME ZONE 'UTC')::date THEN RAISE EXCEPTION 'ADMonitoring: bieżącego miesiąca nie można usunąć'; END IF;
    IF to_regclass('public.' || t) IS NULL THEN RETURN 0; END IF;
    EXECUTE format('LOCK TABLE public.%I IN ACCESS EXCLUSIVE MODE', t);
    EXECUTE format('SELECT count(*) FROM public.%I', t) INTO n; EXECUTE format('DROP TABLE public.%I', t);
    RETURN n;
END $$;
CREATE FUNCTION admon_set_policy(p_archive integer, p_delete integer) RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS
    'UPDATE retention_policy SET archive_after_months = p_archive, delete_after_months = p_delete, updated_at = now(), request_id = NULL';
REVOKE ALL ON FUNCTION admon_purge_months(), admon_purge_month(date), admon_set_policy(integer, integer) FROM PUBLIC;
