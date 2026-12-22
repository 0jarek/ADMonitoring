-- 5: poprawki po audycie 1.5.0
-- DN w AD miewa ponad 4000 znaków, a klucz B-tree mieści ok. 2700 bajtów: jeden taki obiekt zatrzymywał synchronizację całej domeny.
-- Indeksy skrótowe nie mają limitu długości. Bez domeny w kluczu, bo członek grupy może być z innej domeny (DN i tak ją zawiera).
ALTER TABLE directory_members DROP CONSTRAINT directory_members_pkey;
CREATE UNIQUE INDEX directory_members_key ON directory_members (group_guid, md5(member_dn));
DROP INDEX directory_objects_domain_lower_idx;
DROP INDEX directory_members_domain_lower_idx;
CREATE INDEX ON directory_members (domain);
CREATE INDEX ON directory_objects USING hash (lower(dn));
CREATE INDEX ON directory_members USING hash (lower(member_dn));
-- członkowie z innych lasów: CN=<SID>,CN=ForeignSecurityPrincipals,...
CREATE INDEX directory_members_foreign ON directory_members (group_guid) WHERE member_dn LIKE 'CN=S-1-%';
CREATE INDEX ON directory_objects (primary_group_sid) WHERE primary_group_sid IS NOT NULL;

-- zgodę można cofnąć, dopóki wniosek czeka na wykonanie
CREATE OR REPLACE FUNCTION admon_decide(p_id text, p_approve boolean, p_sid text, p_name text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE r maintenance_requests;
BEGIN
    SELECT * INTO r FROM maintenance_requests WHERE id = p_id FOR UPDATE;
    IF FOUND AND r.status = 'approved' AND NOT p_approve THEN
        UPDATE maintenance_requests SET status = 'rejected', result = 'cofnięto przed wykonaniem; zatwierdził ' || coalesce(r.decided_by, '-'), decided_by_sid = p_sid, decided_by = p_name, decided_at = now(), finished_at = now() WHERE id = p_id;
        RETURN;
    END IF;
    IF NOT FOUND OR r.status <> 'pending' OR r.expires_at < now() THEN RAISE EXCEPTION 'ADMonitoring: wniosek nie czeka na decyzję'; END IF;
    IF p_approve AND r.requested_by_sid = p_sid THEN RAISE EXCEPTION 'ADMonitoring: wniosek musi zatwierdzić inny administrator'; END IF;
    UPDATE maintenance_requests SET status = CASE WHEN p_approve THEN 'approved' ELSE 'rejected' END, decided_by_sid = p_sid, decided_by = p_name, decided_at = now() WHERE id = p_id;
END $$;
