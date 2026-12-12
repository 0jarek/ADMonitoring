-- Baza archiwum: te same kolumny, pisze tylko usługa utrzymania, panel czyta
CREATE TABLE events (
    time timestamptz NOT NULL, computer text NOT NULL, channel text NOT NULL, record_id bigint NOT NULL, id bigint NOT NULL, domain text NOT NULL, event_id integer NOT NULL, provider text,
    category text NOT NULL, action text NOT NULL, success boolean NOT NULL, actor_sid text, actor_sid_source text, actor_name text, actor_domain text, actor_logon_id text, target_sid text, target_name text,
    target_domain text, member_sid text, member_name text, object_dn text, object_class text, object_guid text, attribute text, attribute_value text, value_change text, correlation_id text,
    source_ip text, source_host text, logon_type integer, status text, data jsonb NOT NULL, xml text NOT NULL, received_at timestamptz NOT NULL,
    PRIMARY KEY (time, computer, channel, record_id)
) PARTITION BY RANGE (time);
CREATE INDEX ON events (id);
CREATE INDEX ON events (domain, time DESC);
CREATE INDEX ON events (category, action, time DESC);
CREATE INDEX ON events (actor_sid, time DESC);
CREATE INDEX ON events (target_sid, time DESC);
CREATE INDEX ON events (lower(actor_name), time DESC);
CREATE INDEX ON events (lower(target_name), time DESC);
CREATE INDEX ON events (object_guid, time DESC) WHERE object_guid IS NOT NULL;
CREATE INDEX ON events (correlation_id) WHERE correlation_id IS NOT NULL;
CREATE FUNCTION admon_forbid() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'ADMonitoring: % na % jest zabronione', TG_OP, TG_TABLE_NAME; END $$;
CREATE TRIGGER events_immutable BEFORE UPDATE OR DELETE ON events FOR EACH ROW EXECUTE FUNCTION admon_forbid();
GRANT USAGE ON SCHEMA public TO admon_panel;
GRANT SELECT ON events, schema_version TO admon_panel;
