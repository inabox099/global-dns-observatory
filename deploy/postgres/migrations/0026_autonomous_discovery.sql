-- Autonomous discovery: response-apex candidates are admitted without review, inventoried in the
-- core observatory (via a discovery_rule source and the "Discovered zones" group) and in Explorer,
-- and re-traced daily. Producer queue caps and lookup-derived zone caps are removed.

CREATE TABLE gdo_explorer.discovered_zone (
    zone text PRIMARY KEY CHECK (zone ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+$' AND length(zone) <= 254),
    admitted_at timestamptz NOT NULL DEFAULT now(),
    scheduled_at timestamptz
);
CREATE INDEX discovered_zone_due_idx ON gdo_explorer.discovered_zone (scheduled_at NULLS FIRST, admitted_at);

INSERT INTO gdo_admin.zone_group (id, name, defaults)
VALUES ('6f1e0c2a-4d0b-4d7e-9a8e-6a9d1f0c0d15', 'Discovered zones', '{"dns_trace": 1440}')
ON CONFLICT (name) DO NOTHING;

INSERT INTO observatory.inventory_source (source_id, kind, reference)
VALUES ('0b8f6a1e-2f63-4c3e-8f0e-5c7a3d9e4b21', 'discovery_rule', 'discovery:response_apex')
ON CONFLICT (reference) DO NOTHING;

-- Daily Explorer re-trace of discovered zones. The window keeps the job table short; every zone
-- is still scheduled once per period as earlier jobs finish.
CREATE FUNCTION gdo_explorer.schedule_discovered(due interval, max_jobs integer)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gdo_explorer AS $$
DECLARE
    backlog integer;
    added integer;
BEGIN
    IF due < interval '1 hour' OR max_jobs < 0 THEN
        RAISE EXCEPTION 'Invalid discovered schedule';
    END IF;
    PERFORM pg_advisory_xact_lock(830014);
    SELECT count(*) INTO backlog FROM job WHERE requester='discovery-auto' AND state IN ('queued','running');
    WITH due_zones AS (
        SELECT d.zone FROM discovered_zone d
        WHERE d.scheduled_at IS NULL OR d.scheduled_at <= now()-due
        ORDER BY d.scheduled_at NULLS FIRST, d.admitted_at, d.zone
        LIMIT greatest(0, max_jobs-backlog)
        FOR UPDATE SKIP LOCKED
    ), marked AS (
        UPDATE discovered_zone d SET scheduled_at=now() FROM due_zones z WHERE d.zone=z.zone RETURNING d.zone
    )
    -- A zone already queued or traced by someone else within the period counts as scheduled.
    INSERT INTO job(kind,name,requester,priority)
    SELECT 'zone',m.zone,'discovery-auto',-2 FROM marked m
    WHERE NOT EXISTS (SELECT FROM job j WHERE j.kind='zone' AND j.name=m.zone AND (
              j.state IN ('queued','running')
              OR (j.state IN ('complete','partial') AND j.updated_at > now()-due)))
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS added = ROW_COUNT;
    RETURN added;
END $$;
REVOKE ALL ON FUNCTION gdo_explorer.schedule_discovered(interval,integer) FROM PUBLIC;

-- Managed zones keep their own window so discovery and lookup work cannot starve them.
CREATE OR REPLACE FUNCTION gdo_explorer.schedule_managed(due interval, max_jobs integer)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gdo_explorer AS $$
DECLARE
    backlog integer;
    added integer;
BEGIN
    IF due < interval '1 hour' OR max_jobs < 0 THEN
        RAISE EXCEPTION 'Invalid managed schedule';
    END IF;
    PERFORM pg_advisory_xact_lock(830014);
    SELECT count(*) INTO backlog FROM job WHERE requester='managed-schedule' AND state IN ('queued','running');
    WITH zones AS (
        SELECT DISTINCT zone FROM managed_zone
    ), due_zones AS (
        SELECT z.zone, (SELECT max(j.updated_at) FROM job j WHERE j.kind='zone' AND j.name=z.zone
                        AND j.state IN ('complete','partial')) AS last_run
        FROM zones z
        WHERE NOT EXISTS (SELECT FROM job j WHERE j.kind='zone' AND j.name=z.zone AND (
                  j.state IN ('queued','running')
                  OR (j.state IN ('complete','partial') AND j.updated_at > now()-due)
                  -- Back off from zones whose discovery keeps failing.
                  OR (j.state='failed' AND j.updated_at > now()-interval '1 hour')))
        ORDER BY last_run NULLS FIRST, z.zone
        LIMIT greatest(0, least(max_jobs, 64-backlog))
    )
    INSERT INTO job(kind,name,requester,priority) SELECT 'zone',zone,'managed-schedule',-1 FROM due_zones;
    GET DIAGNOSTICS added = ROW_COUNT;
    RETURN added;
END $$;

-- Every name a completed lookup resolved (any type, any server mode) gets a zone trace; the trace
-- either confirms the name as an apex or yields the enclosing apex through response discovery.
CREATE OR REPLACE FUNCTION gdo_explorer.enqueue_lookup_zones(lookup_id uuid)
RETURNS text[]
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gdo_explorer AS $$
DECLARE
    queued text[];
BEGIN
    IF NOT EXISTS (SELECT FROM job WHERE id=lookup_id AND kind='lookup'
                   AND state='complete' AND NOT cancel_requested) THEN
        RETURN ARRAY[]::text[];
    END IF;
    PERFORM pg_advisory_xact_lock(830014);
    WITH eligible AS (
        SELECT DISTINCT q.name
        FROM lookup_query q
        WHERE q.job_id=lookup_id AND q.step='query' AND q.qclass='IN'
          AND q.error IS NULL AND q.rcode='NOERROR'
          AND q.name ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+$'
          AND NOT EXISTS (
              SELECT FROM job j WHERE j.kind='zone' AND j.name=q.name
                AND (j.state IN ('queued','running')
                     OR (j.state IN ('complete','partial','failed') AND j.updated_at > now()-interval '1 day'))
          )
    ), inserted AS (
        INSERT INTO job(kind,name,requester,priority)
        SELECT 'zone',name,'lookup-auto',-1 FROM eligible
        ON CONFLICT DO NOTHING
        RETURNING name
    )
    SELECT coalesce(array_agg(name ORDER BY name),ARRAY[]::text[]) INTO queued FROM inserted;
    RETURN queued;
END $$;

-- Explorer observations are no longer capped by queue depth.
CREATE OR REPLACE FUNCTION gdo_explorer.enqueue_discovery(observations jsonb)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    added integer;
BEGIN
    IF jsonb_typeof(observations) <> 'array' OR jsonb_array_length(observations) > 500 THEN
        RAISE EXCEPTION 'Invalid discovery observations';
    END IF;
    IF EXISTS (
        SELECT FROM jsonb_array_elements(observations) o
        WHERE jsonb_typeof(o) <> 'object'
           OR NOT (o->>'source_key' ~ '^explorer:[0-9a-f-]{36}:[0-9a-z:-]{1,120}$')
           OR o->>'source_mode' NOT IN ('explorer_trace', 'explorer_user')
           OR jsonb_typeof(o->'observation') <> 'object'
           OR octet_length((o->'observation')::text) > 8192
    ) THEN
        RAISE EXCEPTION 'Invalid discovery observation';
    END IF;
    INSERT INTO observatory.response_observation (source_key, source_mode, observed_at, observation)
    SELECT o->>'source_key', o->>'source_mode', least(coalesce((o->>'observed_at')::timestamptz, now()), now()),
           o->'observation'
    FROM jsonb_array_elements(observations) AS t(o)
    ON CONFLICT (source_key) DO NOTHING;
    GET DIAGNOSTICS added = ROW_COUNT;
    RETURN added;
END $$;

ALTER TABLE observatory.response_observation DROP CONSTRAINT response_observation_outcome_check;
ALTER TABLE observatory.response_observation ADD CONSTRAINT response_observation_outcome_check
    CHECK (outcome IN ('added', 'admitted', 'known', 'duplicate', 'no_claim', 'rejected', 'malformed', 'failed'));

DROP TABLE observatory.response_discovery_budget;

-- Attempts are no longer capped per day; the view keeps reporting usage.
CREATE OR REPLACE VIEW observatory.attempt_budget_daily AS
SELECT date_trunc('day', reserved_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS day,
       sum(allowance)::bigint AS charged, NULL::integer AS daily_limit
FROM observatory.probe_execution
WHERE reserved_at >= now() - interval '30 days'
GROUP BY 1;
