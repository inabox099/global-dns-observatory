-- Explorer accounts, organizations and managed zones. Health scores are cached per run for the
-- managed-zone table; nameserver-group conformance is derived at read time from the cached facts.
CREATE TABLE gdo_explorer.app_user (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email text NOT NULL UNIQUE CHECK (email = lower(email) AND length(email) BETWEEN 3 AND 254),
    password_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz
);

CREATE TABLE gdo_explorer.user_session (
    token_hash bytea PRIMARY KEY CHECK (length(token_hash) = 32),
    user_id uuid NOT NULL REFERENCES gdo_explorer.app_user ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);
CREATE INDEX explorer_session_user ON gdo_explorer.user_session(user_id);
CREATE INDEX explorer_session_expiry ON gdo_explorer.user_session(expires_at);

CREATE TABLE gdo_explorer.organization (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    created_by uuid REFERENCES gdo_explorer.app_user ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE gdo_explorer.membership (
    org_id uuid NOT NULL REFERENCES gdo_explorer.organization ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES gdo_explorer.app_user ON DELETE CASCADE,
    role text NOT NULL CHECK (role IN ('owner','member')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX explorer_membership_user ON gdo_explorer.membership(user_id);

CREATE TABLE gdo_explorer.invitation (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    org_id uuid NOT NULL REFERENCES gdo_explorer.organization ON DELETE CASCADE,
    role text NOT NULL CHECK (role IN ('owner','member')),
    created_by uuid REFERENCES gdo_explorer.app_user ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    used_by uuid REFERENCES gdo_explorer.app_user ON DELETE SET NULL
);
CREATE INDEX explorer_invitation_org ON gdo_explorer.invitation(org_id);

CREATE TABLE gdo_explorer.ns_group (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES gdo_explorer.organization ON DELETE CASCADE,
    name text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    expect_ds boolean,
    soa_mname text,
    soa_rname text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name),
    UNIQUE (org_id, id)
);

CREATE TABLE gdo_explorer.ns_group_server (
    group_id uuid NOT NULL REFERENCES gdo_explorer.ns_group ON DELETE CASCADE,
    host text NOT NULL,
    -- Empty means "no address expectation" for this host.
    addresses text[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (group_id, host)
);

CREATE TABLE gdo_explorer.managed_zone (
    org_id uuid NOT NULL REFERENCES gdo_explorer.organization ON DELETE CASCADE,
    zone text NOT NULL CHECK (length(zone) <= 255 AND zone ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+$'),
    tags text[] NOT NULL DEFAULT '{}',
    notes text NOT NULL DEFAULT '' CHECK (length(notes) <= 2000),
    ns_group_id uuid,
    added_by uuid REFERENCES gdo_explorer.app_user ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, zone),
    -- A zone can only reference a group of its own organization.
    FOREIGN KEY (org_id, ns_group_id) REFERENCES gdo_explorer.ns_group(org_id, id) ON DELETE SET NULL (ns_group_id)
);
CREATE INDEX explorer_managed_zone ON gdo_explorer.managed_zone(zone);

CREATE TABLE gdo_explorer.zone_import (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id uuid NOT NULL REFERENCES gdo_explorer.organization ON DELETE CASCADE,
    user_id uuid REFERENCES gdo_explorer.app_user ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL DEFAULT now() + interval '1 hour',
    rows jsonb NOT NULL,
    applied_at timestamptz,
    outcome jsonb
);

CREATE TABLE gdo_explorer.run_health (
    run_id uuid PRIMARY KEY,
    zone text NOT NULL,
    observed_at timestamptz NOT NULL,
    state text NOT NULL,
    scorer_version integer NOT NULL,
    score integer,
    grade text NOT NULL,
    level text NOT NULL,
    summary jsonb NOT NULL,
    facts jsonb NOT NULL,
    computed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX explorer_run_health_zone ON gdo_explorer.run_health(zone, observed_at DESC);

ALTER TABLE gdo_explorer.job ADD COLUMN priority smallint NOT NULL DEFAULT 0;
CREATE INDEX explorer_job_claim ON gdo_explorer.job(priority DESC, created_at) WHERE state = 'queued';
CREATE INDEX explorer_job_name ON gdo_explorer.job(kind, name, updated_at DESC);

-- Scheduled rediscovery never counts against, or waits behind, the public queue cap.
CREATE OR REPLACE FUNCTION gdo_explorer.submit(k text,n text,client_key text)
RETURNS TABLE(job_id uuid,retry_after integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gdo_explorer AS $$
DECLARE
    existing uuid;
    checked_at timestamptz;
    sixth_latest timestamptz;
BEGIN
    IF k NOT IN ('zone','nameserver','rdap') OR length(n)>255 OR length(client_key)<>64
       OR (k='rdap' AND n='.')
       OR (n<>'.' AND n !~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+$') THEN
        RAISE EXCEPTION 'Invalid public discovery request';
    END IF;
    PERFORM pg_advisory_xact_lock(830014);
    SELECT id INTO existing FROM job WHERE kind=k AND name=n AND state IN ('queued','running');
    IF existing IS NOT NULL THEN
        -- An interactive request for a zone already waiting in the background queue jumps ahead.
        UPDATE job SET priority=0 WHERE id=existing AND priority<0;
        RETURN QUERY SELECT existing,0; RETURN;
    END IF;
    checked_at := clock_timestamp();
    SELECT created_at INTO sixth_latest FROM job
    WHERE requester=client_key AND created_at>checked_at-interval '1 minute'
    ORDER BY created_at DESC,id DESC OFFSET 5 LIMIT 1;
    IF sixth_latest IS NOT NULL THEN
        RETURN QUERY SELECT NULL::uuid,
            greatest(1,ceil(extract(epoch FROM sixth_latest+interval '1 minute'-checked_at))::integer);
        RETURN;
    END IF;
    IF (SELECT count(*) FROM job WHERE state IN ('queued','running') AND priority>=0)>=32 THEN
        RETURN QUERY SELECT NULL::uuid,60; RETURN;
    END IF;
    INSERT INTO job(kind,name,requester,created_at) VALUES(k,n,client_key,checked_at) RETURNING id INTO existing;
    RETURN QUERY SELECT existing,0;
END $$;

CREATE FUNCTION gdo_explorer.schedule_managed(due interval, max_jobs integer)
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
    SELECT count(*) INTO backlog FROM job WHERE priority<0 AND state IN ('queued','running');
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
REVOKE ALL ON FUNCTION gdo_explorer.schedule_managed(interval,integer) FROM PUBLIC;
