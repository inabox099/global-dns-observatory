-- Response-apex discovery: DNS responses whose own SOA or referral evidences a zone apex are
-- queued by their producers (core ingestion, Explorer) in the transaction that stores the
-- response. The discovery worker adds unknown apexes to zone_candidate for review only.
CREATE TABLE observatory.response_observation (
    observation_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Stable per producer exchange: core:<measurement_id> or explorer:<job_id>:<exchange>.
    source_key text NOT NULL UNIQUE CHECK (source_key ~ '^(core|explorer):[0-9a-z:-]{1,200}$'),
    source_mode text NOT NULL CHECK (source_mode IN ('core', 'explorer_trace', 'explorer_user')),
    observed_at timestamptz NOT NULL,
    observation jsonb NOT NULL CHECK (jsonb_typeof(observation) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    processed_at timestamptz,
    outcome text CHECK (outcome IN ('added', 'known', 'duplicate', 'no_claim', 'rejected', 'malformed', 'failed')),
    apex text,
    last_error text,
    CHECK ((processed_at IS NULL) = (outcome IS NULL))
);

CREATE INDEX response_observation_pending_idx
    ON observatory.response_observation (next_attempt_at, observation_id)
    WHERE processed_at IS NULL;
CREATE INDEX response_observation_pending_mode_idx
    ON observatory.response_observation (source_mode)
    WHERE processed_at IS NULL;
CREATE INDEX response_observation_processed_idx
    ON observatory.response_observation (processed_at)
    WHERE processed_at IS NOT NULL;

-- Deduplicated provenance: one row per candidate, rule version, producer mode and evidence basis.
CREATE TABLE observatory.candidate_observation (
    candidate_id uuid NOT NULL REFERENCES observatory.zone_candidate(candidate_id),
    rule_version integer NOT NULL CHECK (rule_version > 0),
    source_mode text NOT NULL CHECK (source_mode IN ('core', 'explorer_trace', 'explorer_user')),
    basis text NOT NULL CHECK (basis IN ('soa_answer', 'soa_negative', 'referral')),
    first_source_key text NOT NULL,
    first_subject text NOT NULL,
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    sightings bigint NOT NULL DEFAULT 1 CHECK (sightings > 0),
    PRIMARY KEY (candidate_id, rule_version, source_mode, basis)
);

-- New candidates per UTC day; Explorer user-selected servers have their own, smaller allowance.
CREATE TABLE observatory.response_discovery_budget (
    day date NOT NULL,
    lane text NOT NULL CHECK (lane IN ('trusted', 'user')),
    used integer NOT NULL DEFAULT 0 CHECK (used >= 0),
    PRIMARY KEY (day, lane)
);

-- The Explorer worker role can only append bounded observations through this function.
CREATE FUNCTION gdo_explorer.enqueue_discovery(observations jsonb)
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    pending_all integer;
    pending_user integer;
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
    SELECT count(*) INTO pending_all FROM (
        SELECT 1 FROM observatory.response_observation
        WHERE processed_at IS NULL AND source_mode IN ('explorer_trace', 'explorer_user') LIMIT 20000) p;
    SELECT count(*) INTO pending_user FROM (
        SELECT 1 FROM observatory.response_observation
        WHERE processed_at IS NULL AND source_mode = 'explorer_user' LIMIT 5000) p;
    INSERT INTO observatory.response_observation (source_key, source_mode, observed_at, observation)
    SELECT o->>'source_key', o->>'source_mode', least(coalesce((o->>'observed_at')::timestamptz, now()), now()),
           o->'observation'
    FROM jsonb_array_elements(observations) WITH ORDINALITY AS t(o, n)
    WHERE pending_all + n <= 20000
      AND (o->>'source_mode' <> 'explorer_user' OR pending_user < 5000)
    ON CONFLICT (source_key) DO NOTHING;
    GET DIAGNOSTICS added = ROW_COUNT;
    RETURN added;
END $$;
REVOKE ALL ON FUNCTION gdo_explorer.enqueue_discovery(jsonb) FROM PUBLIC;
