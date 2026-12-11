BEGIN;

CREATE TABLE observatory.tld_list_version (
    version_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_url text NOT NULL CHECK (source_url LIKE 'https://%'),
    iana_version bigint NOT NULL UNIQUE CHECK (iana_version > 0),
    iana_updated_at timestamptz NOT NULL,
    sha256 char(64) NOT NULL UNIQUE CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    entry_count integer NOT NULL CHECK (entry_count > 0),
    fetched_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE observatory.tld_list_entry (
    version_id bigint NOT NULL REFERENCES observatory.tld_list_version,
    ordinal integer NOT NULL CHECK (ordinal > 0),
    tld text NOT NULL CHECK (tld ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    PRIMARY KEY (version_id, tld),
    UNIQUE (version_id, ordinal)
);

CREATE TABLE observatory.sweep (
    sweep_id uuid PRIMARY KEY,
    list_version_id bigint NOT NULL REFERENCES observatory.tld_list_version,
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'paused', 'cancelled', 'complete')),
    trace_allowance integer NOT NULL DEFAULT 64 CHECK (trace_allowance BETWEEN 8 AND 128),
    window_size integer NOT NULL DEFAULT 4 CHECK (window_size BETWEEN 1 AND 16),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    ended_at timestamptz,
    CHECK ((state IN ('cancelled', 'complete')) = (ended_at IS NOT NULL))
);
CREATE UNIQUE INDEX sweep_single_live_idx ON observatory.sweep ((true)) WHERE state IN ('active', 'paused');

CREATE TABLE observatory.sweep_item (
    sweep_id uuid NOT NULL REFERENCES observatory.sweep,
    ordinal integer NOT NULL CHECK (ordinal > 0),
    tld text NOT NULL,
    zone text NOT NULL,
    probe_type text NOT NULL CHECK (probe_type IN ('dns_trace', 'rdap_enrich')),
    task_id uuid UNIQUE REFERENCES observatory.probe_task,
    PRIMARY KEY (sweep_id, zone, probe_type),
    UNIQUE (sweep_id, ordinal)
);
CREATE INDEX sweep_item_pending_idx ON observatory.sweep_item (sweep_id, ordinal) WHERE task_id IS NULL;

COMMIT;
