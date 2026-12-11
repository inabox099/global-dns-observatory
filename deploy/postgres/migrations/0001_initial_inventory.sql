BEGIN;

CREATE SCHEMA IF NOT EXISTS observatory AUTHORIZATION observatory;
REVOKE CREATE ON SCHEMA observatory FROM PUBLIC;

CREATE TABLE observatory.region (
    region_id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE,
    description text
);

CREATE TABLE observatory.probe_site (
    site_id uuid PRIMARY KEY,
    region_id uuid NOT NULL REFERENCES observatory.region(region_id),
    name text NOT NULL UNIQUE,
    country_code char(2),
    latitude double precision CHECK (latitude BETWEEN -90 AND 90),
    longitude double precision CHECK (longitude BETWEEN -180 AND 180),
    asn integer CHECK (asn IS NULL OR asn > 0),
    ip_versions jsonb NOT NULL DEFAULT '["v4", "v6"]'::jsonb
        CHECK (jsonb_typeof(ip_versions) = 'array'),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'maintenance', 'retired'))
);

INSERT INTO observatory.region (region_id, name, description)
VALUES ('00000000-0000-0000-0000-000000000001', 'local', 'Single-instance MVP region')
ON CONFLICT (name) DO NOTHING;

INSERT INTO observatory.probe_site (site_id, region_id, name)
SELECT '00000000-0000-0000-0000-000000000002', region_id, 'local'
FROM observatory.region
WHERE name = 'local'
ON CONFLICT (name) DO NOTHING;

CREATE TABLE observatory.inventory_source (
    source_id uuid PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('manual', 'discovery_rule', 'dataset', 'operator')),
    reference text NOT NULL UNIQUE,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE observatory.source_revision (
    revision_id uuid PRIMARY KEY,
    source_id uuid NOT NULL REFERENCES observatory.inventory_source(source_id),
    digest char(64) NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    vcs_revision text,
    actor text NOT NULL,
    license_terms text,
    normalized_entries jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(normalized_entries) = 'array'),
    applied_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (source_id, digest)
);

CREATE TABLE observatory.dns_name (
    name_id uuid PRIMARY KEY,
    canonical_name text NOT NULL UNIQUE
        CHECK (
            canonical_name = lower(canonical_name)
            AND right(canonical_name, 1) = '.'
            AND octet_length(canonical_name) <= 255
            AND canonical_name !~ '[[:space:]]'
        ),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE observatory.zone (
    zone_id uuid PRIMARY KEY,
    name_id uuid NOT NULL UNIQUE REFERENCES observatory.dns_name(name_id),
    parent_zone_id uuid REFERENCES observatory.zone(zone_id),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'lame', 'retired')),
    tracking_state text NOT NULL DEFAULT 'tracked'
        CHECK (tracking_state IN ('tracked', 'unsupported')),
    unsupported_since timestamptz,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    CHECK (parent_zone_id IS NULL OR parent_zone_id <> zone_id),
    CHECK (
        (tracking_state = 'tracked' AND unsupported_since IS NULL)
        OR (tracking_state = 'unsupported' AND unsupported_since IS NOT NULL)
    )
);

CREATE TABLE observatory.zone_candidate (
    candidate_id uuid PRIMARY KEY,
    name_id uuid NOT NULL UNIQUE REFERENCES observatory.dns_name(name_id),
    state text NOT NULL DEFAULT 'proposed'
        CHECK (state IN ('proposed', 'pending_review', 'admitted', 'deferred', 'rejected', 'verifying', 'decided')),
    outcome text CHECK (outcome IN ('zone', 'not_a_zone_cut', 'nonexistent', 'undetermined')),
    enclosing_zone_id uuid REFERENCES observatory.zone(zone_id),
    zone_id uuid REFERENCES observatory.zone(zone_id),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz,
    outstanding_task_id uuid,
    outcome_result_id uuid,
    outcome_evidence_time timestamptz,
    last_attempt_result_id uuid,
    last_attempt_status text NOT NULL DEFAULT 'not_run'
        CHECK (last_attempt_status IN ('conclusive', 'inconclusive', 'not_run')),
    retry_cycle_started_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX zone_candidate_queue_idx
    ON observatory.zone_candidate (state, next_attempt_at, created_at);

CREATE TABLE observatory.manual_entry (
    source_id uuid NOT NULL REFERENCES observatory.inventory_source(source_id),
    name_id uuid NOT NULL REFERENCES observatory.dns_name(name_id),
    expected_ns jsonb CHECK (expected_ns IS NULL OR jsonb_typeof(expected_ns) = 'array'),
    refresh_profile text NOT NULL DEFAULT 'zone-default',
    tags jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(tags) = 'array'),
    discovery_overrides jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(discovery_overrides) = 'object'),
    added_revision_id uuid NOT NULL REFERENCES observatory.source_revision(revision_id),
    withdrawn_revision_id uuid REFERENCES observatory.source_revision(revision_id),
    PRIMARY KEY (source_id, name_id)
);

CREATE TABLE observatory.nameserver_host (
    ns_host_id uuid PRIMARY KEY,
    name_id uuid NOT NULL UNIQUE REFERENCES observatory.dns_name(name_id),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE observatory.dns_server (
    server_id uuid PRIMARY KEY,
    address inet NOT NULL UNIQUE,
    role text NOT NULL DEFAULT 'unknown'
        CHECK (role IN ('authoritative', 'recursive', 'forwarder', 'unknown')),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE observatory.zone_delegation (
    zone_id uuid NOT NULL REFERENCES observatory.zone(zone_id),
    ns_host_id uuid NOT NULL REFERENCES observatory.nameserver_host(ns_host_id),
    origin text NOT NULL CHECK (origin IN ('parent', 'child')),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (zone_id, ns_host_id, origin)
);

CREATE TABLE observatory.discovery_evidence (
    evidence_id uuid PRIMARY KEY,
    source_id uuid NOT NULL REFERENCES observatory.inventory_source(source_id),
    subject_name_id uuid NOT NULL REFERENCES observatory.dns_name(name_id),
    result_id uuid NOT NULL UNIQUE,
    observed_at timestamptz NOT NULL,
    scope jsonb NOT NULL,
    completeness text NOT NULL CHECK (completeness IN ('complete', 'partial', 'not_run')),
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX discovery_evidence_subject_time_idx
    ON observatory.discovery_evidence (subject_name_id, observed_at DESC);

CREATE TABLE observatory.zone_delegation_evidence (
    evidence_id uuid NOT NULL REFERENCES observatory.discovery_evidence(evidence_id),
    zone_id uuid NOT NULL,
    ns_host_id uuid NOT NULL,
    origin text NOT NULL CHECK (origin IN ('parent', 'child')),
    observed_ttl integer CHECK (observed_ttl IS NULL OR observed_ttl >= 0),
    PRIMARY KEY (evidence_id, zone_id, ns_host_id, origin),
    FOREIGN KEY (zone_id, ns_host_id, origin)
        REFERENCES observatory.zone_delegation(zone_id, ns_host_id, origin)
);

CREATE TABLE observatory.ns_host_address_evidence (
    evidence_id uuid NOT NULL REFERENCES observatory.discovery_evidence(evidence_id),
    ns_host_id uuid NOT NULL REFERENCES observatory.nameserver_host(ns_host_id),
    server_id uuid NOT NULL REFERENCES observatory.dns_server(server_id),
    address_kind text NOT NULL CHECK (address_kind IN ('glue', 'resolved')),
    supplying_parent_zone_id uuid REFERENCES observatory.zone(zone_id),
    delegated_zone_id uuid REFERENCES observatory.zone(zone_id),
    observed_ttl integer CHECK (observed_ttl IS NULL OR observed_ttl >= 0),
    PRIMARY KEY (evidence_id, ns_host_id, server_id, address_kind),
    CHECK (
        (address_kind = 'glue' AND supplying_parent_zone_id IS NOT NULL AND delegated_zone_id IS NOT NULL)
        OR address_kind = 'resolved'
    )
);

CREATE TABLE observatory.discovery_rule (
    rule_id text NOT NULL,
    rule_version integer NOT NULL CHECK (rule_version > 0),
    relation_class text NOT NULL CHECK (relation_class IN ('dependency', 'reference')),
    input_evidence_kinds jsonb NOT NULL CHECK (jsonb_typeof(input_evidence_kinds) = 'array'),
    parameters jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(parameters) = 'object'),
    enabled boolean NOT NULL DEFAULT true,
    PRIMARY KEY (rule_id, rule_version)
);

CREATE TABLE observatory.candidate_derivation (
    derivation_id uuid PRIMARY KEY,
    candidate_id uuid NOT NULL REFERENCES observatory.zone_candidate(candidate_id),
    rule_id text NOT NULL,
    rule_version integer NOT NULL,
    source_candidate_id uuid NOT NULL REFERENCES observatory.zone_candidate(candidate_id),
    source_relationship_scope text NOT NULL,
    evidence_id uuid NOT NULL REFERENCES observatory.discovery_evidence(evidence_id),
    relation_class text NOT NULL CHECK (relation_class IN ('dependency', 'reference')),
    active boolean NOT NULL DEFAULT true,
    first_derived_at timestamptz NOT NULL DEFAULT now(),
    last_derived_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (rule_id, rule_version)
        REFERENCES observatory.discovery_rule(rule_id, rule_version),
    UNIQUE (rule_id, rule_version, source_candidate_id, evidence_id, candidate_id),
    CHECK (candidate_id <> source_candidate_id)
);

CREATE INDEX candidate_derivation_active_source_idx
    ON observatory.candidate_derivation (source_candidate_id, candidate_id)
    WHERE active;

CREATE TABLE observatory.discovery_policy (
    policy_version integer PRIMARY KEY CHECK (policy_version > 0),
    auto_admit_distance integer NOT NULL CHECK (auto_admit_distance >= 0),
    max_dependency_depth integer NOT NULL CHECK (max_dependency_depth >= 0),
    budgets jsonb NOT NULL CHECK (jsonb_typeof(budgets) = 'object'),
    scope_filters jsonb NOT NULL CHECK (jsonb_typeof(scope_filters) = 'object'),
    paused boolean NOT NULL DEFAULT false,
    active boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX discovery_policy_one_active_idx
    ON observatory.discovery_policy (active)
    WHERE active;

CREATE TABLE observatory.admission_decision (
    decision_id uuid PRIMARY KEY,
    candidate_id uuid NOT NULL REFERENCES observatory.zone_candidate(candidate_id),
    decision text NOT NULL CHECK (decision IN ('admit', 'review', 'reject', 'defer', 'approve')),
    actor text NOT NULL,
    reason text NOT NULL,
    policy_version integer NOT NULL REFERENCES observatory.discovery_policy(policy_version),
    eligibility_path jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(eligibility_path) = 'object'),
    decided_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX admission_decision_candidate_time_idx
    ON observatory.admission_decision (candidate_id, decided_at DESC);

CREATE TABLE observatory.discovery_work (
    work_id uuid PRIMARY KEY,
    evidence_id uuid NOT NULL REFERENCES observatory.discovery_evidence(evidence_id),
    work_kind text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    claimed_at timestamptz,
    processed_at timestamptz,
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_error text
);

CREATE INDEX discovery_work_pending_idx
    ON observatory.discovery_work (created_at)
    WHERE processed_at IS NULL;

INSERT INTO observatory.discovery_rule
    (rule_id, rule_version, relation_class, input_evidence_kinds, parameters)
VALUES
    ('delegation_path', 1, 'dependency', '["delegation"]'::jsonb, '{}'::jsonb),
    ('ns_host', 1, 'dependency', '["parent_ns", "child_ns"]'::jsonb, '{}'::jsonb),
    ('record_target', 1, 'reference', '["alias", "mx", "srv", "soa_mname", "spf", "dmarc"]'::jsonb, '{}'::jsonb);

INSERT INTO observatory.discovery_policy
    (policy_version, auto_admit_distance, max_dependency_depth, budgets, scope_filters, active)
VALUES
    (
        1,
        1,
        3,
        '{
          "max_outstanding_verifications": 100,
          "new_non_manual_admissions_per_day": 100,
          "dns_attempts_per_day": 10000,
          "max_traces_in_flight": 4,
          "attempts_per_second_global": 5,
          "attempts_per_second_per_address": 1,
          "max_in_flight_per_address": 1,
          "max_attempts_per_trace": 128,
          "max_trace_seconds": 120,
          "max_referral_hops": 32,
          "max_address_dependency_depth": 8,
          "max_attempt_retries": 1,
          "unsupported_zone_grace_days": 7
        }'::jsonb,
        '{
          "namespaces": ["localhost.", "local.", "invalid.", "test.", "example.", "onion.", "alt.", "home.arpa."],
          "private_and_reserved_reverse_zones": true,
          "operator_deny_list": [],
          "operator_allow_suffixes": null
        }'::jsonb,
        true
    );

COMMIT;
