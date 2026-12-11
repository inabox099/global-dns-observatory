BEGIN;

ALTER TABLE observatory.source_revision DROP CONSTRAINT source_revision_source_id_digest_key;
CREATE INDEX source_revision_digest_idx ON observatory.source_revision(source_id, digest);
ALTER TABLE observatory.source_revision ADD UNIQUE (source_id, revision_id);
ALTER TABLE observatory.manual_entry ADD FOREIGN KEY (source_id, added_revision_id)
    REFERENCES observatory.source_revision(source_id, revision_id);
ALTER TABLE observatory.manual_entry ADD FOREIGN KEY (source_id, withdrawn_revision_id)
    REFERENCES observatory.source_revision(source_id, revision_id);
ALTER TABLE observatory.discovery_evidence DROP CONSTRAINT discovery_evidence_result_id_key;
ALTER TABLE observatory.zone ADD COLUMN inventory_role text NOT NULL DEFAULT 'manual'
    CHECK (inventory_role IN ('manual', 'dependency'));
UPDATE observatory.discovery_rule SET enabled = false;
UPDATE observatory.discovery_policy SET paused = true;

CREATE TABLE observatory.source_head (
    source_id uuid PRIMARY KEY REFERENCES observatory.inventory_source,
    revision_id uuid NOT NULL REFERENCES observatory.source_revision,
    digest text NOT NULL
);
CREATE TABLE observatory.worker_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    startup_id uuid NOT NULL,
    heartbeat_at timestamptz NOT NULL
);
CREATE TABLE observatory.probe_task (
    task_id uuid PRIMARY KEY,
    request_key text NOT NULL UNIQUE,
    target text NOT NULL,
    state text NOT NULL DEFAULT 'queued',
    execution_id uuid,
    dispatch_count integer NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    result jsonb,
    error text
);
CREATE TABLE observatory.probe_execution (
    execution_id uuid PRIMARY KEY,
    task_id uuid NOT NULL REFERENCES observatory.probe_task,
    worker_startup uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    reserved_at timestamptz NOT NULL DEFAULT now(),
    allowance integer NOT NULL CHECK (allowance BETWEEN 1 AND 128),
    state text NOT NULL DEFAULT 'dispatched'
);
CREATE TABLE observatory.dispatch_outbox (
    execution_id uuid PRIMARY KEY REFERENCES observatory.probe_execution,
    payload jsonb NOT NULL,
    sent_at timestamptz
);
CREATE TABLE observatory.received_event (
    event_id uuid PRIMARY KEY,
    execution_id uuid NOT NULL REFERENCES observatory.probe_execution,
    digest text NOT NULL,
    kind text NOT NULL,
    payload jsonb NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE observatory.event_quarantine (
    quarantine_id bigserial PRIMARY KEY,
    received_at timestamptz NOT NULL DEFAULT now(),
    reason text NOT NULL,
    payload bytea NOT NULL
);
CREATE TABLE observatory.history_outbox (
    event_id uuid PRIMARY KEY REFERENCES observatory.received_event,
    delivered_at timestamptz,
    attempts integer NOT NULL DEFAULT 0,
    last_error text
);
CREATE TABLE observatory.evidence_scope (
    target text NOT NULL,
    scope_key text NOT NULL,
    latest_complete timestamptz,
    PRIMARY KEY (target, scope_key)
);
CREATE TABLE observatory.current_record (
    target text NOT NULL,
    scope_key text NOT NULL,
    owner text NOT NULL,
    rrtype text NOT NULL,
    value text NOT NULL,
    observed_at timestamptz NOT NULL,
    task_id uuid NOT NULL REFERENCES observatory.probe_task,
    execution_id uuid NOT NULL REFERENCES observatory.probe_execution,
    result_id uuid NOT NULL,
    payload jsonb NOT NULL,
    PRIMARY KEY (target, scope_key, owner, rrtype, value),
    FOREIGN KEY (target, scope_key) REFERENCES observatory.evidence_scope
);
CREATE VIEW observatory.ns_glue_current AS
SELECT target, task_id::text AS run_id, execution_id::text AS execution_id,
       result_id::text AS result_id, owner, rrtype, value, observed_at,
       payload->>'zone' AS zone, payload->>'parent_zone' AS parent_zone,
       payload->>'role' AS role, payload->>'endpoint' AS endpoint,
       (payload->>'ttl')::bigint AS ttl, payload->>'measurement_id' AS measurement_id
FROM observatory.current_record;
CREATE VIEW observatory.run_status AS
SELECT t.task_id::text AS run_id, t.target, t.state, t.created_at, t.updated_at,
       t.error, t.result->>'reason' AS reason, t.result->>'completeness' AS completeness,
       t.result->>'attempt_count' AS attempt_count,
       (SELECT count(*) FROM observatory.received_event e
        JOIN observatory.history_outbox h USING (event_id)
        JOIN observatory.probe_execution x USING (execution_id)
        WHERE x.task_id=t.task_id AND h.delivered_at IS NULL) AS history_pending
FROM observatory.probe_task t;
GRANT SELECT ON observatory.ns_glue_current, observatory.run_status TO grafana_ro;
REVOKE SELECT ON observatory.source_head, observatory.worker_state, observatory.probe_task,
    observatory.probe_execution, observatory.dispatch_outbox, observatory.received_event,
    observatory.event_quarantine, observatory.history_outbox FROM grafana_ro;

COMMIT;
