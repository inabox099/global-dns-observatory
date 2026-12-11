BEGIN;

ALTER TABLE observatory.event_quarantine ADD COLUMN task_id uuid;
CREATE OR REPLACE VIEW observatory.run_status AS
SELECT t.task_id::text AS run_id, t.target, t.state, t.created_at, t.updated_at,
       t.error, t.result->>'reason' AS reason, t.result->>'completeness' AS completeness,
       t.result->>'attempt_count' AS attempt_count,
       (SELECT count(*) FROM observatory.received_event e
        JOIN observatory.history_outbox h USING (event_id)
        JOIN observatory.probe_execution x USING (execution_id)
        WHERE x.task_id=t.task_id AND h.delivered_at IS NULL) AS history_pending,
       t.execution_id::text AS execution_id, 'local'::text AS site,
       (SELECT count(*) FROM observatory.event_quarantine q WHERE q.task_id=t.task_id) AS quarantined_events,
       (SELECT max(h.last_error) FROM observatory.received_event e
        JOIN observatory.history_outbox h USING (event_id)
        JOIN observatory.probe_execution x USING (execution_id) WHERE x.task_id=t.task_id) AS export_error
FROM observatory.probe_task t;
ALTER TABLE observatory.zone_delegation_evidence ALTER COLUMN observed_ttl TYPE bigint;
ALTER TABLE observatory.ns_host_address_evidence ALTER COLUMN observed_ttl TYPE bigint;
CREATE TABLE observatory.authority_evidence (
    evidence_id uuid PRIMARY KEY REFERENCES observatory.discovery_evidence,
    zone_id uuid NOT NULL REFERENCES observatory.zone,
    server_id uuid NOT NULL REFERENCES observatory.dns_server,
    measurement_id uuid NOT NULL,
    site_id uuid NOT NULL REFERENCES observatory.probe_site
);
CREATE VIEW observatory.scope_status AS
SELECT s.target, (s.scope_key::jsonb)->>0 AS role,
       (s.scope_key::jsonb)->>1 AS zone, (s.scope_key::jsonb)->>2 AS parent_zone,
       (s.scope_key::jsonb)->>3 AS endpoint, s.latest_complete,
       count(r.value) AS record_count,
       CASE WHEN s.latest_complete IS NULL THEN 'partial'
            WHEN count(r.value)=0 THEN 'complete_empty'
            ELSE 'complete' END AS scope_status
FROM observatory.evidence_scope s
LEFT JOIN observatory.current_record r USING(target,scope_key)
GROUP BY s.target,s.scope_key,s.latest_complete;
CREATE VIEW observatory.nameserver_review AS
SELECT n.target,n.zone,n.value AS nameserver,
       bool_or(n.role='parent_ns') AS parent_listed,
       bool_or(n.role='child_ns') AS child_listed,
       CASE WHEN NOT EXISTS (
           SELECT 1 FROM observatory.scope_status s WHERE s.target=n.target
           AND s.zone=n.zone AND s.role='child_ns' AND s.latest_complete IS NOT NULL
       ) THEN 'child_unknown'
       WHEN bool_or(n.role='parent_ns') AND bool_or(n.role='child_ns') THEN 'both'
       WHEN bool_or(n.role='parent_ns') THEN 'parent_only'
       ELSE 'child_only' END AS comparison,
       coalesce((SELECT string_agg(DISTINCT a.value,', ' ORDER BY a.value)
           FROM observatory.ns_glue_current a WHERE a.target=n.target
           AND a.owner=n.value AND a.role IN ('glue','resolved')), 'not_observed') AS addresses,
       EXISTS (SELECT 1 FROM observatory.authority_evidence ae
           JOIN observatory.zone z USING(zone_id)
           JOIN observatory.dns_name zn ON zn.name_id=z.name_id
           JOIN observatory.dns_server ds USING(server_id)
           JOIN observatory.ns_glue_current a ON a.value=host(ds.address)
           WHERE zn.canonical_name=n.zone AND a.target=n.target AND a.owner=n.value
           AND a.role IN ('glue','resolved')) AS directly_observed,
       max(n.observed_at) AS latest_ns_observation
FROM observatory.ns_glue_current n
WHERE n.role IN ('parent_ns','child_ns')
GROUP BY n.target,n.zone,n.value;
GRANT SELECT ON observatory.scope_status, observatory.nameserver_review TO grafana_ro;

COMMIT;
