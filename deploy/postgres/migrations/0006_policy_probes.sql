BEGIN;

ALTER TABLE observatory.probe_task
    ADD COLUMN probe_type text NOT NULL DEFAULT 'dns_trace',
    ADD COLUMN endpoint text,
    ADD CHECK ((probe_type = 'dns_trace' AND endpoint IS NULL) OR
               (probe_type IN ('zone_transfer','resolver_behavior') AND endpoint IS NOT NULL));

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
       (SELECT max(h.last_error) FROM observatory.history_outbox h
        JOIN observatory.received_event e USING (event_id)
        JOIN observatory.probe_execution x USING (execution_id)
        WHERE x.task_id=t.task_id AND h.delivered_at IS NULL) AS export_error,
       t.probe_type, t.endpoint, t.result->>'verdict' AS verdict,
       CASE WHEN t.probe_type <> 'dns_trace' THEN t.result END AS policy_result
FROM observatory.probe_task t;

COMMIT;
