BEGIN;

ALTER TABLE observatory.probe_task
    DROP CONSTRAINT IF EXISTS probe_task_check,
    ADD CONSTRAINT probe_task_check CHECK ((probe_type = 'dns_trace' AND endpoint IS NULL) OR
               (probe_type IN ('zone_transfer','resolver_behavior','ns_rate_limit') AND endpoint IS NOT NULL));

COMMIT;
