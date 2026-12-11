BEGIN;

CREATE VIEW observatory.sweep_progress AS
SELECT s.sweep_id::text AS sweep_id, s.state AS sweep_state, v.iana_version, s.created_at, s.ended_at,
       i.probe_type, CASE WHEN i.task_id IS NULL THEN 'pending' ELSE t.state END AS item_state,
       count(*) AS items
FROM observatory.sweep s
JOIN observatory.tld_list_version v ON v.version_id = s.list_version_id
JOIN observatory.sweep_item i ON i.sweep_id = s.sweep_id
LEFT JOIN observatory.probe_task t ON t.task_id = i.task_id
GROUP BY 1, 2, 3, 4, 5, 6, 7;

CREATE VIEW observatory.sweep_zone AS
SELECT s.sweep_id::text AS sweep_id, ti.zone, ti.tld, ti.ordinal,
       CASE WHEN ti.task_id IS NULL THEN 'pending' ELSE tt.state END AS trace_state,
       CASE WHEN ri.task_id IS NULL THEN 'pending' ELSE rt.state END AS rdap_state,
       CASE WHEN ti.task_id IS NULL OR tt.state IN ('queued', 'dispatched', 'running') THEN 'pending'
            ELSE coalesce(c.outcome, 'undetermined') END AS outcome,
       tt.result->>'reason' AS trace_reason,
       (tt.result->>'attempt_count')::integer AS trace_attempts,
       rt.result->>'verdict' AS rdap_verdict,
       rt.result->>'registrar_name' AS registrar_name,
       rt.result->>'registrar_iana_id' AS registrar_iana_id,
       rt.result->>'registry_handle' AS registry_handle,
       (SELECT count(DISTINCT d.ns_host_id) FROM observatory.zone_delegation d
        WHERE d.zone_id = z.zone_id) AS nameserver_count,
       greatest(tt.updated_at, rt.updated_at) AS updated_at
FROM observatory.sweep s
JOIN observatory.sweep_item ti ON ti.sweep_id = s.sweep_id AND ti.probe_type = 'dns_trace'
LEFT JOIN observatory.sweep_item ri
       ON ri.sweep_id = ti.sweep_id AND ri.zone = ti.zone AND ri.probe_type = 'rdap_enrich'
LEFT JOIN observatory.probe_task tt ON tt.task_id = ti.task_id
LEFT JOIN observatory.probe_task rt ON rt.task_id = ri.task_id
LEFT JOIN observatory.dns_name n ON n.canonical_name = ti.zone
LEFT JOIN observatory.zone_candidate c ON c.name_id = n.name_id
LEFT JOIN observatory.zone z ON z.name_id = n.name_id;

-- daily_limit mirrors DAILY_ATTEMPT_BUDGET in storage/postgres/database.py.
CREATE VIEW observatory.attempt_budget_daily AS
SELECT date_trunc('day', reserved_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS day,
       sum(allowance)::bigint AS charged, 10000 AS daily_limit
FROM observatory.probe_execution
WHERE reserved_at >= now() - interval '30 days'
GROUP BY 1;

GRANT SELECT ON observatory.sweep_progress, observatory.sweep_zone, observatory.attempt_budget_daily TO grafana_ro;

COMMIT;
