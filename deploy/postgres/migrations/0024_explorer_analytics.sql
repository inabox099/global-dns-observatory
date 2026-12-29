CREATE VIEW gdo_explorer.analytics_evidence AS
WITH explorer AS MATERIALIZED (
    SELECT id, kind, name, updated_at AS observed_at, payload
    FROM gdo_explorer.job
    WHERE kind IN ('zone', 'nameserver') AND state IN ('complete', 'partial') AND payload IS NOT NULL
)
SELECT id, 'explorer'::text AS source, COALESCE((r->>'observed_at')::timestamptz, observed_at) AS observed_at,
       CASE WHEN r->>'role' = 'resolved' THEN r->>'owner' ELSE r->>'zone' END AS name,
       r->>'parent_zone' AS parent, r->>'role' AS role,
       CASE WHEN r->>'role' IN ('parent_ns', 'child_ns') THEN r->>'value' END AS value,
       false AS complete
FROM explorer CROSS JOIN LATERAL jsonb_array_elements(payload->'result'->'records') AS rr(r)
WHERE r->>'role' IN ('parent_ns', 'child_ns', 'soa')
   OR (r->>'role' = 'resolved' AND r->>'rrtype' = 'AAAA')
UNION ALL
SELECT r.task_id, 'inventory', r.observed_at,
       CASE WHEN r.payload->>'role' = 'resolved' THEN r.owner ELSE r.payload->>'zone' END,
       r.payload->>'parent_zone', r.payload->>'role',
       CASE WHEN r.payload->>'role' IN ('parent_ns', 'child_ns') THEN r.value END,
       s.latest_complete IS NOT NULL
FROM observatory.current_record r JOIN observatory.evidence_scope s USING (target, scope_key)
WHERE r.payload->>'role' IN ('parent_ns', 'child_ns', 'soa')
   OR (r.payload->>'role' = 'resolved' AND r.rrtype = 'AAAA')
UNION ALL
SELECT id, 'explorer', observed_at, name, NULL, 'dnssec', status, true
FROM (
    SELECT DISTINCT ON (name) id, observed_at, name, payload->'dnssec'->>'status' AS status
    FROM explorer WHERE kind = 'zone'
    ORDER BY name, observed_at DESC, id
) validation
UNION ALL
SELECT id, 'explorer', observed_at, key->>1, key->>2, key->>0, NULL, true
FROM explorer
CROSS JOIN LATERAL jsonb_array_elements_text(payload->'result'->'scope_complete') AS s(scope)
CROSS JOIN LATERAL (SELECT scope::jsonb AS key) AS parsed
WHERE key->>0 IN ('parent_ns', 'child_ns')
UNION ALL
SELECT NULL::uuid, 'inventory', latest_complete, key->>1, key->>2, key->>0, NULL, true
FROM (SELECT scope_key::jsonb AS key, latest_complete FROM observatory.evidence_scope s
      WHERE latest_complete IS NOT NULL AND NOT EXISTS (
          SELECT FROM observatory.current_record r WHERE r.target = s.target AND r.scope_key = s.scope_key
      )) missing
WHERE key->>0 IN ('parent_ns', 'child_ns');

CREATE VIEW gdo_explorer.analytics_aaaa AS
SELECT j.id, COALESCE((j.payload->'conformance'->'lookups'->>'looked_up_at')::timestamptz, j.updated_at)
       AS observed_at, h.name, h.detail->>'terminal_aaaa' AS value
FROM gdo_explorer.job j
CROSS JOIN LATERAL jsonb_each(NULLIF(j.payload->'conformance'->'lookups'->'hosts', 'null')) AS h(name, detail)
WHERE j.kind = 'zone' AND j.state IN ('complete', 'partial')
  AND h.detail->>'terminal_aaaa' IN ('present', 'absent');
