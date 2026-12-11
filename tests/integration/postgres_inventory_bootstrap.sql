BEGIN;

INSERT INTO observatory.inventory_source (source_id, kind, reference)
VALUES ('10000000-0000-0000-0000-000000000001', 'manual', 'local-test');
INSERT INTO observatory.source_revision (revision_id, source_id, digest, actor)
VALUES (
    '20000000-0000-0000-0000-000000000001',
    '10000000-0000-0000-0000-000000000001',
    repeat('a', 64),
    'integration-test'
);

INSERT INTO observatory.dns_name (name_id, canonical_name) VALUES
    ('30000000-0000-0000-0000-000000000001', 'com.'),
    ('30000000-0000-0000-0000-000000000002', 'example.com.'),
    ('30000000-0000-0000-0000-000000000003', 'ns1.example.com.');

INSERT INTO observatory.zone (zone_id, name_id) VALUES
    ('40000000-0000-0000-0000-000000000001', '30000000-0000-0000-0000-000000000001'),
    ('40000000-0000-0000-0000-000000000002', '30000000-0000-0000-0000-000000000002');
UPDATE observatory.zone
SET parent_zone_id = '40000000-0000-0000-0000-000000000001'
WHERE zone_id = '40000000-0000-0000-0000-000000000002';

INSERT INTO observatory.zone_candidate (candidate_id, name_id, state, outcome, zone_id)
VALUES (
    '50000000-0000-0000-0000-000000000001',
    '30000000-0000-0000-0000-000000000002',
    'decided',
    'zone',
    '40000000-0000-0000-0000-000000000002'
);
INSERT INTO observatory.manual_entry (source_id, name_id, added_revision_id)
VALUES (
    '10000000-0000-0000-0000-000000000001',
    '30000000-0000-0000-0000-000000000002',
    '20000000-0000-0000-0000-000000000001'
);

INSERT INTO observatory.nameserver_host (ns_host_id, name_id)
VALUES ('60000000-0000-0000-0000-000000000001', '30000000-0000-0000-0000-000000000003');
INSERT INTO observatory.dns_server (server_id, address)
VALUES ('61000000-0000-0000-0000-000000000001', '192.0.2.53');
INSERT INTO observatory.zone_delegation (zone_id, ns_host_id, origin)
VALUES (
    '40000000-0000-0000-0000-000000000002',
    '60000000-0000-0000-0000-000000000001',
    'parent'
);
INSERT INTO observatory.discovery_evidence
    (evidence_id, source_id, subject_name_id, result_id, observed_at, scope, completeness)
VALUES (
    '70000000-0000-0000-0000-000000000001',
    '10000000-0000-0000-0000-000000000001',
    '30000000-0000-0000-0000-000000000002',
    '80000000-0000-0000-0000-000000000001',
    now(),
    '{"kind":"delegation"}',
    'complete'
);
INSERT INTO observatory.zone_delegation_evidence
    (evidence_id, zone_id, ns_host_id, origin, observed_ttl)
VALUES (
    '70000000-0000-0000-0000-000000000001',
    '40000000-0000-0000-0000-000000000002',
    '60000000-0000-0000-0000-000000000001',
    'parent',
    3600
);
INSERT INTO observatory.ns_host_address_evidence
    (evidence_id, ns_host_id, server_id, address_kind, supplying_parent_zone_id, delegated_zone_id, observed_ttl)
VALUES (
    '70000000-0000-0000-0000-000000000001',
    '60000000-0000-0000-0000-000000000001',
    '61000000-0000-0000-0000-000000000001',
    'glue',
    '40000000-0000-0000-0000-000000000001',
    '40000000-0000-0000-0000-000000000002',
    3600
);

DO $test$
DECLARE
    observed_record_count integer;
BEGIN
    SELECT count(*)
    INTO observed_record_count
    FROM observatory.zone_delegation AS delegation
    JOIN observatory.zone AS zone
        ON zone.zone_id = delegation.zone_id
    JOIN observatory.dns_name AS zone_name
        ON zone_name.name_id = zone.name_id
    JOIN observatory.nameserver_host AS ns_host
        ON ns_host.ns_host_id = delegation.ns_host_id
    JOIN observatory.dns_name AS ns_name
        ON ns_name.name_id = ns_host.name_id
    JOIN observatory.zone_delegation_evidence AS delegation_evidence
        ON delegation_evidence.zone_id = delegation.zone_id
        AND delegation_evidence.ns_host_id = delegation.ns_host_id
        AND delegation_evidence.origin = delegation.origin
    JOIN observatory.ns_host_address_evidence AS address_evidence
        ON address_evidence.evidence_id = delegation_evidence.evidence_id
        AND address_evidence.ns_host_id = ns_host.ns_host_id
    JOIN observatory.dns_server AS server
        ON server.server_id = address_evidence.server_id
    WHERE zone_name.canonical_name = 'example.com.'
        AND zone.tracking_state = 'tracked'
        AND delegation.origin = 'parent'
        AND ns_name.canonical_name = 'ns1.example.com.'
        AND address_evidence.address_kind = 'glue'
        AND server.address = '192.0.2.53';

    IF observed_record_count <> 1 THEN
        RAISE EXCEPTION 'expected one provenance-linked delegation/glue row, got %', observed_record_count;
    END IF;

    IF NOT has_table_privilege('grafana_ro', 'observatory.zone', 'SELECT')
        OR has_table_privilege('grafana_ro', 'observatory.zone', 'INSERT')
        OR has_schema_privilege('grafana_ro', 'observatory', 'CREATE') THEN
        RAISE EXCEPTION 'Grafana role must read inventory but cannot write or create schema objects';
    END IF;
END
$test$;

SELECT tracking_state, count(*) AS zone_count
FROM observatory.zone
GROUP BY tracking_state
ORDER BY tracking_state;

SELECT state, count(*) AS candidate_count
FROM observatory.zone_candidate
GROUP BY state
ORDER BY state;

ROLLBACK;
