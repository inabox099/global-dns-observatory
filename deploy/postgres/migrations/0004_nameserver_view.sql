BEGIN;

-- Anycast cannot be proven from one vantage point; evidence only ever raises unknown -> suspected -> confirmed.
-- 'unicast' is operator-asserted and never changed by evidence.
ALTER TABLE observatory.dns_server
    ADD COLUMN anycast_status text NOT NULL DEFAULT 'unknown'
        CHECK (anycast_status IN ('unknown', 'suspected', 'confirmed', 'unicast')),
    ADD COLUMN anycast_basis text,
    ADD COLUMN anycast_updated_at timestamptz;

-- Distinct EDNS NSID payloads seen per server address and probe site.
CREATE TABLE observatory.server_instance_observation (
    server_id uuid NOT NULL REFERENCES observatory.dns_server(server_id),
    site_id uuid NOT NULL REFERENCES observatory.probe_site(site_id),
    nsid_hex text NOT NULL CHECK (nsid_hex ~ '^([0-9a-f]{2})+$' AND length(nsid_hex) <= 512),
    nsid_text text,
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    last_measurement_id uuid NOT NULL,
    observations bigint NOT NULL DEFAULT 1 CHECK (observations > 0),
    PRIMARY KEY (server_id, site_id, nsid_hex),
    CHECK (last_seen_at >= first_seen_at)
);

-- Current per-address authority check of a zone (latest observation per site wins).
CREATE TABLE observatory.zone_server_check (
    zone_id uuid NOT NULL REFERENCES observatory.zone(zone_id),
    server_id uuid NOT NULL REFERENCES observatory.dns_server(server_id),
    site_id uuid NOT NULL REFERENCES observatory.probe_site(site_id),
    measurement_id uuid NOT NULL,
    task_id uuid NOT NULL REFERENCES observatory.probe_task(task_id),
    observed_at timestamptz NOT NULL,
    outcome text NOT NULL CHECK (outcome IN (
        'ok', 'not_authoritative', 'rcode_error', 'no_soa', 'truncated', 'timeout', 'error', 'not_run'
    )),
    rcode integer,
    authoritative boolean,
    soa_serial bigint CHECK (soa_serial IS NULL OR soa_serial BETWEEN 0 AND 4294967295),
    nsid_hex text,
    nsid_text text,
    duration_ms double precision NOT NULL CHECK (duration_ms >= 0),
    transport text NOT NULL CHECK (transport IN ('udp', 'tcp')),
    PRIMARY KEY (zone_id, server_id, site_id)
);

-- Latest conclusive address lookup outcome per NS host and site; skipped lookups never replace a conclusive one.
CREATE TABLE observatory.ns_host_resolution (
    ns_host_id uuid NOT NULL REFERENCES observatory.nameserver_host(ns_host_id),
    site_id uuid NOT NULL REFERENCES observatory.probe_site(site_id),
    outcome text NOT NULL
        CHECK (outcome ~ '^(resolved|nodata|nxdomain|alias|failed:[a-z0-9_:=.]+|skipped:[a-z_]+)$'),
    observed_at timestamptz NOT NULL,
    task_id uuid NOT NULL REFERENCES observatory.probe_task(task_id),
    result_id uuid NOT NULL,
    PRIMARY KEY (ns_host_id, site_id)
);

CREATE INDEX ns_host_address_evidence_server_idx ON observatory.ns_host_address_evidence (server_id);
CREATE INDEX zone_server_check_server_idx ON observatory.zone_server_check (server_id);

CREATE OR REPLACE VIEW observatory.nameserver_review AS
SELECT r.target, r.zone, r.nameserver, r.parent_listed, r.child_listed, r.comparison, r.addresses,
       r.directly_observed, r.latest_ns_observation,
       CASE WHEN r.zone = '.' OR r.nameserver = r.zone OR right(r.nameserver, length(r.zone) + 1) = '.' || r.zone THEN 'in'
            WHEN r.parent_zone = '.' OR right(r.nameserver, length(r.parent_zone) + 1) = '.' || r.parent_zone THEN 'sibling'
            WHEN r.parent_zone IS NULL THEN 'unknown'
            ELSE 'out' END AS bailiwick,
       CASE WHEN r.has_glue AND r.has_resolved THEN 'glue+resolved'
            WHEN r.has_glue THEN 'glue'
            WHEN r.has_resolved THEN 'resolved'
            WHEN r.zone = '.' OR r.nameserver = r.zone OR right(r.nameserver, length(r.zone) + 1) = '.' || r.zone
                THEN 'missing_glue_in_bailiwick'
            WHEN r.address_outcome IN ('nxdomain', 'nodata', 'alias') THEN 'no_address'
            WHEN r.address_outcome LIKE 'failed:%' THEN 'lookup_failed'
            ELSE 'not_attempted' END AS address_status,
       r.address_outcome
FROM (
    SELECT n.target, n.zone, n.value AS nameserver,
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
           max(n.observed_at) AS latest_ns_observation,
           max(n.parent_zone) FILTER (WHERE n.role='parent_ns') AS parent_zone,
           EXISTS (SELECT 1 FROM observatory.ns_glue_current a
               WHERE a.target=n.target AND a.zone=n.zone AND a.owner=n.value AND a.role='glue') AS has_glue,
           EXISTS (SELECT 1 FROM observatory.ns_glue_current a
               WHERE a.target=n.target AND a.owner=n.value AND a.role='resolved') AS has_resolved,
           (SELECT hr.outcome FROM observatory.ns_host_resolution hr
               JOIN observatory.nameserver_host h USING(ns_host_id)
               JOIN observatory.dns_name hn ON hn.name_id=h.name_id
               WHERE hn.canonical_name=n.value ORDER BY hr.observed_at DESC LIMIT 1) AS address_outcome
    FROM observatory.ns_glue_current n
    WHERE n.role IN ('parent_ns','child_ns')
    GROUP BY n.target,n.zone,n.value
) r;

-- One row per nameserver FQDN across every observed zone.
CREATE VIEW observatory.nameserver_overview AS
SELECT hn.canonical_name AS nameserver,
       (SELECT count(DISTINCT d.zone_id) FROM observatory.zone_delegation d
        WHERE d.ns_host_id=h.ns_host_id) AS zone_count,
       (SELECT string_agg(DISTINCT zn.canonical_name, ', ' ORDER BY zn.canonical_name)
        FROM observatory.zone_delegation d
        JOIN observatory.zone z ON z.zone_id=d.zone_id
        JOIN observatory.dns_name zn ON zn.name_id=z.name_id
        WHERE d.ns_host_id=h.ns_host_id) AS zones,
       count(DISTINCT a.server_id) AS address_count,
       count(DISTINCT a.server_id) FILTER (WHERE family(s.address)=4) AS ipv4_count,
       count(DISTINCT a.server_id) FILTER (WHERE family(s.address)=6) AS ipv6_count,
       coalesce(string_agg(DISTINCT a.address_kind, '+' ORDER BY a.address_kind), 'none') AS address_sources,
       count(DISTINCT a.server_id) FILTER (WHERE s.anycast_status IN ('suspected','confirmed')) AS anycast_addresses,
       (SELECT count(*) FROM observatory.server_instance_observation o
        WHERE o.server_id IN (SELECT e.server_id FROM observatory.ns_host_address_evidence e
                              WHERE e.ns_host_id=h.ns_host_id)) AS nsid_instances,
       (SELECT hr.outcome FROM observatory.ns_host_resolution hr
        WHERE hr.ns_host_id=h.ns_host_id ORDER BY hr.observed_at DESC LIMIT 1) AS address_outcome,
       (SELECT count(*) FROM observatory.zone_server_check c
        WHERE c.outcome='ok' AND c.server_id IN (SELECT e.server_id FROM observatory.ns_host_address_evidence e
                                                 WHERE e.ns_host_id=h.ns_host_id)) AS checks_ok,
       (SELECT count(*) FROM observatory.zone_server_check c
        WHERE c.server_id IN (SELECT e.server_id FROM observatory.ns_host_address_evidence e
                              WHERE e.ns_host_id=h.ns_host_id)) AS checks_total,
       h.first_seen_at, h.last_seen_at
FROM observatory.nameserver_host h
JOIN observatory.dns_name hn ON hn.name_id=h.name_id
LEFT JOIN observatory.ns_host_address_evidence a ON a.ns_host_id=h.ns_host_id
LEFT JOIN observatory.dns_server s ON s.server_id=a.server_id
GROUP BY h.ns_host_id, hn.canonical_name, h.first_seen_at, h.last_seen_at;

-- One row per nameserver FQDN and address, with how the address was learned and what answered there.
CREATE VIEW observatory.nameserver_address AS
SELECT hn.canonical_name AS nameserver, host(s.address) AS address,
       CASE family(s.address) WHEN 4 THEN 'v4' ELSE 'v6' END AS ip_version,
       string_agg(DISTINCT a.address_kind, '+' ORDER BY a.address_kind) AS sources,
       string_agg(DISTINCT pn.canonical_name, ', ' ORDER BY pn.canonical_name)
           FILTER (WHERE a.address_kind='glue') AS glue_from,
       string_agg(DISTINCT dn.canonical_name, ', ' ORDER BY dn.canonical_name)
           FILTER (WHERE a.address_kind='resolved') AS answered_by,
       max(a.observed_ttl) AS max_ttl,
       min(e.observed_at) AS first_seen, max(e.observed_at) AS last_seen,
       s.anycast_status, s.anycast_basis,
       (SELECT count(*) FROM observatory.server_instance_observation o WHERE o.server_id=s.server_id) AS nsid_count,
       (SELECT string_agg(coalesce(o.nsid_text, o.nsid_hex), ', ' ORDER BY o.last_seen_at DESC)
        FROM observatory.server_instance_observation o WHERE o.server_id=s.server_id) AS nsid_instances,
       (SELECT c.outcome FROM observatory.zone_server_check c
        WHERE c.server_id=s.server_id ORDER BY c.observed_at DESC LIMIT 1) AS last_check,
       (SELECT max(c.observed_at) FROM observatory.zone_server_check c WHERE c.server_id=s.server_id) AS last_check_at
FROM observatory.ns_host_address_evidence a
JOIN observatory.nameserver_host h ON h.ns_host_id=a.ns_host_id
JOIN observatory.dns_name hn ON hn.name_id=h.name_id
JOIN observatory.dns_server s ON s.server_id=a.server_id
JOIN observatory.discovery_evidence e ON e.evidence_id=a.evidence_id
LEFT JOIN observatory.zone pz ON pz.zone_id=a.supplying_parent_zone_id
LEFT JOIN observatory.dns_name pn ON pn.name_id=pz.name_id
LEFT JOIN observatory.zone dz ON dz.zone_id=a.delegated_zone_id
LEFT JOIN observatory.dns_name dn ON dn.name_id=dz.name_id
GROUP BY hn.canonical_name, s.server_id, s.address, s.anycast_status, s.anycast_basis;

-- Per-address SOA check of each zone; serial_status compares serials seen from the same site.
CREATE VIEW observatory.zone_server_status AS
SELECT zn.canonical_name AS zone, host(s.address) AS address,
       CASE family(s.address) WHEN 4 THEN 'v4' ELSE 'v6' END AS ip_version,
       (SELECT string_agg(DISTINCT hn.canonical_name, ', ' ORDER BY hn.canonical_name)
        FROM observatory.ns_host_address_evidence a
        JOIN observatory.nameserver_host h ON h.ns_host_id=a.ns_host_id
        JOIN observatory.dns_name hn ON hn.name_id=h.name_id
        WHERE a.server_id=c.server_id
        AND a.ns_host_id IN (SELECT d.ns_host_id FROM observatory.zone_delegation d WHERE d.zone_id=c.zone_id)
       ) AS nameservers,
       c.outcome, c.rcode, c.authoritative, c.soa_serial,
       CASE WHEN c.soa_serial IS NULL THEN NULL
            WHEN min(c.soa_serial) OVER w = max(c.soa_serial) OVER w THEN 'consistent'
            ELSE 'differs' END AS serial_status,
       coalesce(c.nsid_text, c.nsid_hex) AS nsid, c.duration_ms, c.transport, c.observed_at,
       ps.name AS site, c.task_id::text AS run_id
FROM observatory.zone_server_check c
JOIN observatory.zone z ON z.zone_id=c.zone_id
JOIN observatory.dns_name zn ON zn.name_id=z.name_id
JOIN observatory.dns_server s ON s.server_id=c.server_id
JOIN observatory.probe_site ps ON ps.site_id=c.site_id
WINDOW w AS (PARTITION BY c.zone_id, c.site_id);

GRANT SELECT ON observatory.nameserver_review, observatory.nameserver_overview, observatory.nameserver_address,
    observatory.zone_server_status TO grafana_ro;

COMMIT;
