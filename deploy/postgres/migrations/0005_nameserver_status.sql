-- Address glue learned from another delegation's referral as glue_other_zone instead of not_attempted,
-- and never let an address resolved elsewhere mask missing in-bailiwick glue in the parent referral.
BEGIN;

CREATE OR REPLACE VIEW observatory.nameserver_review AS
SELECT r.target, r.zone, r.nameserver, r.parent_listed, r.child_listed, r.comparison, r.addresses,
       r.directly_observed, r.latest_ns_observation,
       CASE WHEN r.zone = '.' OR r.nameserver = r.zone OR right(r.nameserver, length(r.zone) + 1) = '.' || r.zone THEN 'in'
            WHEN r.parent_zone = '.' OR right(r.nameserver, length(r.parent_zone) + 1) = '.' || r.parent_zone THEN 'sibling'
            WHEN r.parent_zone IS NULL THEN 'unknown'
            ELSE 'out' END AS bailiwick,
       CASE WHEN r.parent_listed AND NOT r.has_glue
                 AND (r.zone = '.' OR r.nameserver = r.zone OR right(r.nameserver, length(r.zone) + 1) = '.' || r.zone)
                THEN 'missing_glue_in_bailiwick'
            WHEN r.has_glue AND r.has_resolved THEN 'glue+resolved'
            WHEN r.has_glue THEN 'glue'
            WHEN r.has_resolved THEN 'resolved'
            WHEN r.has_other_glue THEN 'glue_other_zone'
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
               WHERE a.target=n.target AND a.zone<>n.zone AND a.owner=n.value AND a.role='glue') AS has_other_glue,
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

GRANT SELECT ON observatory.nameserver_review TO grafana_ro;

COMMIT;
