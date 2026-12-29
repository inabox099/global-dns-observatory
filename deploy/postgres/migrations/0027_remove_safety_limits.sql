-- Unrestricted discovery: traces run without an attempt reservation (NULL allowance means no limit;
-- a finished execution records its actual attempt count), sweeps no longer cap attempts per trace,
-- and the discovery policy stops rejecting special-use namespaces and private reverse zones.

ALTER TABLE observatory.probe_execution ALTER COLUMN allowance DROP NOT NULL;

ALTER TABLE observatory.sweep
    ALTER COLUMN trace_allowance DROP NOT NULL,
    ALTER COLUMN trace_allowance DROP DEFAULT,
    DROP CONSTRAINT sweep_trace_allowance_check,
    ADD CONSTRAINT sweep_trace_allowance_check CHECK (trace_allowance >= 1);
UPDATE observatory.sweep SET trace_allowance = NULL WHERE state IN ('pending', 'active', 'paused');

INSERT INTO observatory.discovery_policy
    (policy_version, auto_admit_distance, max_dependency_depth, budgets, scope_filters, paused, active)
SELECT (SELECT coalesce(max(policy_version), 0) + 1 FROM observatory.discovery_policy),
       coalesce(p.auto_admit_distance, 1), coalesce(p.max_dependency_depth, 3), '{}'::jsonb,
       '{"operator_deny_list": [], "operator_allow_suffixes": null}'::jsonb
           || coalesce(p.scope_filters, '{}'::jsonb)
           || '{"namespaces": [], "private_and_reserved_reverse_zones": false}'::jsonb,
       false, false
FROM (SELECT 1) one
LEFT JOIN observatory.discovery_policy p ON p.active;
UPDATE observatory.discovery_policy SET active = false WHERE active;
UPDATE observatory.discovery_policy SET active = true
WHERE policy_version = (SELECT max(policy_version) FROM observatory.discovery_policy);
