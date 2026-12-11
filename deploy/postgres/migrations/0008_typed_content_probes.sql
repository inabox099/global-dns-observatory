BEGIN;

ALTER TABLE observatory.probe_task
    ADD COLUMN probe_options jsonb NOT NULL DEFAULT '{}'::jsonb,
    DROP CONSTRAINT probe_task_check,
    ADD CONSTRAINT probe_task_check CHECK (
        (probe_type = 'dns_trace' AND endpoint IS NULL AND probe_options = '{}'::jsonb) OR
        (probe_type = 'rdap_enrich' AND endpoint IS NULL AND probe_options = '{}'::jsonb) OR
        (probe_type IN (
            'zone_transfer','resolver_behavior','ns_rate_limit','mx_lookup','cname_lookup',
            'caa_policy','spf_policy','dmarc_policy','dkim_key','dnssec_inventory',
            'nameserver_content','https_lookup'
        ) AND endpoint IS NOT NULL)
    );

COMMIT;
