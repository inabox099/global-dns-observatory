-- Keep RDAP's internal HTTP evidence out of the public DNS projection.
CREATE OR REPLACE VIEW gdo_explorer.runs AS
SELECT id,kind,name,updated_at AS observed_at,state,payload-'rdap' AS payload FROM gdo_explorer.job
WHERE kind IN ('zone','nameserver') AND state IN ('complete','partial')
UNION ALL
SELECT task_id,'zone',target,(result->>'finished_at')::timestamptz,state,
       jsonb_build_object('result',result,'dnssec',jsonb_build_object('status','not_validated','reason','Legacy trace'))
FROM observatory.probe_task WHERE probe_type='dns_trace' AND state IN ('complete','partial') AND result IS NOT NULL;

CREATE OR REPLACE VIEW gdo_explorer.rdap_runs AS
WITH observations AS (
    SELECT id,name,updated_at AS observed_at,state,'explorer'::text AS source,payload->'result' AS result
    FROM gdo_explorer.job WHERE kind='rdap' AND state IN ('complete','partial') AND payload IS NOT NULL
    UNION ALL
    SELECT id,name,(payload->'rdap'->>'finished_at')::timestamptz,
           payload->'rdap'->>'completeness','explorer',payload->'rdap'
    FROM gdo_explorer.job WHERE kind='zone' AND state IN ('complete','partial')
        AND jsonb_typeof(payload->'rdap')='object'
    UNION ALL
    SELECT task_id,target,(result->>'finished_at')::timestamptz,state,'operator'::text,result
    FROM observatory.probe_task WHERE probe_type='rdap_enrich' AND state IN ('complete','partial') AND result IS NOT NULL
)
SELECT id,name,observed_at,state,source,
       jsonb_build_object(
           'lookup_subject',result->'lookup_subject', 'completeness',result->'completeness',
           'verdict',result->'verdict', 'reason',result->'reason',
           'started_at',result->'started_at', 'finished_at',result->'finished_at',
           'registry_handle',result->'registry_handle', 'registry_status',result->'registry_status',
           'registry_events',COALESCE((
               SELECT jsonb_agg(jsonb_build_object('action',item->'action','date',item->'date'))
               FROM jsonb_array_elements(CASE WHEN jsonb_typeof(result->'registry_events')='array'
                                              THEN result->'registry_events' ELSE '[]'::jsonb END) AS item
           ),'[]'::jsonb), 'dns_nameservers',result->'dns_nameservers',
           'secure_dns',CASE WHEN jsonb_typeof(result->'secure_dns')='object' THEN jsonb_build_object(
               'zone_signed',result->'secure_dns'->'zone_signed',
               'delegation_signed',result->'secure_dns'->'delegation_signed',
               'max_sig_life',result->'secure_dns'->'max_sig_life',
               'ds_data',COALESCE((
                   SELECT jsonb_agg(jsonb_build_object('key_tag',item->'key_tag','algorithm',item->'algorithm',
                                                       'digest_type',item->'digest_type','digest',item->'digest'))
                   FROM jsonb_array_elements(CASE WHEN jsonb_typeof(result->'secure_dns'->'ds_data')='array'
                                                  THEN result->'secure_dns'->'ds_data' ELSE '[]'::jsonb END) AS item
               ),'[]'::jsonb),
               'key_data',COALESCE((
                   SELECT jsonb_agg(jsonb_build_object('flags',item->'flags','protocol',item->'protocol',
                                                       'algorithm',item->'algorithm','public_key',item->'public_key'))
                   FROM jsonb_array_elements(CASE WHEN jsonb_typeof(result->'secure_dns'->'key_data')='array'
                                                  THEN result->'secure_dns'->'key_data' ELSE '[]'::jsonb END) AS item
               ),'[]'::jsonb)
           ) ELSE NULL END,
           'registrar_name',result->'registrar_name', 'registrar_handle',result->'registrar_handle',
           'registrar_iana_id',result->'registrar_iana_id', 'registrar_status',result->'registrar_status',
           'registrar_events',COALESCE((
               SELECT jsonb_agg(jsonb_build_object('action',item->'action','date',item->'date'))
               FROM jsonb_array_elements(CASE WHEN jsonb_typeof(result->'registrar_events')='array'
                                              THEN result->'registrar_events' ELSE '[]'::jsonb END) AS item
           ),'[]'::jsonb), 'bootstrap_cached',result->'bootstrap_cached',
           'bootstrap_fetched_at',result->'bootstrap_fetched_at', 'bootstrap_sha256',result->'bootstrap_sha256',
           'attempt_count',result->'attempt_count',
           'http_observations',COALESCE((
               SELECT jsonb_agg(jsonb_build_object('stage',item->'stage','status_code',item->'status_code',
                                                   'retry_after',item->'retry_after'))
               FROM jsonb_array_elements(CASE WHEN jsonb_typeof(result->'observations')='array'
                                              THEN result->'observations' ELSE '[]'::jsonb END) AS item
           ),'[]'::jsonb)
       ) AS result
FROM observations;
