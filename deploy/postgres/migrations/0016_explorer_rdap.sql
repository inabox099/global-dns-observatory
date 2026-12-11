ALTER TABLE gdo_explorer.job DROP CONSTRAINT job_kind_check;
ALTER TABLE gdo_explorer.job ADD CONSTRAINT job_kind_check CHECK (kind IN ('zone','nameserver','rdap'));

CREATE OR REPLACE FUNCTION gdo_explorer.submit(k text,n text,client_key text)
RETURNS TABLE(job_id uuid,retry_after integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gdo_explorer AS $$
DECLARE existing uuid;
BEGIN
    IF k NOT IN ('zone','nameserver','rdap') OR length(n)>255 OR length(client_key)<>64
       OR (k='rdap' AND n='.')
       OR (n<>'.' AND n !~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+$') THEN
        RAISE EXCEPTION 'Invalid public discovery request';
    END IF;
    PERFORM pg_advisory_xact_lock(830014);
    SELECT id INTO existing FROM job WHERE kind=k AND name=n AND state IN ('queued','running');
    IF existing IS NOT NULL THEN RETURN QUERY SELECT existing,0; RETURN; END IF;
    IF EXISTS (SELECT FROM job WHERE kind=k AND name=n AND created_at>now()-interval '1 minute') THEN
        RETURN QUERY SELECT NULL::uuid,60; RETURN;
    END IF;
    IF (SELECT count(*) FROM job WHERE requester=client_key AND created_at>now()-interval '10 minutes')>=10 THEN
        RETURN QUERY SELECT NULL::uuid,600; RETURN;
    END IF;
    IF (SELECT count(*) FROM job WHERE state IN ('queued','running'))>=32 OR
       (SELECT count(*) FROM job WHERE created_at>now()-interval '1 hour')>=100 THEN
        RETURN QUERY SELECT NULL::uuid,60; RETURN;
    END IF;
    INSERT INTO job(kind,name,requester) VALUES(k,n,client_key) RETURNING id INTO existing;
    RETURN QUERY SELECT existing,0;
END $$;

-- RDAP jobs are not DNS traces and must not enter DNS search, history or graph views.
CREATE OR REPLACE VIEW gdo_explorer.runs AS
SELECT id,kind,name,updated_at AS observed_at,state,payload FROM gdo_explorer.job
WHERE kind IN ('zone','nameserver') AND state IN ('complete','partial')
UNION ALL
SELECT task_id,'zone',target,(result->>'finished_at')::timestamptz,state,
       jsonb_build_object('result',result,'dnssec',jsonb_build_object('status','not_validated','reason','Legacy trace'))
FROM observatory.probe_task WHERE probe_type='dns_trace' AND state IN ('complete','partial') AND result IS NOT NULL;

-- Only minimized, non-contact registration fields are public, including for operator observations.
CREATE VIEW gdo_explorer.rdap_runs AS
WITH observations AS (
    SELECT id,name,updated_at AS observed_at,state,'explorer'::text AS source,payload->'result' AS result
    FROM gdo_explorer.job WHERE kind='rdap' AND state IN ('complete','partial') AND payload IS NOT NULL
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
