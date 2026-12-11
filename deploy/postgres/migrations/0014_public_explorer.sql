CREATE SCHEMA gdo_explorer;

CREATE TABLE gdo_explorer.job (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('zone','nameserver')),
    name text NOT NULL,
    requester text NOT NULL,
    state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','complete','partial','failed','expired')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    payload jsonb
);
CREATE UNIQUE INDEX explorer_inflight ON gdo_explorer.job(kind,name) WHERE state IN ('queued','running');
CREATE INDEX explorer_job_time ON gdo_explorer.job(created_at);
CREATE INDEX explorer_requester ON gdo_explorer.job(requester,created_at);
CREATE TABLE gdo_explorer.member (
    kind text NOT NULL CHECK (kind IN ('zone','nameserver')),
    name text NOT NULL,
    run_id uuid NOT NULL REFERENCES gdo_explorer.job ON DELETE CASCADE,
    PRIMARY KEY (kind,name,run_id)
);

-- Admission is the only database mutation granted to the HTTP service.
CREATE FUNCTION gdo_explorer.submit(k text,n text,client_key text)
RETURNS TABLE(job_id uuid,retry_after integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gdo_explorer AS $$
DECLARE existing uuid;
BEGIN
    IF k NOT IN ('zone','nameserver') OR length(n)>255 OR length(client_key)<>64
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
REVOKE ALL ON FUNCTION gdo_explorer.submit(text,text,text) FROM PUBLIC;

CREATE VIEW gdo_explorer.jobs AS SELECT id,kind,name,state,created_at,updated_at FROM gdo_explorer.job;
CREATE VIEW gdo_explorer.runs AS
SELECT id,kind,name,updated_at AS observed_at,state,payload FROM gdo_explorer.job WHERE state IN ('complete','partial')
UNION ALL
SELECT task_id,'zone',target,(result->>'finished_at')::timestamptz,state,
       jsonb_build_object('result',result,'dnssec',jsonb_build_object('status','not_validated','reason','Legacy trace'))
FROM observatory.probe_task WHERE probe_type='dns_trace' AND state IN ('complete','partial') AND result IS NOT NULL;
CREATE VIEW gdo_explorer.members AS
SELECT kind,name,run_id FROM gdo_explorer.member
UNION ALL SELECT 'zone',target,task_id FROM observatory.probe_task
WHERE probe_type='dns_trace' AND state IN ('complete','partial') AND result IS NOT NULL
UNION ALL SELECT DISTINCT 'nameserver',value,run_id::uuid FROM observatory.ns_glue_current WHERE role IN ('parent_ns','child_ns')
UNION ALL SELECT DISTINCT 'zone',zone,run_id::uuid FROM observatory.ns_glue_current;
CREATE VIEW gdo_explorer.legacy_samples AS
SELECT t.task_id AS run_id,
       ((e.payload->'attempt') - 'request_wire' - 'response_wire' - 'error' - 'axfr_summary') ||
       jsonb_build_object('region',e.payload->>'region') AS sample
FROM observatory.probe_task t JOIN observatory.received_event e ON e.execution_id=t.execution_id
WHERE t.probe_type='dns_trace' AND t.state IN ('complete','partial') AND e.kind='attempt'
  AND (e.payload->'attempt'->>'branch' LIKE 'server-check:%' OR e.payload->'attempt'->>'branch'='child-soa');
