CREATE OR REPLACE FUNCTION gdo_explorer.submit(k text,n text,client_key text)
RETURNS TABLE(job_id uuid,retry_after integer)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gdo_explorer AS $$
DECLARE
    existing uuid;
    checked_at timestamptz;
    sixth_latest timestamptz;
BEGIN
    IF k NOT IN ('zone','nameserver','rdap') OR length(n)>255 OR length(client_key)<>64
       OR (k='rdap' AND n='.')
       OR (n<>'.' AND n !~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+$') THEN
        RAISE EXCEPTION 'Invalid public discovery request';
    END IF;
    PERFORM pg_advisory_xact_lock(830014);
    SELECT id INTO existing FROM job WHERE kind=k AND name=n AND state IN ('queued','running');
    IF existing IS NOT NULL THEN RETURN QUERY SELECT existing,0; RETURN; END IF;
    checked_at := clock_timestamp();
    SELECT created_at INTO sixth_latest FROM job
    WHERE requester=client_key AND created_at>checked_at-interval '1 minute'
    ORDER BY created_at DESC,id DESC OFFSET 5 LIMIT 1;
    IF sixth_latest IS NOT NULL THEN
        RETURN QUERY SELECT NULL::uuid,
            greatest(1,ceil(extract(epoch FROM sixth_latest+interval '1 minute'-checked_at))::integer);
        RETURN;
    END IF;
    IF (SELECT count(*) FROM job WHERE state IN ('queued','running'))>=32 THEN
        RETURN QUERY SELECT NULL::uuid,60; RETURN;
    END IF;
    INSERT INTO job(kind,name,requester,created_at) VALUES(k,n,client_key,checked_at) RETURNING id INTO existing;
    RETURN QUERY SELECT existing,0;
END $$;
