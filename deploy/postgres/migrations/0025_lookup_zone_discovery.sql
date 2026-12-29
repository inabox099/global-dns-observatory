CREATE FUNCTION gdo_explorer.enqueue_lookup_zones(lookup_id uuid)
RETURNS text[]
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gdo_explorer AS $$
DECLARE
    available integer;
    queued text[];
BEGIN
    IF NOT EXISTS (SELECT FROM job WHERE id=lookup_id AND kind='lookup'
                   AND state='complete' AND NOT cancel_requested) THEN
        RETURN ARRAY[]::text[];
    END IF;
    PERFORM pg_advisory_xact_lock(830014);
    SELECT least(3, 8-count(*) FILTER (WHERE state IN ('queued','running')),
                 24-count(*) FILTER (WHERE created_at > now()-interval '1 hour'))
    INTO available FROM job WHERE requester='lookup-auto';
    IF available <= 0 THEN
        RETURN ARRAY[]::text[];
    END IF;
    WITH eligible AS (
        SELECT DISTINCT q.name
        FROM lookup_query q
        WHERE q.job_id=lookup_id AND q.step='query' AND q.qtype='NS' AND q.qclass='IN'
          AND q.server_mode IN ('resolver','authoritative','parent')
          AND q.error IS NULL AND q.rcode='NOERROR' AND q.flags IS NOT NULL
          AND NOT ('tc'=ANY(string_to_array(q.flags,' ')))
          AND q.name ~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+$'
          AND EXISTS (
              SELECT FROM lookup_record r WHERE (r.job_id,r.item,r.ord)=(q.job_id,q.item,q.ord)
                AND r.section=0 AND r.class='IN' AND r.type='NS' AND lower(r.owner)=q.name
          )
          AND NOT EXISTS (
              SELECT FROM job j WHERE j.kind='zone' AND j.name=q.name
                AND (j.state IN ('queued','running','complete','partial')
                     OR (j.requester='lookup-auto' AND j.created_at > now()-interval '1 day'))
          )
        ORDER BY q.name LIMIT available
    ), inserted AS (
        INSERT INTO job(kind,name,requester,priority)
        SELECT 'zone',name,'lookup-auto',-1 FROM eligible
        RETURNING name
    )
    SELECT coalesce(array_agg(name ORDER BY name),ARRAY[]::text[]) INTO queued FROM inserted;
    RETURN queued;
END $$;
REVOKE ALL ON FUNCTION gdo_explorer.enqueue_lookup_zones(uuid) FROM PUBLIC;
