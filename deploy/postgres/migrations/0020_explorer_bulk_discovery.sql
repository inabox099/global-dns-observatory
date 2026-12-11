-- Bulk rediscovery of an organization's managed zones. Jobs run in the background
-- queue (priority -1) behind interactive discoveries and do not use the public rate limit.
CREATE FUNCTION gdo_explorer.enqueue_managed(org uuid, zones text[], recent interval)
RETURNS TABLE(zone text, outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gdo_explorer AS $$
BEGIN
    IF recent < interval '0' OR recent > interval '1 day' OR cardinality(zones) > 5000 THEN
        RAISE EXCEPTION 'Invalid bulk discovery request';
    END IF;
    PERFORM pg_advisory_xact_lock(830014);
    RETURN QUERY
    WITH wanted AS (
        SELECT DISTINCT m.zone FROM managed_zone m WHERE m.org_id = org AND m.zone = ANY(zones)
    ), classified AS (
        SELECT w.zone,
               CASE WHEN EXISTS (SELECT FROM job j WHERE j.kind='zone' AND j.name=w.zone
                                 AND j.state IN ('queued','running')) THEN 'pending'
                    WHEN EXISTS (SELECT FROM job j WHERE j.kind='zone' AND j.name=w.zone
                                 AND j.state IN ('complete','partial') AND j.updated_at > now()-recent) THEN 'recent'
                    ELSE 'queued' END AS outcome
        FROM wanted w
    ), inserted AS (
        INSERT INTO job(kind,name,requester,priority)
        SELECT 'zone', c.zone, 'managed-bulk', -1 FROM classified c WHERE c.outcome = 'queued'
        RETURNING name
    )
    SELECT c.zone, c.outcome FROM classified c ORDER BY c.zone;
END $$;
REVOKE ALL ON FUNCTION gdo_explorer.enqueue_managed(uuid,text[],interval) FROM PUBLIC;
