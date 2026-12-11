-- Wake idle explorer workers immediately instead of waiting for their fallback poll.
CREATE FUNCTION gdo_explorer.announce_job() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM pg_notify('gdo_explorer_job', '');
    RETURN NULL;
END $$;

CREATE TRIGGER job_queued AFTER INSERT ON gdo_explorer.job
FOR EACH STATEMENT EXECUTE FUNCTION gdo_explorer.announce_job();
