-- Explorer DNS lookup: admin-managed public resolvers, lookup jobs in their own worker lane,
-- and per-query results with every returned record.

CREATE TABLE gdo_admin.public_resolver (
    id text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
    addresses inet[] NOT NULL CHECK (cardinality(addresses) BETWEEN 1 AND 16
                                     AND array_position(addresses, NULL) IS NULL),
    enabled boolean NOT NULL DEFAULT true,
    position integer NOT NULL DEFAULT 0,
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO gdo_admin.public_resolver(id,label,addresses,position) VALUES
    ('google', 'Google Public DNS', '{8.8.8.8,8.8.4.4,2001:4860:4860::8888,2001:4860:4860::8844}', 10),
    ('cloudflare', 'Cloudflare', '{1.1.1.1,1.0.0.1,2606:4700:4700::1111,2606:4700:4700::1001}', 20),
    ('quad9', 'Quad9', '{9.9.9.9,149.112.112.112,2620:fe::fe,2620:fe::9}', 30),
    ('opendns', 'OpenDNS', '{208.67.222.222,208.67.220.220,2620:119:35::35,2620:119:53::53}', 40),
    ('adguard', 'AdGuard DNS', '{94.140.14.14,94.140.15.15,2a10:50c0::ad1:ff,2a10:50c0::ad2:ff}', 50),
    ('dnssb', 'DNS.SB', '{185.222.222.222,45.11.45.11,2a09::,2a11::}', 60),
    ('yandex', 'Yandex DNS', '{77.88.8.8,77.88.8.1,2a02:6b8::feed:0ff,2a02:6b8:0:1::feed:0ff}', 70),
    ('comodo', 'Comodo Secure DNS', '{8.26.56.26,8.20.247.20}', 80);

-- The explorer roles read enabled resolvers through this view and get no access to gdo_admin.
CREATE VIEW gdo_explorer.resolvers AS
SELECT id,label,addresses,position FROM gdo_admin.public_resolver WHERE enabled;

ALTER TABLE gdo_explorer.job DROP CONSTRAINT job_kind_check;
ALTER TABLE gdo_explorer.job ADD CONSTRAINT job_kind_check CHECK (kind IN ('zone','nameserver','rdap','lookup'));
ALTER TABLE gdo_explorer.job ADD COLUMN cancel_requested boolean NOT NULL DEFAULT false;
-- A cancelled lookup that is still winding down must not block an identical new request.
DROP INDEX gdo_explorer.explorer_inflight;
CREATE UNIQUE INDEX explorer_inflight ON gdo_explorer.job(kind,name)
    WHERE state IN ('queued','running') AND NOT cancel_requested;
CREATE INDEX explorer_lookup_claim ON gdo_explorer.job(created_at) WHERE state='queued' AND kind='lookup';

-- One row per DNS message sent (step 'query') or per iterative-walk step shown with trace (step 'trace').
-- item is the request's (name, type) index; ord orders the rows of one item.
CREATE TABLE gdo_explorer.lookup_query (
    job_id uuid NOT NULL REFERENCES gdo_explorer.job ON DELETE CASCADE,
    item integer NOT NULL CHECK (item >= 0),
    ord integer NOT NULL CHECK (ord >= 0),
    step text NOT NULL CHECK (step IN ('query','trace')),
    name text NOT NULL,
    qtype text NOT NULL,
    qclass text NOT NULL,
    server_mode text NOT NULL,
    server_label text,
    server_host text,
    zone text,
    address inet,
    transport text CHECK (transport IN ('udp','tcp')),
    rcode text,
    flags text,
    edns jsonb,
    nsid text,
    size integer,
    messages integer,
    elapsed_ms real,
    truncated_retry boolean NOT NULL DEFAULT false,
    error text,
    record_count bigint NOT NULL DEFAULT 0,
    answer_digest text,
    observed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (job_id,item,ord)
);

-- section: 0 answer, 1 authority, 2 additional. Zone transfers stream every record into section 0.
CREATE TABLE gdo_explorer.lookup_record (
    job_id uuid NOT NULL REFERENCES gdo_explorer.job ON DELETE CASCADE,
    item integer NOT NULL,
    ord integer NOT NULL,
    section smallint NOT NULL CHECK (section IN (0,1,2)),
    idx bigint NOT NULL,
    owner text NOT NULL,
    ttl bigint NOT NULL,
    class text NOT NULL,
    type text NOT NULL,
    rdata text NOT NULL,
    PRIMARY KEY (job_id,item,ord,section,idx)
);

CREATE VIEW gdo_explorer.lookups AS
SELECT id,state,created_at,updated_at,cancel_requested,payload FROM gdo_explorer.job WHERE kind='lookup';

-- Lookups have no quota and run in their own worker lane; identical in-flight requests join.
CREATE FUNCTION gdo_explorer.submit_lookup(request jsonb, digest text, client_key text)
RETURNS TABLE(job_id uuid, joined boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gdo_explorer AS $$
DECLARE existing uuid;
BEGIN
    IF digest !~ '^[0-9a-f]{64}$' OR length(client_key)<>64 OR jsonb_typeof(request)<>'object'
       OR jsonb_typeof(request->'names')<>'array' OR jsonb_array_length(request->'names')=0
       OR jsonb_typeof(request->'total')<>'number' THEN
        RAISE EXCEPTION 'Invalid lookup request';
    END IF;
    PERFORM pg_advisory_xact_lock(830017);
    SELECT id INTO existing FROM job
    WHERE kind='lookup' AND name=digest AND state IN ('queued','running') AND NOT cancel_requested;
    IF existing IS NOT NULL THEN
        RETURN QUERY SELECT existing,true; RETURN;
    END IF;
    INSERT INTO job(kind,name,requester,payload)
    VALUES('lookup',digest,client_key,jsonb_build_object('request',request,
           'progress',jsonb_build_object('items_done',0,'items_total',request->'total','queries',0)))
    RETURNING id INTO existing;
    RETURN QUERY SELECT existing,false;
END $$;
REVOKE ALL ON FUNCTION gdo_explorer.submit_lookup(jsonb,text,text) FROM PUBLIC;

-- Only the submitting client may cancel. A queued lookup stops at once; a running one at the worker's next check.
CREATE FUNCTION gdo_explorer.cancel_lookup(lookup uuid, client_key text)
RETURNS TABLE(state text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, gdo_explorer AS $$
BEGIN
    RETURN QUERY
    UPDATE job j SET cancel_requested=true, updated_at=now(),
        state=CASE WHEN j.state='queued' THEN 'partial' ELSE j.state END,
        payload=CASE WHEN j.state='queued'
                     THEN j.payload || jsonb_build_object('summary',jsonb_build_object('reason','cancelled'))
                     ELSE j.payload END
    WHERE j.id=lookup AND j.kind='lookup' AND j.requester=client_key
      AND j.state IN ('queued','running') AND NOT j.cancel_requested
    RETURNING j.state;
END $$;
REVOKE ALL ON FUNCTION gdo_explorer.cancel_lookup(uuid,text) FROM PUBLIC;

-- Discovery admission as in 0019, but lookups never count against the discovery rate limit or queue cap.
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
    IF existing IS NOT NULL THEN
        UPDATE job SET priority=0 WHERE id=existing AND priority<0;
        RETURN QUERY SELECT existing,0; RETURN;
    END IF;
    checked_at := clock_timestamp();
    SELECT created_at INTO sixth_latest FROM job
    WHERE requester=client_key AND kind<>'lookup' AND created_at>checked_at-interval '1 minute'
    ORDER BY created_at DESC,id DESC OFFSET 5 LIMIT 1;
    IF sixth_latest IS NOT NULL THEN
        RETURN QUERY SELECT NULL::uuid,
            greatest(1,ceil(extract(epoch FROM sixth_latest+interval '1 minute'-checked_at))::integer);
        RETURN;
    END IF;
    IF (SELECT count(*) FROM job WHERE state IN ('queued','running') AND priority>=0 AND kind<>'lookup')>=32 THEN
        RETURN QUERY SELECT NULL::uuid,60; RETURN;
    END IF;
    INSERT INTO job(kind,name,requester,created_at) VALUES(k,n,client_key,checked_at) RETURNING id INTO existing;
    RETURN QUERY SELECT existing,0;
END $$;
