-- The lookup mode that walks from the root and asks every nameserver found is now "iterative";
-- "authoritative" asks only the zone's own apex NS servers. Earlier lookups keep their meaning.
UPDATE gdo_explorer.lookup_query SET server_mode='iterative' WHERE server_mode='authoritative';

UPDATE gdo_explorer.job SET payload=jsonb_set(payload, '{request,servers,mode}', '"iterative"')
WHERE kind='lookup' AND payload #>> '{request,servers,mode}' = 'authoritative';

UPDATE gdo_explorer.job SET payload=jsonb_set(payload, '{request,servers,sources}', (
    SELECT jsonb_agg(CASE WHEN s->>'mode'='authoritative' THEN jsonb_set(s, '{mode}', '"iterative"') ELSE s END
                     ORDER BY n)
    FROM jsonb_array_elements(payload #> '{request,servers,sources}') WITH ORDINALITY AS e(s, n)))
WHERE kind='lookup' AND payload #>> '{request,servers,mode}' = 'selected'
  AND payload #> '{request,servers,sources}' @> '[{"mode":"authoritative"}]';
