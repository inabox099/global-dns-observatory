-- Recurring AXFR and recursion checks fan out to one task per published nameserver address,
-- so at most one live recurring task is allowed per target, probe and endpoint.
DROP INDEX observatory.one_live_recurring_task;
CREATE UNIQUE INDEX one_live_recurring_task ON observatory.probe_task(target,probe_type,coalesce(endpoint,''))
    WHERE recurring AND state IN ('queued','dispatched','running');
