-- Ingestion reads an execution's stored events for every incoming event; without this index each read scans the table.
CREATE INDEX IF NOT EXISTS received_event_execution ON observatory.received_event(execution_id);
