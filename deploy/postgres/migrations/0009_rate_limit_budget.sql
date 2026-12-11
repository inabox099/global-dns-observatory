BEGIN;

ALTER TABLE observatory.probe_execution
    DROP CONSTRAINT probe_execution_allowance_check,
    ADD CONSTRAINT probe_execution_allowance_check CHECK (allowance BETWEEN 1 AND 4096);

COMMIT;
