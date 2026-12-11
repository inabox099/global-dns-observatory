BEGIN;

-- A sweep is the task the scheduler executes. An operator can request one before any list is stored:
-- the scheduler then fetches the latest IANA list, stores it, registers the zones and activates the sweep.
ALTER TABLE observatory.sweep
    ALTER COLUMN list_version_id DROP NOT NULL,
    ADD COLUMN list_source text NOT NULL DEFAULT 'stored' CHECK (list_source IN ('latest', 'stored')),
    ADD COLUMN refresh_attempts integer NOT NULL DEFAULT 0 CHECK (refresh_attempts >= 0),
    ADD COLUMN next_refresh_at timestamptz,
    ADD COLUMN last_error text;

ALTER TABLE observatory.sweep DROP CONSTRAINT sweep_state_check, DROP CONSTRAINT sweep_check;
ALTER TABLE observatory.sweep
    ADD CONSTRAINT sweep_state_check
        CHECK (state IN ('pending', 'active', 'paused', 'cancelled', 'complete', 'failed')),
    ADD CONSTRAINT sweep_ended_check
        CHECK ((state IN ('cancelled', 'complete', 'failed')) = (ended_at IS NOT NULL)),
    ADD CONSTRAINT sweep_list_check
        CHECK (list_version_id IS NOT NULL OR state IN ('pending', 'cancelled', 'failed'));

DROP INDEX observatory.sweep_single_live_idx;
CREATE UNIQUE INDEX sweep_single_live_idx ON observatory.sweep ((true)) WHERE state IN ('pending', 'active', 'paused');

COMMIT;
