CREATE SCHEMA gdo_admin AUTHORIZATION observatory;
REVOKE ALL ON SCHEMA gdo_admin FROM PUBLIC;

CREATE TABLE gdo_admin.settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL DEFAULT 0,
    paused boolean NOT NULL DEFAULT false
);
INSERT INTO gdo_admin.settings DEFAULT VALUES;
CREATE TABLE gdo_admin.change_log (
    revision bigint PRIMARY KEY,
    action text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE gdo_admin.zone_group (
    id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (length(trim(name)) BETWEEN 1 AND 100),
    defaults jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(defaults)='object')
);
CREATE TABLE gdo_admin.member (
    name_id uuid PRIMARY KEY REFERENCES observatory.dns_name,
    group_id uuid REFERENCES gdo_admin.zone_group ON DELETE SET NULL
);
CREATE INDEX member_group_idx ON gdo_admin.member(group_id);
CREATE TABLE gdo_admin.zone_rule (
    name_id uuid NOT NULL REFERENCES gdo_admin.member ON DELETE CASCADE,
    probe_type text NOT NULL,
    mode text NOT NULL CHECK (mode IN ('off','interval','inherit')),
    interval_minutes integer CHECK (interval_minutes BETWEEN 1 AND 525600),
    scope jsonb,
    PRIMARY KEY (name_id,probe_type),
    CHECK ((mode='interval') = (interval_minutes IS NOT NULL))
);
CREATE TABLE gdo_admin.timer (
    name_id uuid NOT NULL REFERENCES gdo_admin.member ON DELETE CASCADE,
    probe_type text NOT NULL,
    interval_minutes integer NOT NULL CHECK (interval_minutes BETWEEN 1 AND 525600),
    next_due_at timestamptz NOT NULL,
    endpoint text,
    parameters jsonb NOT NULL DEFAULT '{}',
    last_task_id uuid REFERENCES observatory.probe_task,
    PRIMARY KEY(name_id,probe_type)
);
CREATE INDEX timer_due_idx ON gdo_admin.timer(next_due_at,name_id,probe_type);
ALTER TABLE observatory.probe_task ADD COLUMN recurring boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX one_live_recurring_task ON observatory.probe_task(target,probe_type)
    WHERE recurring AND state IN ('queued','dispatched','running');
