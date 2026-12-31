-- Operator-set rate limits. Every limit is 0 (unlimited) by default.
--   DNS query pacing per worker category: total queries per second and queries per second to one
--   nameserver IP. Core worker limits are shared by all live workers; the scheduler stamps each worker's
--   share onto its tasks. Explorer lanes read theirs via gdo_explorer.trace_settings.
--   Explorer API requests per minute: per client IP for unauthenticated callers; per user for
--   signed-in users (user override, else the group's per-user value, else the default); and an
--   optional pool shared by all members of a group.

ALTER TABLE gdo_admin.settings
    ADD COLUMN core_total_qps double precision NOT NULL DEFAULT 0 CHECK (core_total_qps >= 0),
    ADD COLUMN core_server_qps double precision NOT NULL DEFAULT 0 CHECK (core_server_qps >= 0),
    ADD COLUMN discovery_total_qps double precision NOT NULL DEFAULT 0 CHECK (discovery_total_qps >= 0),
    ADD COLUMN discovery_server_qps double precision NOT NULL DEFAULT 0 CHECK (discovery_server_qps >= 0),
    ADD COLUMN lookup_total_qps double precision NOT NULL DEFAULT 0 CHECK (lookup_total_qps >= 0),
    ADD COLUMN lookup_server_qps double precision NOT NULL DEFAULT 0 CHECK (lookup_server_qps >= 0),
    ADD COLUMN api_anonymous_rpm integer NOT NULL DEFAULT 0 CHECK (api_anonymous_rpm >= 0),
    ADD COLUMN api_user_rpm integer NOT NULL DEFAULT 0 CHECK (api_user_rpm >= 0);

CREATE TABLE gdo_admin.api_group (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL UNIQUE CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    -- NULL: members use the default per-user limit.
    user_rpm integer CHECK (user_rpm >= 0),
    group_rpm integer NOT NULL DEFAULT 0 CHECK (group_rpm >= 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE gdo_admin.api_user_limit (
    user_id uuid PRIMARY KEY REFERENCES gdo_explorer.app_user ON DELETE CASCADE,
    group_id uuid REFERENCES gdo_admin.api_group ON DELETE SET NULL,
    -- NULL: inherit from the group, then the default.
    user_rpm integer CHECK (user_rpm >= 0)
);
CREATE INDEX api_user_limit_group ON gdo_admin.api_user_limit(group_id);

CREATE TABLE gdo_admin.api_key (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES gdo_explorer.app_user ON DELETE CASCADE,
    label text NOT NULL CHECK (length(btrim(label)) BETWEEN 1 AND 100),
    prefix text NOT NULL,
    key_hash bytea NOT NULL UNIQUE CHECK (length(key_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);
CREATE INDEX api_key_user ON gdo_admin.api_key(user_id);

-- Admin reads Explorer accounts only through this view.
CREATE VIEW gdo_admin.explorer_account AS
SELECT id, email, created_at, last_login_at FROM gdo_explorer.app_user;

CREATE OR REPLACE VIEW gdo_explorer.trace_settings AS
SELECT referral_cache_seconds, discovery_total_qps, discovery_server_qps, lookup_total_qps, lookup_server_qps
FROM gdo_admin.settings;

CREATE VIEW gdo_explorer.api_limits AS
SELECT api_anonymous_rpm FROM gdo_admin.settings;

CREATE VIEW gdo_explorer.api_identity AS
SELECT u.id AS user_id, u.email, l.group_id,
       COALESCE(l.user_rpm, g.user_rpm, s.api_user_rpm) AS user_rpm,
       COALESCE(g.group_rpm, 0) AS group_rpm
FROM gdo_explorer.app_user u
CROSS JOIN gdo_admin.settings s
LEFT JOIN gdo_admin.api_user_limit l ON l.user_id = u.id
LEFT JOIN gdo_admin.api_group g ON g.id = l.group_id;

CREATE VIEW gdo_explorer.api_key_owner AS
SELECT key_hash, user_id FROM gdo_admin.api_key WHERE revoked_at IS NULL;
