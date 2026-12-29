-- Operator-set lifetime of cached root and TLD referrals used by trace walks:
-- -1 keeps entries until their servers stop answering, 0 disables caching, n > 0 caps entries at n seconds
-- (or the record TTL, if shorter). The scheduler stamps it onto every trace task; Explorer reads it via a view.

ALTER TABLE gdo_admin.settings
    ADD COLUMN referral_cache_seconds integer NOT NULL DEFAULT 3600 CHECK (referral_cache_seconds >= -1);

CREATE VIEW gdo_explorer.trace_settings AS
SELECT referral_cache_seconds FROM gdo_admin.settings;
