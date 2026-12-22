-- Security review (2026-12-21): the audit chain is keyed.
--
-- The chain used plain SHA-256, so the database owner could edit a row and simply recompute every hash after it.
-- Each row's hash is now an HMAC-SHA256 with a key the database never sees (services/audit.py: a key file, or
-- Vault's transit engine). key_id names the key that wrote the row.
--
-- Rows written before keying cannot be checked with a key. The first migration moves them, untouched, to
-- audit_log_unkeyed (owner only) and each tenant's chain starts again at seq 1. The append-only trigger is
-- switched off for that one move, inside this migration, and on again at once.

ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS key_id text;

CREATE TABLE IF NOT EXISTS audit_log_unkeyed (LIKE audit_log);
REVOKE ALL ON audit_log_unkeyed FROM PUBLIC;
ALTER TABLE audit_log_unkeyed ENABLE ROW LEVEL SECURITY;   -- no policy: nobody but the owner reads it

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM audit_log WHERE key_id IS NULL) THEN
        ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only;
        INSERT INTO audit_log_unkeyed SELECT * FROM audit_log WHERE key_id IS NULL;
        DELETE FROM audit_log WHERE key_id IS NULL;
        ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only;
    END IF;
END $$;

ALTER TABLE audit_log ALTER COLUMN key_id SET NOT NULL;
GRANT INSERT (key_id) ON audit_log TO zta_app, zta_gateway;
