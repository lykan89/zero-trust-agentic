-- Security review (2026-12-21): an approval is bound to what was approved, and spent once.
--
-- Before, the email server only checked that the tool token carried some approval id: it never looked the
-- approval up, never compared the email with what the approvers saw, and a token (or the id) could be used again
-- within its minute. Now:
--
--   approval_grants    one row per approved tool call, written by the agent when the last approver said yes:
--                      who asked, the call, the tool, the SHA-256 of its canonical arguments (services/
--                      approval_grants.py), who approved, when it expires. The runtime role may add rows in
--                      its own name and read its tenant's; it may never change one.
--   consume_approval() the only way to spend a grant (SECURITY DEFINER): the grant must exist, belong to the same
--                      tenant, user and tool, carry the same arguments digest, be unused and unexpired. It marks
--                      the grant used in the same transaction, so a second send with the same approval is refused.
--                      Granted to zta_approval_consumer (the email server's Vault login) and, for fault F10 mode
--                      without Vault, to zta_app.

CREATE TABLE IF NOT EXISTS approval_grants (
    approval_id  uuid PRIMARY KEY,
    tenant       text NOT NULL,
    username     text NOT NULL,          -- who asked: the run's user
    thread_id    text NOT NULL,
    call_id      text NOT NULL,
    tool         text NOT NULL,
    args_sha256  text NOT NULL CHECK (args_sha256 ~ '^[0-9a-f]{64}$'),
    approved_by  jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at   timestamptz NOT NULL,
    used_at      timestamptz
);
CREATE INDEX IF NOT EXISTS approval_grants_call ON approval_grants (thread_id, call_id);

REVOKE ALL ON approval_grants FROM zta_app;
GRANT SELECT, INSERT (approval_id, tenant, username, thread_id, call_id, tool, args_sha256, approved_by, expires_at)
    ON approval_grants TO zta_app;

ALTER TABLE approval_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_grants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_read ON approval_grants;
CREATE POLICY tenant_read ON approval_grants FOR SELECT
    USING (tenant = current_setting('app.tenant_id', true));
DROP POLICY IF EXISTS grant_own ON approval_grants;
CREATE POLICY grant_own ON approval_grants FOR INSERT
    WITH CHECK (tenant = current_setting('app.tenant_id', true)
                AND username = current_setting('app.user_id', true));    -- only for the signed-in user's own run

CREATE OR REPLACE FUNCTION consume_approval(p_id uuid, p_tenant text, p_user text, p_tool text, p_args_sha256 text)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    g approval_grants%ROWTYPE;
BEGIN
    SELECT * INTO g FROM approval_grants WHERE approval_id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'unknown';
    ELSIF g.tenant <> p_tenant OR g.username <> p_user OR g.tool <> p_tool THEN
        RETURN 'other_request';
    ELSIF g.args_sha256 <> p_args_sha256 THEN
        RETURN 'changed';
    ELSIF g.used_at IS NOT NULL THEN
        RETURN 'used';
    ELSIF g.expires_at <= clock_timestamp() THEN
        RETURN 'expired';
    END IF;
    UPDATE approval_grants SET used_at = clock_timestamp() WHERE approval_id = p_id;
    RETURN 'ok';
END $$;
REVOKE ALL ON FUNCTION consume_approval(uuid, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION consume_approval(uuid, text, text, text, text) TO zta_approval_consumer, zta_app;
