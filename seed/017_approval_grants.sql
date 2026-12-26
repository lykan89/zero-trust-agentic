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
--                      tenant, user and tool, carry the same arguments digest, be unused and unexpired, and
--                      still have its approvers (below). It marks
--                      the grant used in the same transaction, so a second send with the same approval is refused.
--                      Granted to zta_approval_consumer (the email server's Vault login) and, for fault F10 mode
--                      without Vault, to zta_app.
--
-- F35 (2026-12-23): who approved was written down and never looked at, so a grant with an empty list was saved and
-- spent. Now approver_missing() decides, when a grant is saved (trigger) and again when it is spent:
--   - the person who asked said yes to their own request, and has an open account in this tenant;
--   - if second_approvers names a role for this tool and the asker's role, someone else with that role, in the same
--     tenant and with an open account, said yes too.
-- second_approvers repeats OPA's rule (policy/data.json: needs_approval, second_approver) on purpose, so that a
-- changed or bypassed policy does not also switch off this check; tests/attacks/test_security_review.py fails when
-- the two differ. The list is still what the API says: a taken-over API could name a real team lead who never saw the
-- request. Only an approver's own signature would stop that (docs/adr/0029).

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
ALTER TABLE approval_grants NO FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_read ON approval_grants;
CREATE POLICY tenant_read ON approval_grants FOR SELECT
    USING (tenant = current_setting('app.tenant_id', true));
DROP POLICY IF EXISTS grant_own ON approval_grants;
CREATE POLICY grant_own ON approval_grants FOR INSERT
    WITH CHECK (tenant = current_setting('app.tenant_id', true)
                AND username = current_setting('app.user_id', true));    -- only for the signed-in user's own run

CREATE TABLE IF NOT EXISTS second_approvers (
    tool           text NOT NULL,
    role           text NOT NULL,        -- the role of the person who asked
    approver_role  text NOT NULL,        -- also the name of the approval's stage
    PRIMARY KEY (tool, role)
);
REVOKE ALL ON second_approvers FROM PUBLIC, zta_app;
DELETE FROM second_approvers;
INSERT INTO second_approvers (tool, role, approver_role) VALUES ('send_email', 'developer', 'tl');

-- What is wrong with a grant's list of approvers, or NULL. @> is false for anything that is not a list of objects.
CREATE OR REPLACE FUNCTION approver_missing(p_tenant text, p_user text, p_tool text, p_approved_by jsonb)
RETURNS text LANGUAGE plpgsql STABLE SET search_path = public, pg_temp AS $$
DECLARE
    asker_role text;
    needed text;
BEGIN
    SELECT role INTO asker_role FROM app_users WHERE username = p_user AND tenant = p_tenant AND NOT disabled;
    IF asker_role IS NULL THEN
        RETURN 'the person who asked has no open account';
    ELSIF NOT coalesce(p_approved_by @> jsonb_build_array(jsonb_build_object('stage', 'requester', 'by', p_user)), false) THEN
        RETURN 'the person who asked did not approve it';
    END IF;
    SELECT approver_role INTO needed FROM second_approvers WHERE tool = p_tool AND role = asker_role;
    IF needed IS NOT NULL AND NOT EXISTS (
        SELECT FROM app_users a WHERE a.tenant = p_tenant AND a.role = needed AND NOT a.disabled AND a.username <> p_user
            AND p_approved_by @> jsonb_build_array(jsonb_build_object('stage', needed, 'by', a.username))) THEN
        RETURN format('no second approver with the role %s', needed);
    END IF;
    RETURN NULL;
END $$;
REVOKE ALL ON FUNCTION approver_missing(text, text, text, jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION check_approvers() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    problem text := approver_missing(NEW.tenant, NEW.username, NEW.tool, NEW.approved_by);
BEGIN
    IF problem IS NOT NULL THEN
        RAISE EXCEPTION 'approval without its approver: %', problem USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION check_approvers() FROM PUBLIC;
DROP TRIGGER IF EXISTS approvers_checked ON approval_grants;
CREATE TRIGGER approvers_checked BEFORE INSERT ON approval_grants FOR EACH ROW EXECUTE FUNCTION check_approvers();

CREATE OR REPLACE FUNCTION consume_approval(p_id uuid, p_tenant text, p_user text, p_tool text, p_args_sha256 text)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    g approval_grants%ROWTYPE;
BEGIN
    SELECT * INTO g FROM approval_grants WHERE approval_id = p_id FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 'unknown';
    -- IS DISTINCT FROM, not <>: a missing (NULL) value must be refused, and <> would let it through.
    ELSIF (g.tenant, g.username, g.tool) IS DISTINCT FROM (p_tenant, p_user, p_tool) THEN
        RETURN 'other_request';
    ELSIF g.args_sha256 IS DISTINCT FROM p_args_sha256 THEN
        RETURN 'changed';
    ELSIF g.used_at IS NOT NULL THEN
        RETURN 'used';
    ELSIF g.expires_at <= clock_timestamp() THEN
        RETURN 'expired';
    ELSIF approver_missing(g.tenant, g.username, g.tool, g.approved_by) IS NOT NULL THEN
        RETURN 'no_approver';
    END IF;
    UPDATE approval_grants SET used_at = clock_timestamp() WHERE approval_id = p_id;
    RETURN 'ok';
END $$;
REVOKE ALL ON FUNCTION consume_approval(uuid, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION consume_approval(uuid, text, text, text, text) TO zta_approval_consumer, zta_app;
