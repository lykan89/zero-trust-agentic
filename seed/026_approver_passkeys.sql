-- B-161 (2026-12-26, finding 11 of the audit): whoever approves an email signs it with their passkey (docs/adr/0038).
--
-- Until now "tom approved this email" was the API's word: code running in the API could send an email in the name of a
-- manager who was signed in and had approved nothing. Now the approver's own device signs the exact email, on a page that
-- neither the API nor the chat page draws (services/approval_page/), and the email server checks every signature before
-- it spends the approval (services/passkeys.py).
--
--   passkeys           the public half of each person's passkey, one per person. Only the approval page adds one, for the
--                      person who has just signed in there. None is ever changed or deleted: removed_at ends it
--                      (python -m services.approval_page forget <username>, as the owner)
--   emails_to_sign     the emails that wait for an approval, word for word. The API writes them for the page to show,
--                      and takes them away when the request is answered. What it writes here is only a question
--   email_signatures   who signed which email for which call of which run. Only the approval page adds them, each in the
--                      name of the person who is signed in there; the API's login reads that there is one
--
--   zta_approval_page  the page's login: the three tables above, and the accounts and kill switches it checks first
--   approval_signatures()  for the email server: one row for each approver of a grant, with their signature or without
--
-- services/db.py runs this file again in every migration, after 017 and 024.

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_approval_page') THEN
        CREATE ROLE zta_approval_page NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;   -- as zta_tokens in 025
    END IF;
END $$;
GRANT CONNECT ON DATABASE zta TO zta_approval_page;
GRANT USAGE ON SCHEMA public TO zta_approval_page;
GRANT SELECT ON schema_migrations, kill_switches TO zta_approval_page;
GRANT SELECT (username, tenant, role, display_name, disabled) ON app_users TO zta_approval_page;

CREATE TABLE IF NOT EXISTS passkeys (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant         text NOT NULL,
    username       text NOT NULL,
    credential_id  bytea NOT NULL UNIQUE,
    public_key     bytea NOT NULL,           -- COSE, as the authenticator gave it
    created_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
    removed_at     timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS passkeys_one_per_person ON passkeys (tenant, username) WHERE removed_at IS NULL;

CREATE TABLE IF NOT EXISTS emails_to_sign (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant      text NOT NULL,
    username    text NOT NULL,               -- who asked: the run's user
    thread_id   text NOT NULL,
    run_id      text NOT NULL,
    call_id     text NOT NULL,
    args        jsonb NOT NULL,              -- to, subject, body
    created_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant, username, thread_id, run_id, call_id)
);

CREATE TABLE IF NOT EXISTS email_signatures (
    id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant              text NOT NULL,
    username            text NOT NULL,       -- who asked
    thread_id           text NOT NULL,
    run_id              text NOT NULL,
    call_id             text NOT NULL,
    args_sha256         text NOT NULL CHECK (args_sha256 ~ '^[0-9a-f]{64}$'),
    signer              text NOT NULL,       -- who approved it with this signature, and as what
    stage               text NOT NULL,
    passkey_id          uuid NOT NULL REFERENCES passkeys (id),
    authenticator_data  bytea NOT NULL,
    client_data         bytea NOT NULL,
    signature           bytea NOT NULL,
    signed_at           timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS email_signatures_by_call ON email_signatures (tenant, thread_id, run_id, call_id);

REVOKE ALL ON passkeys, emails_to_sign, email_signatures FROM PUBLIC, zta_app, zta_approval_page;
GRANT SELECT, INSERT (tenant, username, thread_id, run_id, call_id, args), UPDATE (created_at), DELETE
    ON emails_to_sign TO zta_app;
GRANT SELECT (tenant, username, thread_id, run_id, call_id, args_sha256, signer, stage, signed_at)
    ON email_signatures TO zta_app;
GRANT SELECT, INSERT (tenant, username, credential_id, public_key) ON passkeys TO zta_approval_page;
GRANT SELECT ON emails_to_sign TO zta_approval_page;
GRANT SELECT, INSERT (tenant, username, thread_id, run_id, call_id, args_sha256, signer, stage, passkey_id,
                      authenticator_data, client_data, signature) ON email_signatures TO zta_approval_page;

-- As what may p_signer sign an email that p_requester asked for: "requester" (their own), the role of the second
-- approver (017), or NULL: not at all.
CREATE OR REPLACE FUNCTION signing_stage(p_tenant text, p_requester text, p_signer text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT CASE WHEN p_signer = p_requester THEN 'requester' ELSE (
        SELECT s.approver_role FROM second_approvers s
            JOIN app_users asker ON asker.role = s.role AND asker.tenant = p_tenant AND NOT asker.disabled
            JOIN app_users signer ON signer.role = s.approver_role AND signer.tenant = p_tenant AND NOT signer.disabled
        WHERE s.tool = 'send_email' AND asker.username = p_requester AND signer.username = p_signer) END
$$;
REVOKE ALL ON FUNCTION signing_stage(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION signing_stage(text, text, text) TO zta_approval_page;

ALTER TABLE passkeys ENABLE ROW LEVEL SECURITY;
ALTER TABLE emails_to_sign ENABLE ROW LEVEL SECURITY;
ALTER TABLE email_signatures ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS own_passkey ON passkeys;
CREATE POLICY own_passkey ON passkeys TO zta_approval_page
    USING (tenant = current_setting('app.tenant_id', true) AND username = current_setting('app.user_id', true));

DROP POLICY IF EXISTS own_emails ON emails_to_sign;
CREATE POLICY own_emails ON emails_to_sign TO zta_app
    USING (tenant = current_setting('app.tenant_id', true) AND username = current_setting('app.user_id', true));
DROP POLICY IF EXISTS may_sign ON emails_to_sign;
CREATE POLICY may_sign ON emails_to_sign FOR SELECT TO zta_approval_page
    USING (tenant = current_setting('app.tenant_id', true)
           AND signing_stage(tenant, username, current_setting('app.user_id', true)) IS NOT NULL);

DROP POLICY IF EXISTS tenant_read ON email_signatures;
CREATE POLICY tenant_read ON email_signatures FOR SELECT TO zta_app, zta_approval_page
    USING (tenant = current_setting('app.tenant_id', true));
DROP POLICY IF EXISTS sign_own ON email_signatures;
CREATE POLICY sign_own ON email_signatures FOR INSERT TO zta_approval_page
    WITH CHECK (tenant = current_setting('app.tenant_id', true) AND signer = current_setting('app.user_id', true)
                AND stage = signing_stage(tenant, username, signer)
                AND EXISTS (SELECT FROM passkeys p WHERE p.id = passkey_id AND p.removed_at IS NULL));  -- one's own: above

-- For each approver of a grant their newest signature for exactly this email of exactly this call, made in the last
-- p_hours with a passkey that still counts, or NULLs. No rows: no such grant.
CREATE OR REPLACE FUNCTION approval_signatures(p_id uuid, p_hours integer)
RETURNS TABLE (thread_id text, run_id text, call_id text, signer text, stage text, credential_id bytea, public_key bytea,
               authenticator_data bytea, client_data bytea, signature bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT g.thread_id, g.run_id, g.call_id, a.entry->>'by', a.entry->>'stage', s.credential_id, s.public_key,
           s.authenticator_data, s.client_data, s.signature
    FROM approval_grants g
        CROSS JOIN LATERAL jsonb_array_elements(g.approved_by) AS a(entry)
        LEFT JOIN LATERAL (
            SELECT p.credential_id, p.public_key, e.authenticator_data, e.client_data, e.signature
            FROM email_signatures e JOIN passkeys p
                ON p.id = e.passkey_id AND p.tenant = e.tenant AND p.username = e.signer AND p.removed_at IS NULL
            WHERE e.tenant = g.tenant AND e.username = g.username AND e.thread_id = g.thread_id AND e.run_id = g.run_id
                AND e.call_id = g.call_id AND e.args_sha256 = g.args_sha256
                AND e.signer = a.entry->>'by' AND e.stage = a.entry->>'stage'
                AND e.signed_at > clock_timestamp() - make_interval(hours => p_hours)
            ORDER BY e.signed_at DESC LIMIT 1) s ON true
    WHERE g.approval_id = p_id
$$;
REVOKE ALL ON FUNCTION approval_signatures(uuid, integer) FROM PUBLIC;
-- zta_app as well, like consume_approval() (017): without Vault the email server has no login of its own. The API gains
-- nothing by it. A signature is no secret: it is good for this one email, and only the approval page can add one.
GRANT EXECUTE ON FUNCTION approval_signatures(uuid, integer) TO zta_approval_consumer, zta_app;

-- The check of 022 for the role made here.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles p WHERE (p.rolsuper OR p.rolbypassrls)
               AND pg_has_role('zta_approval_page', p.oid, 'MEMBER'))
        OR EXISTS (SELECT FROM pg_class c WHERE (c.relrowsecurity OR c.relnamespace = 'public'::regnamespace)
                   AND pg_has_role('zta_approval_page', c.relowner, 'MEMBER')) THEN
        RAISE EXCEPTION 'row-level security would not hold for zta_approval_page: it owns a table, can become the owner, or may bypass it';
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_vault') THEN
        GRANT zta_approval_page TO zta_vault WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
    END IF;
END $$;
