-- B-159 (2026-12-26): only the token service vouches for people (docs/adr/0037).
--
-- The API's login could ask scope_proof() for a note in anybody's name, and write an approval in anybody's name. So
-- code running in the API's process, with nobody signed in, could read every company's tickets and articles through the
-- tool servers, and say that a team lead had approved an email. Now both belong to a login of their own:
--
--   zta_tokens   the token service (services/token_service/). Calls scope_proof(), adds approval grants, and reads what
--                it checks first: accounts, sign-ins, kill switches, grants. No ticket, no article, no message, no audit
--                row, and it changes nothing.
--
-- zta_app keeps the right to read its company's grants. It still names its company itself (app.tenant_id): what it can
-- read directly is not covered here. zta_tokens can't log in: Vault makes short-lived members of it (vault/init.sh).
-- Without Vault (fault F10 mode) services/db.py gives it a random password that is kept in .keys/ on this machine.
-- services/db.py runs this file again in every migration, after 017, 020 and 024, which give these rights to zta_app.

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_tokens') THEN
        CREATE ROLE zta_tokens NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END $$;
GRANT CONNECT ON DATABASE zta TO zta_tokens;
GRANT USAGE ON SCHEMA public TO zta_tokens;

GRANT SELECT ON schema_migrations, kill_switches, approval_grants TO zta_tokens;
GRANT SELECT (username, tenant, role, display_name, disabled) ON app_users TO zta_tokens;
GRANT SELECT (id, tenant, username, revoked_reason) ON refresh_sessions TO zta_tokens;

REVOKE EXECUTE ON FUNCTION scope_proof(text, text, text, text, int) FROM zta_app;
GRANT EXECUTE ON FUNCTION scope_proof(text, text, text, text, int) TO zta_tokens;

REVOKE INSERT ON approval_grants FROM zta_app;      -- the rights on single columns go with it
GRANT INSERT (approval_id, tenant, username, thread_id, run_id, call_id, tool, args_sha256, approved_by, expires_at)
    ON approval_grants TO zta_tokens;

-- The check of 022 for the role made here.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles p WHERE (p.rolsuper OR p.rolbypassrls)
               AND pg_has_role('zta_tokens', p.oid, 'MEMBER'))
        OR EXISTS (SELECT FROM pg_class c WHERE (c.relrowsecurity OR c.relnamespace = 'public'::regnamespace)
                   AND pg_has_role('zta_tokens', c.relowner, 'MEMBER')) THEN
        RAISE EXCEPTION 'row-level security would not hold for zta_tokens: it owns a table, can become the owner, or may bypass it';
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_vault') THEN
        GRANT zta_tokens TO zta_vault WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
    END IF;
END $$;
