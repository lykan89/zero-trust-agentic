-- Security review (2026-12-21): two more group roles, so that each process's database login can do only its job,
-- and a record of which migrations ran. services/db.py runs this file again in every migration.
--
--   zta_gateway            the tool gateway, when it runs as its own process (VAULT_IDENTITY=gateway): reads the
--                          kill switches and appends audit rows (under row-level security), nothing else. It used
--                          to have no database login at all in the cloud, so its kill-switch check could not run.
--   zta_approval_consumer  the email server: may call consume_approval() (seed/017) and touch no table.
--   schema_migrations      the SHA-256 of every migration file as last applied. The API reads it at startup:
--                          with Vault on it may not migrate itself (it holds no owner login), so it waits until
--                          `python -m services.migrate` has applied exactly the files it was built with.
--
-- Group roles that cannot log in. With Vault on, Vault makes short-lived members (database/creds/zta-gateway,
-- database/creds/zta-email; vault/init.sh). Without Vault (fault F10 mode) both servers use the shared zta_app login.

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_gateway') THEN
        CREATE ROLE zta_gateway NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_approval_consumer') THEN
        CREATE ROLE zta_approval_consumer NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END $$;

GRANT CONNECT ON DATABASE zta TO zta_gateway, zta_approval_consumer;
GRANT USAGE ON SCHEMA public TO zta_gateway, zta_approval_consumer;

REVOKE ALL ON tickets, ticket_comments, kb_articles, kb_space_access, app_users, audit_log, kill_switches,
    approval_queue FROM zta_gateway, zta_approval_consumer;
GRANT SELECT ON kill_switches TO zta_gateway;
GRANT SELECT (tenant, seq, hash), INSERT (tenant, seq, at, actor, agent_id, thread_id, event, detail, prev_hash, hash)
    ON audit_log TO zta_gateway;   -- reads the end of the chain, not what it says

CREATE TABLE IF NOT EXISTS schema_migrations (
    name        text PRIMARY KEY,
    sha256      text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    applied_at  timestamptz NOT NULL DEFAULT now()
);
REVOKE ALL ON schema_migrations FROM zta_app, zta_gateway, zta_approval_consumer;
GRANT SELECT ON schema_migrations TO zta_app;
