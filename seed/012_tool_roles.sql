-- One database role per tool server (the plan's "Vault database roles per tool", Week 1 day 6).
-- services/db.py runs this file again at API startup.
--
-- Until now every tool ran as zta_app, which can also read tickets, write the audit log, press kill switches
-- and save conversations. Each tool server now gets only what its tool needs:
--
--   zta_kb_reader      kb-search server   SELECT on kb_articles (row-level security still applies)
--   zta_ticket_reader  tickets server     SELECT on tickets and ticket_comments (row-level security still applies)
--   (none)             email server       no database access at all; it only gets the SMTP login from Vault
--
-- These are group roles that cannot log in. With Vault on, each tool server asks Vault for its own one-hour
-- login, a member of its group (database/creds/zta-kb-search, database/creds/zta-tickets; vault/init.sh), with
-- its own Vault identity (AppRole), so a stolen kb-search login cannot read a ticket. Without Vault (fault F10
-- mode) the servers fall back to the shared zta_app login, as before.

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_kb_reader') THEN
        CREATE ROLE zta_kb_reader NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_ticket_reader') THEN
        CREATE ROLE zta_ticket_reader NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END $$;

GRANT CONNECT ON DATABASE zta TO zta_kb_reader, zta_ticket_reader;
GRANT USAGE ON SCHEMA public TO zta_kb_reader, zta_ticket_reader;

REVOKE ALL ON tickets, ticket_comments, kb_articles, kb_space_access, app_users, audit_log, kill_switches,
    approval_queue FROM zta_kb_reader, zta_ticket_reader;
GRANT SELECT ON kb_articles TO zta_kb_reader;
GRANT SELECT ON tickets, ticket_comments TO zta_ticket_reader;
