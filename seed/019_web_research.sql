-- Web research (docs/adr/0026): the daily count of searches, and the database roles of the two new processes.
-- services/db.py runs this file again in every migration.
--
--   web_search_days    how many searches each organisation started on a day (UTC). No question, no page, no person.
--   take_web_search()  the only way to count (SECURITY DEFINER), in seed/023.
--   zta_web_search     the web tool server: may call take_web_search() and touch no table.
--   zta_researcher     web-researcher as its own process (VAULT_IDENTITY=researcher): reads the kill switches and
--                      appends audit rows, like zta_gateway (seed/016). No table with company data.
--
-- Group roles that cannot log in. With Vault on, Vault makes short-lived members (database/creds/zta-web,
-- database/creds/zta-researcher; vault/init.sh). Without Vault (fault F10 mode) both use the shared zta_app login.

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_web_search') THEN
        CREATE ROLE zta_web_search NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_researcher') THEN
        CREATE ROLE zta_researcher NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS web_search_days (
    tenant  text NOT NULL,
    day     date NOT NULL,
    used    integer NOT NULL CHECK (used >= 0),
    PRIMARY KEY (tenant, day)
);

GRANT CONNECT ON DATABASE zta TO zta_web_search, zta_researcher;
GRANT USAGE ON SCHEMA public TO zta_web_search, zta_researcher;

REVOKE ALL ON web_search_days FROM zta_app, zta_web_search, zta_researcher;
REVOKE ALL ON tickets, ticket_comments, kb_articles, kb_space_access, app_users, audit_log, kill_switches,
    approval_queue, approval_grants FROM zta_web_search, zta_researcher;
GRANT SELECT ON kill_switches TO zta_researcher;
GRANT SELECT (tenant, seq, hash), INSERT (tenant, seq, at, actor, agent_id, thread_id, event, detail, prev_hash, hash,
    key_id) ON audit_log TO zta_researcher;   -- reads the end of the chain, not what it says

-- Until 2026-12-26 this function took the company from its caller. seed/023 has the one that asks for proof.
DROP FUNCTION IF EXISTS take_web_search(text, integer);
