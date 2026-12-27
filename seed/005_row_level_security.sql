-- Iteration 1, step 2: tenant isolation inside Postgres (row-level security). Closes F3.
--
-- The app's tools no longer connect as the owner. They connect as zta_app, a role that
-- is not a superuser, cannot bypass RLS, owns nothing and may only read. Before each query the
-- app sets app.tenant_id for that one transaction, from the signed-in user's token. The policies
-- below then hide every row of any other tenant, whatever the SQL says. No tenant set: no rows.
--
-- The owner (app) keeps running migrations and the knowledge base indexer; row-level security
-- does not hold for a table's owner. Shared static credentials stay fault F10 until Vault (iteration 5).
-- services/db.py runs this file again at API startup, so an older database is upgraded in place.

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_app') THEN
        CREATE ROLE zta_app LOGIN PASSWORD 'zta_app'
            NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END $$;

GRANT CONNECT ON DATABASE zta TO zta_app;
GRANT USAGE ON SCHEMA public TO zta_app;
REVOKE ALL ON tickets, kb_articles, app_users FROM zta_app;
GRANT SELECT ON tickets, kb_articles TO zta_app;
-- The API edge looks people up by the username in their token before a tenant is set for the request, so
-- app_users has no tenant policy. Only the columns that check needs are readable (no passwords are kept here).
GRANT SELECT (username, tenant, role, display_name, disabled) ON app_users TO zta_app;

ALTER TABLE tickets ENABLE ROW LEVEL SECURITY;
ALTER TABLE tickets NO FORCE ROW LEVEL SECURITY;       -- not for the owner: migrations and the indexer (seed/022)
ALTER TABLE kb_articles ENABLE ROW LEVEL SECURITY;
ALTER TABLE kb_articles NO FORCE ROW LEVEL SECURITY;

-- current_setting(..., true) is NULL when app.tenant_id was never set, and '' after a transaction
-- that set it ends: neither equals a tenant, so a forgotten tenant returns nothing (fails closed).
DROP POLICY IF EXISTS tenant_isolation ON tickets;
CREATE POLICY tenant_isolation ON tickets
    USING (tenant = current_setting('app.tenant_id', true))
    WITH CHECK (tenant = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS tenant_isolation ON kb_articles;
CREATE POLICY tenant_isolation ON kb_articles
    USING (tenant = current_setting('app.tenant_id', true))
    WITH CHECK (tenant = current_setting('app.tenant_id', true));
