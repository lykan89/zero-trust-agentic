-- B-148 (2026-12-26, findings 7 and 21 of the audit): the other logins work for one company at a time too.
--
-- Since 020 the kb-search and tickets logins must show the API's signed note (tenant, role, user, who it is for, until
-- when). The gateway, web-researcher, the upload pipeline and the count of web searches still named their company
-- themselves. So a taken-over gateway could read the other company's kill switches and add to its audit trail, and the
-- upload login could read its quarantined texts and delete its articles. Now each of them needs a note as well:
--
--   zta_gateway      the note "gateway" in every tool token (claim gateway_proof)
--   zta_researcher   the note "web-researcher" in the delegation token (services/auth/agent_tokens.py)
--   zta_ingest       the note "ingest", which services/ingest/pipeline.py asks for right before it writes
--   zta_web_search   the note "web" in the web_search token; take_web_search() counts for the company in it
--
-- An audit row of the gateway or the researcher must also name the person in the note as its actor.
--
-- Not covered: zta_app, the API's login, which vouches for people; and zta_approval_consumer, which can only spend a
-- grant whose random id, company, person, tool and arguments it already knows (017). Why this way: docs/adr/0034.
-- services/db.py runs this file again in every migration.

GRANT EXECUTE ON FUNCTION proven_scope(text) TO zta_gateway, zta_researcher, zta_ingest;

-- As in 020: rows are compared with the note itself, inside a function so that Postgres can't merge it with the older
-- rule (B-149); (SELECT ...) asks once per query; and a policy TO a group role also holds for its members, the logins
-- that Vault makes. Without WITH CHECK, USING also decides what may be written.
DROP POLICY IF EXISTS scope_proven_gateway ON kill_switches;
CREATE POLICY scope_proven_gateway ON kill_switches AS RESTRICTIVE TO zta_gateway
    USING (tenant_in_scope((SELECT proven_scope('gateway')), tenant));
DROP POLICY IF EXISTS scope_proven_researcher ON kill_switches;
CREATE POLICY scope_proven_researcher ON kill_switches AS RESTRICTIVE TO zta_researcher
    USING (tenant_in_scope((SELECT proven_scope('web-researcher')), tenant));

CREATE OR REPLACE FUNCTION audit_row_in_scope(scope text[], p_tenant text, p_actor text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = public, pg_temp AS $$ SELECT p_tenant = scope[1] AND p_actor = scope[3] $$;

DROP POLICY IF EXISTS scope_proven_gateway ON audit_log;
CREATE POLICY scope_proven_gateway ON audit_log AS RESTRICTIVE TO zta_gateway
    USING (tenant_in_scope((SELECT proven_scope('gateway')), tenant))
    WITH CHECK (audit_row_in_scope((SELECT proven_scope('gateway')), tenant, actor));
DROP POLICY IF EXISTS scope_proven_researcher ON audit_log;
CREATE POLICY scope_proven_researcher ON audit_log AS RESTRICTIVE TO zta_researcher
    USING (tenant_in_scope((SELECT proven_scope('web-researcher')), tenant))
    WITH CHECK (audit_row_in_scope((SELECT proven_scope('web-researcher')), tenant, actor));

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['kb_articles', 'kb_documents', 'ingest_quarantine', 'ingest_findings'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS scope_proven_ingest ON %I', t);
        EXECUTE format($p$CREATE POLICY scope_proven_ingest ON %I AS RESTRICTIVE TO zta_ingest
                        USING (tenant_in_scope((SELECT proven_scope('ingest')), tenant))$p$, t);
    END LOOP;
END $$;

-- The only way to count a web search (019): true and one more if the company in the note still has room today, else
-- false. One statement, so two searches at the same moment cannot both take the last place.
CREATE OR REPLACE FUNCTION take_web_search(p_limit integer)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    company text := (proven_scope('web'))[1];
    today date := (clock_timestamp() AT TIME ZONE 'UTC')::date;
BEGIN
    IF p_limit < 1 THEN
        RETURN false;
    END IF;
    DELETE FROM web_search_days WHERE tenant = company AND day < today - 30;
    INSERT INTO web_search_days AS d (tenant, day, used) VALUES (company, today, 1)
        ON CONFLICT (tenant, day) DO UPDATE SET used = d.used + 1 WHERE d.used < p_limit;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION take_web_search(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION take_web_search(integer) TO zta_web_search, zta_app;
