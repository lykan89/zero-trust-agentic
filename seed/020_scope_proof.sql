-- F36 (2026-12-23): a tool server's database login works for one person at a time, not for whoever it names.
--
-- Row-level security reads the tenant, role and user from app.tenant_id, app.role and app.user_id, and every login may
-- set those itself. So a taken-over tickets or kb-search server could simply say it works for the other company, and
-- Postgres believed it. Now these two logins must also show a scope proof, which only the API can get:
--
--   1. The API has checked the person's sign-in. When it makes the 60-second tool token it asks scope_proof() for a
--      signed note "tenant, role, user, this tool server, until then" and puts it into the token (claim "scope_proof").
--   2. The tool server hands the note to Postgres with its request (app.scope_proof, services/db.py).
--   3. proven_scope() checks the signature, the server and the time, and the policies below compare each row with the
--      tenant, role and user in the note.
--
-- The rows are compared with the note itself, not with app.tenant_id "after checking that it matches the note": a login
-- can change its settings in the middle of a query (set_config in a WHERE, SET between two FETCHes), after the check.
-- For the same reason one policy asks proven_scope() once and uses that one answer for the tenant, the role and the
-- user: with two notes in hand, the tenant of one can't be combined with the role of the other.
--
-- The signature is an HMAC with a key that is made here and that no login can read: not the tool servers, and not the
-- API, which can only call scope_proof(). These policies come on top of those of 005 to 008 (AS RESTRICTIVE).
-- What is left: a taken-over server can still read what the people it is serving in that minute may read.
-- The API's own login (zta_app) is not covered: it is the one that vouches for people. Without Vault (fault F10 mode)
-- the tool servers use that login too, so there no note is asked for. Why this way: docs/adr/0029.
-- services/db.py runs this file again in every migration; the key is kept.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS scope_proof_key (
    only_one  boolean PRIMARY KEY DEFAULT true CHECK (only_one),
    key       bytea NOT NULL CHECK (length(key) = 32)
);
REVOKE ALL ON scope_proof_key FROM PUBLIC, zta_app, zta_kb_reader, zta_ticket_reader;
INSERT INTO scope_proof_key (key) VALUES (gen_random_bytes(32)) ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION scope_mac(p_note bytea) RETURNS bytea
LANGUAGE sql STABLE SET search_path = public, pg_temp AS $$ SELECT hmac(p_note, key, 'sha256') FROM scope_proof_key $$;
REVOKE ALL ON FUNCTION scope_mac(bytea) FROM PUBLIC;

-- "<note>.<signature>", both in hex. The note is a JSON list, which keeps its parts apart whatever they contain.
CREATE OR REPLACE FUNCTION scope_proof(p_tenant text, p_role text, p_user text, p_server text, p_seconds int)
RETURNS text LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    note bytea;
BEGIN
    IF coalesce(p_tenant, '') = '' OR coalesce(p_role, '') = '' OR coalesce(p_user, '') = ''
        OR coalesce(p_server, '') = '' OR p_seconds IS NULL OR p_seconds NOT BETWEEN 1 AND 3700 THEN
        RAISE EXCEPTION 'a scope proof needs a tenant, a role, a user, a tool server and a lifetime of 1 to 3700 s'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    note := convert_to(jsonb_build_array(p_tenant, p_role, p_user, p_server,
                                         ceil(extract(epoch FROM clock_timestamp())) + p_seconds)::text, 'UTF8');
    RETURN encode(note, 'hex') || '.' || encode(scope_mac(note), 'hex');
END $$;
REVOKE ALL ON FUNCTION scope_proof(text, text, text, text, int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION scope_proof(text, text, text, text, int) TO zta_app;

-- {tenant, role, user} of the note in app.scope_proof, or an error: "no rows" would look like "ticket not found".
-- Both signatures are hashed before they are compared, so the time that takes says nothing about the right one.
CREATE OR REPLACE FUNCTION proven_scope(p_server text)
RETURNS text[] LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    parts text[] := regexp_match(current_setting('app.scope_proof', true), '^((?:[0-9a-f]{2})+)\.([0-9a-f]{64})$');
    note jsonb;
BEGIN
    IF parts IS NOT NULL AND sha256(decode(parts[2], 'hex')) = sha256(scope_mac(decode(parts[1], 'hex'))) THEN
        note := convert_from(decode(parts[1], 'hex'), 'UTF8')::jsonb;
        IF note->>3 = p_server AND (note->>4)::numeric >= extract(epoch FROM clock_timestamp()) THEN
            RETURN ARRAY[note->>0, note->>1, note->>2];
        END IF;
    END IF;
    RAISE EXCEPTION 'no valid scope proof for %', p_server USING ERRCODE = 'insufficient_privilege';
END $$;
REVOKE ALL ON FUNCTION proven_scope(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION proven_scope(text) TO zta_kb_reader, zta_ticket_reader;

-- The same rules as 006 and 007, for a proven scope {tenant, role, user}. Both sets must let a row through, so a rule
-- that is changed in only one place shows less, never more; tests/attacks/test_tool_servers.py compares the two.
CREATE OR REPLACE FUNCTION ticket_in_scope(scope text[], p_tenant text, p_customer text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = public, pg_temp AS $$
    SELECT p_tenant = scope[1] AND (scope[2] IN ('manager', 'tl', 'developer')
                                    OR (scope[2] = 'customer' AND p_customer = scope[3]))
$$;
CREATE OR REPLACE FUNCTION article_in_scope(scope text[], p_tenant text, p_visible_to text[], p_customer text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = public, pg_temp AS $$
    SELECT p_tenant = scope[1] AND scope[2] = ANY (p_visible_to)
        AND (p_customer IS NULL OR scope[2] <> 'customer' OR p_customer = scope[3])
$$;

CREATE OR REPLACE FUNCTION tenant_in_scope(scope text[], p_tenant text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = public, pg_temp AS $$ SELECT p_tenant = scope[1] $$;

-- The comparison with the note has to be inside a function, and one that Postgres can't unfold (it never unfolds a
-- function with SET). Written out, "tenant = the setting" (005) and "tenant = the note" are merged: the planner checks
-- once per query that the setting equals the note, and then compares the rows with the setting only, which a login may
-- change in the middle of the query (B-149).
--
-- (SELECT ...) makes Postgres ask once per query, not once per row. A policy TO a group role also applies to the
-- group's members, the short-lived logins that Vault makes. Comments and chunks are visible with their ticket or
-- article only (008, 015: a lookup under that table's own policies), so here the tenant is enough.
DROP POLICY IF EXISTS scope_proven ON tickets;
CREATE POLICY scope_proven ON tickets AS RESTRICTIVE TO zta_ticket_reader
    USING (ticket_in_scope((SELECT proven_scope('tickets')), tenant, customer));
DROP POLICY IF EXISTS scope_proven ON ticket_comments;
CREATE POLICY scope_proven ON ticket_comments AS RESTRICTIVE TO zta_ticket_reader
    USING (tenant_in_scope((SELECT proven_scope('tickets')), tenant));
DROP POLICY IF EXISTS scope_proven ON kb_articles;
CREATE POLICY scope_proven ON kb_articles AS RESTRICTIVE TO zta_kb_reader
    USING (article_in_scope((SELECT proven_scope('kb-search')), tenant, visible_to, customer));
DROP POLICY IF EXISTS scope_proven ON kb_article_chunks;
CREATE POLICY scope_proven ON kb_article_chunks AS RESTRICTIVE TO zta_kb_reader
    USING (tenant_in_scope((SELECT proven_scope('kb-search')), tenant));
