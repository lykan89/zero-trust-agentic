-- The owner of the tables is no superuser any more, as on Amazon RDS (ADR 0033, B-145).
-- services/db.py runs this file again in every migration, after every group role has been made.
--
-- 1. Vault's own login (postgres/roles.sql) may hand out each group role, and has none of its rights. Whoever has its
--    password can still make a login with them: that is Vault's work, and the reason to keep the password in Vault.
-- 2. Row-level security does not hold for the owner of a table, nor for a superuser or BYPASSRLS. It used to be forced
--    on the owner too (005 to 015), which never had an effect, since the owner was a superuser; a plain owner would
--    see no article at all, and the indexer would embed nothing and report success. So what counts is that no role a
--    request runs as is the owner, a superuser or a BYPASSRLS role, or can become one (a member may, with SET ROLE;
--    every role counts as a member of itself): if one is, the migration stops here and nothing is changed.

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['zta_app', 'zta_ingest', 'zta_kb_reader', 'zta_ticket_reader', 'zta_gateway',
                             'zta_approval_consumer', 'zta_web_search', 'zta_researcher'] LOOP
        IF EXISTS (SELECT FROM pg_roles p WHERE (p.rolsuper OR p.rolbypassrls) AND pg_has_role(r, p.oid, 'MEMBER'))
            OR EXISTS (SELECT FROM pg_class c WHERE (c.relrowsecurity OR c.relnamespace = 'public'::regnamespace)
                       AND pg_has_role(r, c.relowner, 'MEMBER')) THEN
            RAISE EXCEPTION 'row-level security would not hold for %: it owns a table, can become the owner, or may bypass it', r;
        END IF;
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_vault') THEN   -- not in a volume from before this file
            EXECUTE format('GRANT %I TO zta_vault WITH ADMIN TRUE, INHERIT FALSE, SET FALSE', r);
        END IF;
    END LOOP;
END $$;
