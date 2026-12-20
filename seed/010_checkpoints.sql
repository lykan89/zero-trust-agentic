-- Iteration 4: conversations saved in Postgres (langgraph-checkpoint-postgres), with row-level security.
-- services/agent/checkpoint.py creates the saver's own tables first (PostgresSaver.setup(), as the
-- superuser), then runs this file. On Postgres's first start (docker-entrypoint-initdb.d) the tables do not
-- exist yet, so it does nothing then.
--
-- The saver's tables have no tenant column; the thread id is "tenant:user:conversation_id", built by the
-- API from the verified token. The runtime role zta_app reads and writes a checkpoint row only when that
-- prefix matches app.tenant_id and app.user_id, which TenantScopedSaver sets from the run's
-- SecurityContext before every statement. A bug that builds someone else's thread id finds nothing, and
-- cannot write there either. starts_with, not LIKE: "_" in a username is a LIKE wildcard.

DO $$
DECLARE
    t text;
    owner_prefix constant text := $p$starts_with(thread_id, current_setting('app.tenant_id', true) || ':' || current_setting('app.user_id', true) || ':')$p$;
BEGIN
    IF to_regclass('public.checkpoints') IS NULL THEN
        RETURN;   -- the saver has not created its tables yet
    END IF;
    GRANT SELECT, INSERT, UPDATE, DELETE ON checkpoints, checkpoint_blobs, checkpoint_writes TO zta_app;
    GRANT SELECT ON checkpoint_migrations TO zta_app;
    FOREACH t IN ARRAY ARRAY['checkpoints', 'checkpoint_blobs', 'checkpoint_writes'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS owner_only ON %I', t);
        EXECUTE format('CREATE POLICY owner_only ON %I USING (%s) WITH CHECK (%s)', t, owner_prefix, owner_prefix);
    END LOOP;
END $$;
