-- Iteration 4: run supervisor (kill switch), hash-chained audit trail, durable approval queue.
-- Closes F9. services/db.py runs this file again at API startup, so an older database is upgraded in place.
--
-- The runtime role zta_app may add rows to all three tables, never rewrite history:
--   kill_switches   insert, and mark one lifted (only the lifted_* columns)
--   audit_log       insert only; a trigger refuses UPDATE, DELETE and TRUNCATE for every role, the
--                   owner included (the owner can still drop the trigger first: the hash chain then
--                   shows the edit, which is what tests/attacks/test_iteration4_supervisor.py checks)
--   approval_queue  insert and delete (an approval is answered once)
-- Row-level security keeps each tenant's rows to itself, like tickets.

-- ------------------------------------------------------------------ kill switch
CREATE TABLE IF NOT EXISTS kill_switches (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant      text NOT NULL,
    scope       text NOT NULL CHECK (scope IN ('conversation', 'user', 'tenant')),
    username    text,            -- user scope: who; conversation scope: whose conversation
    thread_id   text,            -- conversation scope: tenant:user:conversation_id
    token_id    uuid,            -- conversation scope: the access token the run last acted with (revoked)
    reason      text NOT NULL CHECK (length(reason) BETWEEN 1 AND 500),
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
    lifted_by   text,
    lifted_at   timestamptz,
    CHECK (scope <> 'user' OR username IS NOT NULL),
    CHECK (scope <> 'conversation' OR thread_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS kill_switches_tenant ON kill_switches (tenant, created_at);

REVOKE ALL ON kill_switches FROM zta_app;
GRANT SELECT, INSERT (tenant, scope, username, thread_id, token_id, reason, created_by) ON kill_switches TO zta_app;
GRANT UPDATE (lifted_by, lifted_at) ON kill_switches TO zta_app;

ALTER TABLE kill_switches ENABLE ROW LEVEL SECURITY;
ALTER TABLE kill_switches NO FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON kill_switches;
DROP POLICY IF EXISTS tenant_read ON kill_switches;
CREATE POLICY tenant_read ON kill_switches FOR SELECT
    USING (tenant = current_setting('app.tenant_id', true));
DROP POLICY IF EXISTS press ON kill_switches;
CREATE POLICY press ON kill_switches FOR INSERT
    WITH CHECK (tenant = current_setting('app.tenant_id', true)
                AND created_by = current_setting('app.user_id', true));   -- pressed in your own name
DROP POLICY IF EXISTS lift ON kill_switches;
CREATE POLICY lift ON kill_switches FOR UPDATE
    USING (tenant = current_setting('app.tenant_id', true))
    WITH CHECK (tenant = current_setting('app.tenant_id', true)
                AND lifted_by = current_setting('app.user_id', true));     -- lifted in your own name
-- The policy decides who may press it (OPA rule may_kill); the database only keeps tenants apart.

-- ------------------------------------------------------------------ audit trail (hash chain per tenant)
-- hash = SHA-256 of prev_hash + the row's canonical JSON (services/audit.py). The first row of a tenant
-- chains from 64 zeros. Editing, deleting or reordering any row breaks every hash after it.
CREATE TABLE IF NOT EXISTS audit_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant      text NOT NULL,
    seq         bigint NOT NULL,
    at          timestamptz NOT NULL,
    actor       text NOT NULL,          -- the user the event is about, or "system"
    agent_id    text,
    thread_id   text,
    event       text NOT NULL,          -- run.start, tool.decision, tool.result, approval.answer, run.end, ...
    detail      jsonb NOT NULL DEFAULT '{}'::jsonb,   -- ids, verdicts, counts and digests: never raw content
    prev_hash   text NOT NULL,
    hash        text NOT NULL,
    UNIQUE (tenant, seq)
);

CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % refused', TG_OP;
END $$;
DROP TRIGGER IF EXISTS audit_log_append_only ON audit_log;
CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();
DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log;
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

REVOKE ALL ON audit_log FROM zta_app;
GRANT SELECT, INSERT (tenant, seq, at, actor, agent_id, thread_id, event, detail, prev_hash, hash) ON audit_log TO zta_app;

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log NO FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON audit_log;
CREATE POLICY tenant_isolation ON audit_log
    USING (tenant = current_setting('app.tenant_id', true))
    WITH CHECK (tenant = current_setting('app.tenant_id', true));

-- ------------------------------------------------------------------ approvals waiting for someone else
-- Moved out of the API's memory: a team lead's approval now survives an API restart, like the paused
-- conversation itself (Postgres checkpointer). requester is the SecurityContext of the person who asked
-- (no token in it).
CREATE TABLE IF NOT EXISTS approval_queue (
    approval_id      uuid PRIMARY KEY,
    tenant           text NOT NULL,
    thread_id        text NOT NULL,
    conversation_id  uuid NOT NULL,
    mode             text NOT NULL,
    requester        jsonb NOT NULL,
    stage            text NOT NULL,
    approval         jsonb NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON approval_queue FROM zta_app;
GRANT SELECT, INSERT, DELETE ON approval_queue TO zta_app;

ALTER TABLE approval_queue ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_queue NO FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON approval_queue;
CREATE POLICY tenant_isolation ON approval_queue
    USING (tenant = current_setting('app.tenant_id', true))
    WITH CHECK (tenant = current_setting('app.tenant_id', true));
