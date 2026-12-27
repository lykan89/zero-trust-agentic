-- B-155, B-156 (2026-12-26, findings 10 and 15 of the audit): an approval is used up by whichever tool it was for, and a
-- call of a run has one approval.
--
-- 017 let the email server spend an approval. The approval of a program or of a web search was written into the token and
-- never spent, so whoever held the token could repeat the call until it ran out. The gateway now spends it before it
-- forwards the call (services/gateway/main.py), with the function of 017 and no right to read or change the table.
--
-- And when the API stopped after an email had gone out but before the run was saved, the request was open again: a second
-- yes made a second approval, and a second email. Now an approval names its run, and there is one per call of a run:
--   - a new answer replaces an approval that nobody used (the first try stopped before the action);
--   - after one that was used there is none: the agent says that it may have happened already.
-- services/db.py runs this file again in every migration. Why this way: docs/adr/0036.

GRANT EXECUTE ON FUNCTION consume_approval(uuid, text, text, text, text) TO zta_gateway;

ALTER TABLE approval_grants ADD COLUMN IF NOT EXISTS run_id text;               -- the run's own id (supervisor.open_run)
UPDATE approval_grants SET run_id = approval_id::text WHERE run_id IS NULL;     -- from before: each its own run
ALTER TABLE approval_grants ALTER COLUMN run_id SET NOT NULL;
ALTER TABLE approval_grants ADD COLUMN IF NOT EXISTS replaced boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX IF NOT EXISTS approval_grants_one_per_call
    ON approval_grants (tenant, username, thread_id, run_id, call_id) WHERE NOT replaced;
GRANT INSERT (run_id) ON approval_grants TO zta_app;    -- not replaced: only the function below sets it

-- Two answers at the same moment: the index lets one of them in. An approval that is being spent right now is locked by
-- consume_approval(); once it is used it isn't replaced, and the new one isn't let in.
CREATE OR REPLACE FUNCTION replace_unused_approval() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    UPDATE approval_grants SET replaced = true, expires_at = least(expires_at, clock_timestamp())
        WHERE tenant = NEW.tenant AND username = NEW.username AND thread_id = NEW.thread_id AND run_id = NEW.run_id
            AND call_id = NEW.call_id AND used_at IS NULL AND NOT replaced;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION replace_unused_approval() FROM PUBLIC;
DROP TRIGGER IF EXISTS one_approval_per_call ON approval_grants;    -- after approvers_checked (017): by name
CREATE TRIGGER one_approval_per_call BEFORE INSERT ON approval_grants FOR EACH ROW
    EXECUTE FUNCTION replace_unused_approval();
