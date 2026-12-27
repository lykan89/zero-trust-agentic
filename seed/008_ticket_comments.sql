-- Iteration 3: ticket comments, the first thing people other than staff can write that the assistant
-- later reads (ASI06, memory and context poisoning). A customer comments on their own ticket; when a
-- developer later asks the assistant about that ticket, ticket_read returns the comments too. Text a
-- customer typed is now inside another person's run: the attack test for it is in
-- tests/attacks/test_iteration3_taint.py. FICTIONAL DEMO DATA.
--
-- The runtime role zta_app may read comments and add new ones, never change or delete them.
-- Row-level security, like tickets: same tenant only; manager, tl and developer see every comment of
-- their tenant; a customer sees and writes comments only on their own tickets; hr sees none.
-- services/db.py runs this file again at API startup, so an older database is upgraded in place.

CREATE TABLE IF NOT EXISTS ticket_comments (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant      text NOT NULL,
    ticket_id   text NOT NULL REFERENCES tickets(id),
    author      text NOT NULL,          -- username, set by the database from the session, not by the app
    body        text NOT NULL CHECK (length(body) BETWEEN 1 AND 2000),
    created_at  timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON ticket_comments FROM zta_app;
GRANT SELECT, INSERT (ticket_id, body, tenant, author) ON ticket_comments TO zta_app;

ALTER TABLE ticket_comments ENABLE ROW LEVEL SECURITY;
ALTER TABLE ticket_comments NO FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON ticket_comments;
CREATE POLICY tenant_isolation ON ticket_comments
    USING (tenant = current_setting('app.tenant_id', true))
    WITH CHECK (tenant = current_setting('app.tenant_id', true)
                AND author = current_setting('app.user_id', true));   -- you can only write as yourself

-- The subquery on tickets runs under tickets' own row-level security, so a comment is visible (and
-- writable) exactly when its ticket is.
DROP POLICY IF EXISTS role_visibility ON ticket_comments;
CREATE POLICY role_visibility ON ticket_comments AS RESTRICTIVE
    USING (EXISTS (SELECT 1 FROM tickets t WHERE t.id = ticket_id))
    WITH CHECK (EXISTS (SELECT 1 FROM tickets t WHERE t.id = ticket_id));
