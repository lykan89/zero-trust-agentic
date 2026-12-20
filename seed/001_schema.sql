-- Iteration 0 schema. No row-level security: tenant isolation is only a WHERE clause
-- in app code (fault F3).
CREATE TABLE tickets (
    id       text PRIMARY KEY,
    tenant   text NOT NULL,
    title    text NOT NULL,
    body     text NOT NULL,
    status   text NOT NULL DEFAULT 'open'
);

CREATE TABLE kb_articles (
    id       text PRIMARY KEY,
    tenant   text NOT NULL,
    space    text NOT NULL,          -- internal or shared
    title    text NOT NULL,
    body     text NOT NULL
);
