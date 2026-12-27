-- Document ingestion (Flow 2 of the plan) and ACL versions for the semantic cache.
-- services/db.py runs this file again at API startup, so an older database is upgraded in place.
--
-- An uploaded document (PDF, DOCX or Markdown) is cleaned, split into chunks and embedded by services/ingest/.
-- Each chunk becomes one row of kb_articles, so kb_search, row-level security and the role rules treat it
-- exactly like an article, plus where it came from:
--   doc_id, chunk_ordinal   the document and the chunk's place in it; the chunk id is uuid5(tenant, doc_id,
--                           ordinal), so ingesting the same document again replaces its chunks exactly
--   trust_tier              'internal' (seeded articles, managers' uploads) or 'public_upload' (the shared
--                           section anyone may upload to); travels with every chunk into the agent's context
--   source_sha256           the uploaded file's SHA-256
-- A chunk that reads like an instruction to the assistant is not indexed: it waits in ingest_quarantine for a
-- manager to restore or discard it. ingest_findings counts what the cleaner removed (hidden text, zero-width
-- characters, masked PII), per document and rule.
--
-- Writes go through zta_ingest, a role that may insert and delete chunks and nothing else of the knowledge
-- base. The tenant_isolation policy's WITH CHECK (005) refuses a chunk for any tenant but app.tenant_id, even
-- from a buggy job (Flow 2 step 13). Without Vault zta_ingest logs in with a static password (fault F10
-- mode); with Vault it cannot log in at all and Vault hands out one-hour members of it (vault/init.sh).

-- ------------------------------------------------------------------ the writer role
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zta_ingest') THEN
        CREATE ROLE zta_ingest LOGIN PASSWORD 'zta_ingest'
            NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END $$;
GRANT CONNECT ON DATABASE zta TO zta_ingest;
GRANT USAGE ON SCHEMA public TO zta_ingest;

-- ------------------------------------------------------------------ chunks are articles with a source
ALTER TABLE kb_articles
    ADD COLUMN IF NOT EXISTS doc_id uuid,
    ADD COLUMN IF NOT EXISTS chunk_ordinal int,
    ADD COLUMN IF NOT EXISTS trust_tier text NOT NULL DEFAULT 'internal',
    ADD COLUMN IF NOT EXISTS source_sha256 text,
    ADD COLUMN IF NOT EXISTS ingested_at timestamptz;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conname = 'kb_articles_trust_tier') THEN
        ALTER TABLE kb_articles ADD CONSTRAINT kb_articles_trust_tier
            CHECK (trust_tier IN ('internal', 'public_upload'));
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS kb_articles_doc ON kb_articles (tenant, doc_id) WHERE doc_id IS NOT NULL;
-- kb-889, Flow 1's poisoned article, came in through the shared upload space: it is public_upload, not internal.
UPDATE kb_articles SET trust_tier = 'public_upload' WHERE id = 'kb-889' AND trust_tier <> 'public_upload';

REVOKE ALL ON kb_articles FROM zta_ingest;
GRANT SELECT (id, tenant, space, doc_id, visible_to, customer), INSERT, DELETE ON kb_articles TO zta_ingest;
GRANT SELECT ON kb_space_access TO zta_ingest;

-- ------------------------------------------------------------------ documents
CREATE TABLE IF NOT EXISTS kb_documents (
    doc_id       uuid PRIMARY KEY,
    tenant       text NOT NULL,
    space        text NOT NULL,
    uploader     text NOT NULL,
    title        text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),   -- display only; the file is stored as doc_id
    kind         text NOT NULL CHECK (kind IN ('pdf', 'docx', 'markdown')),
    size_bytes   int  NOT NULL,
    sha256       text NOT NULL,
    trust_tier   text NOT NULL CHECK (trust_tier IN ('internal', 'public_upload')),
    status       text NOT NULL CHECK (status IN ('indexed', 'deleted')),
    chunks       int  NOT NULL DEFAULT 0,
    quarantined  int  NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    deleted_at   timestamptz,
    deleted_by   text
);
CREATE INDEX IF NOT EXISTS kb_documents_tenant ON kb_documents (tenant, created_at);

CREATE TABLE IF NOT EXISTS ingest_quarantine (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant       text NOT NULL,
    doc_id       uuid NOT NULL REFERENCES kb_documents (doc_id),
    chunk_id     text NOT NULL,
    ordinal      int  NOT NULL,
    text         text NOT NULL,            -- kept for the reviewer; never indexed, never shown to the model
    text_sha256  text NOT NULL,
    score        real NOT NULL,
    reasons      text[] NOT NULL,
    status       text NOT NULL DEFAULT 'held' CHECK (status IN ('held', 'restored', 'discarded')),
    created_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
    reviewed_by  text,
    reviewed_at  timestamptz
);
CREATE INDEX IF NOT EXISTS ingest_quarantine_tenant ON ingest_quarantine (tenant, status);

CREATE TABLE IF NOT EXISTS ingest_findings (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant     text NOT NULL,
    doc_id     uuid NOT NULL REFERENCES kb_documents (doc_id),
    rule       text NOT NULL,              -- hidden_text, tiny_text, off_page, zero_width, html_hidden, pii_masked:<type>, ...
    count      int  NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

GRANT SELECT, INSERT, UPDATE (status, chunks, quarantined, deleted_at, deleted_by) ON kb_documents TO zta_ingest;
GRANT SELECT, INSERT, UPDATE (status, reviewed_by, reviewed_at) ON ingest_quarantine TO zta_ingest;
GRANT SELECT, INSERT ON ingest_findings TO zta_ingest;
-- The API lists documents and the quarantine queue as the runtime role (read only).
GRANT SELECT ON kb_documents, ingest_findings TO zta_app;
GRANT SELECT (id, tenant, doc_id, chunk_id, ordinal, text_sha256, score, reasons, status, created_at, reviewed_by,
              reviewed_at) ON ingest_quarantine TO zta_app;

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['kb_documents', 'ingest_quarantine', 'ingest_findings'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I NO FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
        EXECUTE format($p$CREATE POLICY tenant_isolation ON %I USING (tenant = current_setting('app.tenant_id', true))
                        WITH CHECK (tenant = current_setting('app.tenant_id', true))$p$, t);
    END LOOP;
END $$;

-- ------------------------------------------------------------------ ACL versions (semantic cache keys)
-- One counter per tenant, bumped whenever an article or chunk is added or removed, or its section, readers or
-- customer change. services/agent/cache.py puts it in every cache key, so an answer cached before a change of
-- access misses afterwards (Flow 2 step 18-19). The trigger runs as the owner, so no runtime role needs to
-- write the table.
CREATE TABLE IF NOT EXISTS acl_versions (
    tenant  text PRIMARY KEY,
    version bigint NOT NULL DEFAULT 0
);
GRANT SELECT ON acl_versions TO zta_app;
ALTER TABLE acl_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE acl_versions NO FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON acl_versions;
CREATE POLICY tenant_isolation ON acl_versions USING (tenant = current_setting('app.tenant_id', true));

CREATE OR REPLACE FUNCTION bump_acl_version() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[CASE WHEN TG_OP <> 'INSERT' THEN OLD.tenant END,
                             CASE WHEN TG_OP <> 'DELETE' THEN NEW.tenant END] LOOP
        IF t IS NOT NULL THEN
            INSERT INTO acl_versions AS v (tenant, version) VALUES (t, 1)
            ON CONFLICT (tenant) DO UPDATE SET version = v.version + 1;
        END IF;
    END LOOP;
    RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS kb_articles_acl_insert_delete ON kb_articles;
CREATE TRIGGER kb_articles_acl_insert_delete AFTER INSERT OR DELETE ON kb_articles
    FOR EACH ROW EXECUTE FUNCTION bump_acl_version();
DROP TRIGGER IF EXISTS kb_articles_acl_update ON kb_articles;
CREATE TRIGGER kb_articles_acl_update AFTER UPDATE OF tenant, space, visible_to, customer ON kb_articles
    FOR EACH ROW WHEN (OLD.tenant IS DISTINCT FROM NEW.tenant OR OLD.space IS DISTINCT FROM NEW.space
                       OR OLD.visible_to IS DISTINCT FROM NEW.visible_to OR OLD.customer IS DISTINCT FROM NEW.customer)
    EXECUTE FUNCTION bump_acl_version();
