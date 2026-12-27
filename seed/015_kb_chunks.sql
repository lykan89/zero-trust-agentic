-- Long knowledge base articles are embedded in chunks.
--
-- The embedding model (bge-small-en-v1.5) reads at most 512 tokens and drops the rest without saying so, so the
-- end of a long article was never searchable by meaning. The indexer (services/kb/index.py) now splits an
-- article whose text does not fit into windows of about 260 words (services/kb/chunks.py, the same splitter as
-- the ingest pipeline), each checked against the model's real tokenizer:
--   - chunk 0's vector stays in kb_articles.embedding, as before (most articles have only chunk 0);
--   - chunks 1, 2, ... go in this table, one vector each.
-- kb_search takes, for each article, its best-matching chunk (services/mcp_servers/kb_search.py, HYBRID_SQL).
--
-- Row-level security: a chunk is visible exactly when its article is. The policy looks the article up in
-- kb_articles, whose own policies (tenant, role sections, customer portal) apply to that lookup, so no rule is
-- copied here. Uploaded documents (Flow 2) are already split into short chunks of their own and never need this.
-- services/db.py runs this file at API startup and the indexer runs it too, so an older database is upgraded.

CREATE TABLE IF NOT EXISTS kb_article_chunks (
    article_id      text NOT NULL REFERENCES kb_articles (id) ON DELETE CASCADE,
    ordinal         int  NOT NULL CHECK (ordinal >= 1),       -- 0 is kb_articles.embedding
    tenant          text NOT NULL,
    embedding       vector NOT NULL,
    embedding_model text NOT NULL,
    PRIMARY KEY (article_id, ordinal)
);
CREATE INDEX IF NOT EXISTS kb_article_chunks_tenant ON kb_article_chunks (tenant, embedding_model);

ALTER TABLE kb_article_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE kb_article_chunks NO FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation ON kb_article_chunks;
CREATE POLICY tenant_isolation ON kb_article_chunks
    USING (tenant = current_setting('app.tenant_id', true));

DROP POLICY IF EXISTS article_visible ON kb_article_chunks;
CREATE POLICY article_visible ON kb_article_chunks AS RESTRICTIVE
    USING (EXISTS (SELECT 1 FROM kb_articles a WHERE a.id = article_id));

-- Readers: the API's runtime role and the kb-search tool server's group. Nobody but the owner (the indexer)
-- writes; deleting an article deletes its chunks (ON DELETE CASCADE).
DO $$
DECLARE r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['zta_app', 'zta_kb_reader'] LOOP
        IF EXISTS (SELECT FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('REVOKE ALL ON kb_article_chunks FROM %I', r);
            EXECUTE format('GRANT SELECT ON kb_article_chunks TO %I', r);
        END IF;
    END LOOP;
END $$;

-- An edited article loses its chunk vectors too (003's trigger clears chunk 0), so the next index run splits
-- and embeds the new text.
CREATE OR REPLACE FUNCTION kb_articles_clear_chunks() RETURNS trigger AS $$
BEGIN
    IF NEW.title IS DISTINCT FROM OLD.title OR NEW.body IS DISTINCT FROM OLD.body THEN
        DELETE FROM kb_article_chunks WHERE article_id = OLD.id;
    END IF;
    RETURN NULL;
END $$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER kb_articles_clear_chunks
    AFTER UPDATE OF title, body ON kb_articles
    FOR EACH ROW EXECUTE FUNCTION kb_articles_clear_chunks();
