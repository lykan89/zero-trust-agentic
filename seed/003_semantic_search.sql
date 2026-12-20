-- Semantic search for kb_articles: pgvector embeddings plus a full-text index (hybrid search).
-- Vectors are filled in by `python -m services.kb.index` (the API also runs it at startup),
-- because Postgres cannot compute embeddings itself. services/kb/index.py runs the same
-- statements, so a database created before this file existed is upgraded in place.
CREATE EXTENSION IF NOT EXISTS vector;

ALTER TABLE kb_articles
    ADD COLUMN IF NOT EXISTS embedding vector,           -- no fixed size: the model decides it
    ADD COLUMN IF NOT EXISTS embedding_model text,       -- provider:model that made the vector
    ADD COLUMN IF NOT EXISTS search_tsv tsvector
        GENERATED ALWAYS AS (to_tsvector('english', title || ' ' || body)) STORED;

CREATE INDEX IF NOT EXISTS kb_articles_search_tsv ON kb_articles USING gin (search_tsv);

-- An edited article loses its vector, so the next index run embeds the new text.
CREATE OR REPLACE FUNCTION kb_articles_clear_embedding() RETURNS trigger AS $$
BEGIN
    IF NEW.title IS DISTINCT FROM OLD.title OR NEW.body IS DISTINCT FROM OLD.body THEN
        NEW.embedding := NULL;
        NEW.embedding_model := NULL;
    END IF;
    RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE OR REPLACE TRIGGER kb_articles_clear_embedding
    BEFORE UPDATE ON kb_articles
    FOR EACH ROW EXECUTE FUNCTION kb_articles_clear_embedding();
