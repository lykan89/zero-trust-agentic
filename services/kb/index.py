"""Embed knowledge base articles into pgvector.

Run: python -m services.kb.index            embed articles that have no vector yet
     python -m services.kb.index --rebuild  embed every article again

The API runs index_articles() at startup, so after `docker compose up -d` this only needs
running by hand when articles are added or edited while the API is up. It also creates the
vector column if the database predates seed/003_semantic_search.sql, and the chunk table
(seed/015_kb_chunks.sql).

A long article is embedded in chunks (services/kb/chunks.py): chunk 0's vector goes in
kb_articles.embedding, the others in kb_article_chunks; search uses each article's best chunk.
"""
import argparse
from pathlib import Path

import logfire
import psycopg

from services import db, secrets

from . import chunks, embeddings

SEED = Path(__file__).resolve().parents[2] / "seed"
SCHEMA_SQL = (SEED / "003_semantic_search.sql").read_text(encoding="utf-8")
CHUNKS_SQL = (SEED / "015_kb_chunks.sql").read_text(encoding="utf-8")


def ensure_schema(conn: psycopg.Connection) -> None:
    # As the owner, which may not add an extension: postgres/roles.sql did, and CREATE EXTENSION IF NOT EXISTS then
    # does nothing (ADR 0033).
    conn.execute(SCHEMA_SQL)
    conn.execute(CHUNKS_SQL)
    db.limit_the_apis_login(conn)   # 015 gives it the article pieces again


def index_articles(rebuild: bool = False) -> int:
    """Embeds every article whose vector is missing or came from another model. Returns how many."""
    model = embeddings.model_id()
    with logfire.span("kb index: embed articles with {model}", model=model, rebuild=rebuild) as span:
        with psycopg.connect(secrets.admin_database_url()) as conn:
            secrets.assume_owner_role(conn)
            ensure_schema(conn)
            where = "" if rebuild else "WHERE embedding IS NULL OR embedding_model IS DISTINCT FROM %s"
            # Both forms of the condition are written above.
            # nosemgrep: sql-from-text
            rows = conn.execute(f"SELECT id, tenant, title, body FROM kb_articles {where} ORDER BY id",
                                () if rebuild else (model,)).fetchall()
            texts = [chunks.article_texts(title, body) for _, _, title, body in rows]
            flat = embeddings.embed_documents([t for article in texts for t in article])
            at = 0
            for (article_id, tenant, _, _), article in zip(rows, texts):
                vectors, at = flat[at:at + len(article)], at + len(article)
                conn.execute("UPDATE kb_articles SET embedding = %s::vector, embedding_model = %s WHERE id = %s",
                             (embeddings.to_pgvector(vectors[0]), model, article_id))
                conn.execute("DELETE FROM kb_article_chunks WHERE article_id = %s", (article_id,))
                for ordinal, vector in enumerate(vectors[1:], start=1):
                    conn.execute("INSERT INTO kb_article_chunks (article_id, ordinal, tenant, embedding, "
                                 "embedding_model) VALUES (%s, %s, %s, %s::vector, %s)",
                                 (article_id, ordinal, tenant, embeddings.to_pgvector(vector), model))
        span.set_attribute("chunked", {r[0]: len(t) for r, t in zip(rows, texts) if len(t) > 1})
        span.set_attribute("embedded", [r[0] for r in rows])
        return len(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rebuild", action="store_true", help="embed every article again")
    args = parser.parse_args()
    from services import observability

    observability.setup("zta-index")
    count = index_articles(rebuild=args.rebuild)
    print(f"Embedded {count} article(s) with {embeddings.model_id()}.")


if __name__ == "__main__":
    main()
