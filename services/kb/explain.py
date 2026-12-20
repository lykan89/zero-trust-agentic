"""Show how kb_search sees a question, using the real rows in Postgres. Read-only.

Run: python -m services.kb.explain "How long does a refund take?"
     python -m services.kb.explain "salary sheet" --tenant quickcart

Prints the question's vector (the first few of its numbers), how close in meaning each
stored article is (cosine similarity, from pgvector's <=> operator), and what kb_search
itself would return for that tenant (meaning and keywords merged).
"""
import argparse

import psycopg

from services import config, secrets
from services.agent.tools import HYBRID_SQL

from . import embeddings

# Each article's best chunk (a long article has several vectors; seed/015_kb_chunks.sql).
SIMILARITY_SQL = """
WITH vectors AS (
    SELECT id, embedding FROM kb_articles WHERE embedding IS NOT NULL AND embedding_model = %(model)s
    UNION ALL
    SELECT article_id, embedding FROM kb_article_chunks WHERE embedding_model = %(model)s
)
SELECT a.id, a.tenant, a.title, max(1 - (v.embedding <=> %(vector)s::vector)) AS similarity
FROM vectors v JOIN kb_articles a USING (id)
GROUP BY a.id, a.tenant, a.title
ORDER BY similarity DESC
"""


def bar(x: float, width: int = 30) -> str:
    n = max(0, min(width, round(x * width)))
    return "#" * n + "." * (width - n)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("question")
    parser.add_argument("--tenant", default="foodcart")
    args = parser.parse_args()

    vector = embeddings.embed_query(args.question)
    params = {"vector": embeddings.to_pgvector(vector), "model": embeddings.model_id(), "tenant": args.tenant,
              "query": args.question, "limit": 5, "min_similarity": config.KB_MIN_SIMILARITY}
    with psycopg.connect(secrets.admin_database_url()) as conn:
        secrets.assume_owner_role(conn)
        rows = conn.execute(SIMILARITY_SQL, params).fetchall()
        found = conn.execute(HYBRID_SQL, params).fetchall()

    print(f"Question: {args.question!r} (tenant {args.tenant})")
    print(f"Its vector: {len(vector)} numbers from {embeddings.model_id()}. First six: "
          + ", ".join(f"{x:+.4f}" for x in vector[:6]))
    if not rows:
        print("\nNo article has a vector from this model yet: run python -m services.kb.index first.")
        return

    print(f"\nCloseness in meaning (1 = same meaning; kb_search keeps {config.KB_MIN_SIMILARITY} and above):")
    for article_id, tenant, title, similarity in rows:
        if tenant != args.tenant:
            note = "other tenant, filtered out"
        elif similarity >= config.KB_MIN_SIMILARITY:
            note = "close enough"
        else:
            note = "too far, dropped"
        print(f"  {article_id:8} {bar(similarity)} {similarity:.3f}  {title[:32]:32}  {note}")

    print("\nkb_search returns (meaning and keywords merged, best first):")
    for article_id, _, title, _, similarity, score, *_ in found:
        meaning = "no meaning match" if similarity is None else f"similarity {similarity:.3f}"
        print(f"  {article_id:8} {title[:32]:32}  {meaning}, score {float(score):.4f}")
    if not found:
        print("  nothing: no article is close enough in meaning, and none shares the words")


if __name__ == "__main__":
    main()
