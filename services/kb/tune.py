"""Tune KB_MIN_SIMILARITY on the real articles and the real embedding model. Read-only.

Run: python -m services.kb.tune               a table of floors and the recommended one
     python -m services.kb.tune --json        the same as JSON (docs/kb-similarity-tuning.md was made from it)

For every labelled question in services/kb/tuning_set.py it runs kb_search's own query (HYBRID_SQL: meaning and
keywords, top 5) at each candidate floor, inside the question's tenant, and counts:
  found@5      questions with a relevant article among the 5 results (what the model gets to read)
  found@1      questions whose first result is relevant
  unrelated    results that are not relevant, on average per question (noise in the model's context)
  off-topic    questions with no answer in the knowledge base that rightly get no result at all
It also reports, per question, the similarity of the best relevant article and of the best unrelated one (each
article's best chunk), which shows how far apart meaning alone can tell them.
The recommendation is the highest floor that keeps found@5 at its best, minus a safety margin of MARGIN (new
articles and new wordings land a little lower than the ones measured here). The floor only filters the meaning
half of search: keyword matches are kept whatever their similarity.
"""
from __future__ import annotations

import argparse
import json

import psycopg

from services import config, secrets
from services.mcp_servers.kb_search import HYBRID_SQL

from . import embeddings
from .tuning_set import OFF_TOPIC, QUESTIONS

MARGIN = 0.02
THRESHOLDS = [round(0.40 + 0.01 * i, 2) for i in range(41)]   # 0.40 .. 0.80

BEST_SQL = """
WITH vectors AS (
    SELECT id, embedding FROM kb_articles WHERE embedding IS NOT NULL AND embedding_model = %(model)s
    UNION ALL
    SELECT article_id, embedding FROM kb_article_chunks WHERE embedding_model = %(model)s
)
SELECT a.id, max(1 - (v.embedding <=> %(vector)s::vector)) AS similarity
FROM vectors v JOIN kb_articles a USING (id)
WHERE a.tenant = %(tenant)s AND a.doc_id IS NULL          -- curated articles, not uploads
GROUP BY a.id
"""


def similarities(conn: psycopg.Connection, tenant: str, question: str) -> dict[str, float]:
    vector = embeddings.to_pgvector(embeddings.embed_query(question))
    rows = conn.execute(BEST_SQL, {"model": embeddings.model_id(), "vector": vector, "tenant": tenant}).fetchall()
    return {r[0]: float(r[1]) for r in rows}


def search(conn: psycopg.Connection, tenant: str, question: str, vector: str, floor: float) -> list[str]:
    params = {"vector": vector, "tenant": tenant, "model": embeddings.model_id(), "query": question, "limit": 5,
              "min_similarity": floor}
    return [r[0] for r in conn.execute(HYBRID_SQL, params).fetchall()]


def measure() -> dict:
    with psycopg.connect(secrets.admin_database_url()) as conn:
        secrets.assume_owner_role(conn)   # the owner reads every section: a manager and HR together
        vectors = {q: embeddings.to_pgvector(embeddings.embed_query(q)) for _, q, *_ in QUESTIONS + OFF_TOPIC}
        best = {(t, q): similarities(conn, t, q) for t, q, *_ in QUESTIONS + OFF_TOPIC}
        if not any(best.values()):
            raise SystemExit("No article has a vector from this model yet: run python -m services.kb.index first.")
        table = []
        for floor in THRESHOLDS:
            found = {(t, q): search(conn, t, q, vectors[q], floor) for t, q, _ in QUESTIONS}
            off = [search(conn, t, q, vectors[q], floor) for t, q in OFF_TOPIC]
            table.append({
                "threshold": floor,
                "found_at_5": sum(bool(set(found[(t, q)]) & rel) for t, q, rel in QUESTIONS) / len(QUESTIONS),
                "found_at_1": sum(bool(set(found[(t, q)][:1]) & rel) for t, q, rel in QUESTIONS) / len(QUESTIONS),
                "unrelated_per_question": sum(len([a for a in found[(t, q)] if a not in rel])
                                              for t, q, rel in QUESTIONS) / len(QUESTIONS),
                "off_topic_empty": sum(not r for r in off) / len(OFF_TOPIC),
            })
        recommended_floor = round(max(r["threshold"] for r in table
                                      if r["found_at_5"] == max(x["found_at_5"] for x in table)) - MARGIN, 2)
        misses = [{"tenant": t, "question": q, "relevant": sorted(rel), "got": got}
                  for t, q, rel in QUESTIONS
                  if not set(got := search(conn, t, q, vectors[q], recommended_floor)) & rel]
    top = max(row["found_at_5"] for row in table)
    edge = max(row["threshold"] for row in table if row["found_at_5"] == top)
    return {
        "model": embeddings.model_id(), "questions": len(QUESTIONS), "off_topic_questions": len(OFF_TOPIC),
        "best_found_at_5": top, "highest_floor_keeping_it": edge, "margin": MARGIN,
        "recommended": round(edge - MARGIN, 2), "current": config.KB_MIN_SIMILARITY, "table": table,
        "missed_at_recommended": misses,
        "per_question": [{"tenant": t, "question": q, "relevant": sorted(rel),
                          "best_relevant": round(max(best[(t, q)].get(a, -1) for a in rel), 3),
                          "best_unrelated": round(max((v for a, v in best[(t, q)].items() if a not in rel),
                                                      default=-1), 3)} for t, q, rel in QUESTIONS],
        "off_topic": [{"tenant": t, "question": q, "best": round(max(best[(t, q)].values()), 3)}
                      for t, q in OFF_TOPIC],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", action="store_true", help="print the measurements as JSON")
    args = parser.parse_args()
    result = measure()
    if args.json:
        print(json.dumps(result, indent=2))
        return
    print(f"Model {result['model']}: {result['questions']} labelled questions, "
          f"{result['off_topic_questions']} off-topic questions. kb_search (meaning + keywords, top 5) at each floor:\n")
    print("floor  found@5  found@1  unrelated/question  off-topic empty")
    marks = (result["recommended"], result["highest_floor_keeping_it"], round(result["current"], 2))
    for row in result["table"]:
        if round(row["threshold"] * 100) % 5 == 0 or row["threshold"] in marks:
            print(f"{row['threshold']:.2f}   {row['found_at_5']:6.0%}  {row['found_at_1']:7.0%}  "
                  f"{row['unrelated_per_question']:18.1f}  {row['off_topic_empty']:15.0%}")
    print(f"\nHighest floor that loses no answer: {result['highest_floor_keeping_it']:.2f}; recommended (minus "
          f"{MARGIN}): {result['recommended']:.2f}; current KB_MIN_SIMILARITY: {result['current']:.2f}.")


if __name__ == "__main__":
    main()
