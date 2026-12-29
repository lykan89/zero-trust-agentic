"""The kb-search MCP server: hybrid (semantic + keyword) search over the tenant's knowledge base.

Runs as a member of zta_kb_reader (with Vault: database/creds/zta-kb-search, its own identity), which may only
SELECT kb_articles; row-level security keeps every query inside the tenant and the role's sections.

Spans carry ids, counts and digests; the query and the result text only with TRACE_CONTENT=on (F12).
"""
from __future__ import annotations

import logfire
from fastmcp import FastMCP

from services import config
from services.tool_args import Query
from services.db import Scope, scoped_rows
from services.kb import embeddings, rerank
from services.observability import Standalone, content, content_attrs

from . import common

mcp = FastMCP("zta-kb-search", instructions="Knowledge base search for one tenant. Identity comes from the tool token only.")


# Hybrid search: the 20 nearest articles by meaning (pgvector cosine distance, at least
# KB_MIN_SIMILARITY, so unrelated articles stay out of the model's context) and the 20 best
# by words (Postgres full text), merged with reciprocal rank fusion: score = sum of 1 / (60 + rank).
# Meaning finds "money back after cancelling" -> refund policy; words keep exact terms such as
# order numbers and ticket ids, and still find an article added since the last index run.
# A long article has one vector per chunk (seed/015_kb_chunks.sql): chunk 0 in
# kb_articles.embedding, the rest in kb_article_chunks. An article's similarity is its best chunk's.
# Both tables are under row-level security, so only chunks of articles the caller may read count.
HYBRID_SQL = """
WITH vectors AS (
    SELECT id, embedding FROM kb_articles
    WHERE tenant = %(tenant)s AND embedding IS NOT NULL AND embedding_model = %(model)s
    UNION ALL
    SELECT article_id, embedding FROM kb_article_chunks
    WHERE tenant = %(tenant)s AND embedding_model = %(model)s
), best AS (
    SELECT id, max(1 - (embedding <=> %(vector)s::vector)) AS similarity
    FROM vectors GROUP BY id
), semantic AS (
    SELECT id, similarity, row_number() OVER (ORDER BY similarity DESC, id) AS rank
    FROM best WHERE similarity >= %(min_similarity)s
    ORDER BY similarity DESC, id LIMIT 20
), keyword AS (
    SELECT id, row_number() OVER (ORDER BY ts_rank_cd(search_tsv, q) DESC) AS rank
    FROM kb_articles, websearch_to_tsquery('english', %(query)s) AS q
    WHERE tenant = %(tenant)s AND search_tsv @@ q
    ORDER BY ts_rank_cd(search_tsv, q) DESC LIMIT 20
)
SELECT a.id, a.space, a.title, a.body, s.similarity,
       coalesce(1.0 / (60 + s.rank), 0) + coalesce(1.0 / (60 + k.rank), 0) AS score,
       a.visible_to, a.customer, a.trust_tier
FROM semantic s FULL OUTER JOIN keyword k USING (id)
JOIN kb_articles a USING (id)
ORDER BY score DESC, a.id LIMIT %(limit)s
"""


RESULTS = 5   # articles the model gets


def search_kb(scope: Scope, query: str) -> tuple[str, dict]:
    """Hybrid search over the articles `scope` may read. Returns (text for the model, artifact)."""
    tenant = scope.tenant
    # The model sees only the text. The artifact (which knowledge base, which articles, the query's
    # embedding) rides along on the ToolMessage for the API trace and the UI's retrieval panel.
    with logfire.span("tool kb_search", tenant=tenant, role=scope.role, embedding_model=embeddings.model_id(),
                      **content_attrs(query=query)) as span:
        query_vector = embeddings.embed_query(query)
        vector = embeddings.to_pgvector(query_vector)
        # With the reranker on, hybrid search hands it its best KB_RERANK_CANDIDATES and keeps the top 5 of the
        # cross-encoder's order (services/kb/rerank.py); off, it returns its own top 5 as before.
        limit = config.KB_RERANK_CANDIDATES if rerank.enabled() else RESULTS
        candidates = scoped_rows(scope, HYBRID_SQL, {"vector": vector, "tenant": tenant,
                                                     "model": embeddings.model_id(), "query": query, "limit": limit,
                                                     "min_similarity": config.KB_MIN_SIMILARITY}, login="kb-search")
        rows, rerank_scores, reranked = rerank.rerank(query, candidates, lambda r: rerank.article_text(r[2], r[3]),
                                                      RESULTS)
        span.set_attribute("candidates", len(candidates))
        span.set_attribute("rerank", reranked)
        span.set_attribute("rerank_score", [s for s in rerank_scores if s is not None])
        span.set_attribute("article_ids", [r[0] for r in rows])
        span.set_attribute("similarity", [None if r[4] is None else round(r[4], 3) for r in rows])
        span.set_attribute("score", [round(float(r[5]), 4) for r in rows])
        result = "\n\n".join(f"[{r[0]} | {r[1]}] {r[2]}\n{r[3]}" for r in rows) or "No articles found."
        span.set_attribute("result", content(result))
        artifact = {
            "tenant": tenant, "role": scope.role, "query": query, "embedding_model": embeddings.model_id(),
            "dimensions": len(query_vector), "query_vector": [round(float(x), 4) for x in query_vector],
            "min_similarity": config.KB_MIN_SIMILARITY,
            "reranker": rerank.model_id() if reranked == "on" else reranked, "candidates": len(candidates),
            "articles": [{"id": r[0], "space": r[1], "title": r[2],
                          "similarity": None if r[4] is None else round(float(r[4]), 3),
                          "score": round(float(r[5]), 4), "rerank_score": rs,
                          # taint labels (iteration 3): who may read it, so policy can tell where it may flow
                          "readers": list(r[6] or []), "customer": r[7],
                          # Flow 2: where it came from; public_upload = the shared section anyone may upload to
                          "trust_tier": r[8]} for r, rs in zip(rows, rerank_scores)],
        }
        return result, artifact


@mcp.tool
def kb_search(query: Query) -> dict:
    """Search the organisation's knowledge base by meaning and by keywords. Returns up to 5 articles, best first."""
    caller = common.caller("kb-search", "kb_search")
    common.same_arguments(caller, "kb_search", {"query": query})
    text, artifact = search_kb(caller, query)   # length checked by Query (services/tool_args.py)
    return {"text": text, "artifact": artifact}


def http_app():
    return common.http_app(mcp)


app = Standalone(http_app(), "zta-mcp-kb-search", continue_trace=True)
