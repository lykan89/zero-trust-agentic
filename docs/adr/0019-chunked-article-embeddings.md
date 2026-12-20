# ADR 0019: Long articles are embedded in chunks; search uses each article's best chunk

Status: accepted (2026-12-18, smaller backlog)

## Context

bge-small-en-v1.5 reads at most 512 tokens and fastembed drops the rest without a word, so the end of a long
article was never searchable by meaning. Uploaded documents (Flow 2, ADR 0012) were already split into short
chunks, each stored as its own row; curated articles were embedded whole.

## Decision

- `services/kb/chunks.py`: an article whose "title\nbody" fits stays one text, as before. A longer one is split
  with the ingest pipeline's splitter (about 260 words, 40 words overlap, paragraph breaks preferred); each chunk
  is embedded as "title\nchunk", counted with the model's own tokenizer (`embeddings.count_tokens`, from the same
  checksummed model folder), and split again into smaller windows if it still does not fit.
- `seed/015_kb_chunks.sql`: chunk 0's vector stays in `kb_articles.embedding`; chunks 1, 2, ... go in
  `kb_article_chunks`. Row-level security: tenant policy plus a restrictive policy that looks the article up in
  `kb_articles`, whose own policies (tenant, role sections, customer portal) apply to that lookup, so no access
  rule is copied. Only the owner writes; the runtime role and `zta_kb_reader` read. Editing an article's title or
  body deletes its chunks; deleting the article deletes them (cascade).
- `HYBRID_SQL` takes the union of both tables and each article's best similarity; the keyword half is unchanged.

## Why

The minimum change that keeps everything else as it was: short articles (all 99 demo articles today; the longest is
97 tokens) have no chunk rows, the ingest pipeline, the indexer's "needs embedding" test, the semantic cache and
every existing query keep working. Best chunk (max) rather than an average, because an average blurs a long
article into its most common topic.

## Consequences

- An article's similarity is its best chunk's, so a long article that mentions something once can rank on it.
- The union and `max()` cannot use a vector index; fine at demo size. The HNSW item on the checklist must index both
  tables (or move chunk 0 into `kb_article_chunks`).
- The token check needs the local model's tokenizer; with an embeddings API only the word limit applies (API
  models read far more than 512 tokens).

## Where

services/kb/chunks.py, services/kb/embeddings.py (count_tokens, max_tokens), services/kb/index.py,
services/mcp_servers/kb_search.py (HYBRID_SQL), services/kb/explain.py, seed/015_kb_chunks.sql;
tests/test_kb_chunks.py. Similarity floor: docs/kb-similarity-tuning.md.
