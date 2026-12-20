# ADR 0007: Hybrid search in Postgres with a local embedding model

Status: accepted (2026-12-15, Iteration 0-1)

## Context

Keyword search missed paraphrases; pure vector search loses exact ids; the chat provider had no embeddings API;
vectors must respect tenants.

## Decision

- pgvector in the same Postgres (RLS applies to vectors too), hybrid semantic + full-text with reciprocal
  rank fusion and a minimum similarity.
- Default embeddings: fastembed with BAAI/bge-small-en-v1.5 (ONNX, CPU); `EMBEDDING_PROVIDER=openai` for an API.
- The model id is stored with every vector, so a model change re-embeds.

## Why

No article text leaves the machine; one database, one access-control story.

## Consequences

The model files are a supply-chain input: pinned and verified since iteration 6 (ADR 0013, F13).

## Where

services/kb/, services/mcp_servers/kb_search.py
