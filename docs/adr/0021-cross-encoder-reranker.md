# ADR 0021: A small local cross-encoder reranks knowledge base search results

Status: accepted, off by default after the first measurement (2026-12-20); a stronger model was compared on 2026-12-26
and stays off too (below)

## Context

Hybrid search (ADR 0007) scores the question and each article separately: one vector each for meaning, and shared
words for the keyword half, merged by rank. An article that shares words with the question can then outrank the one
that answers it. The similarity tuning found 5 of 55 questions ranked out of the top 5 this way
(docs/kb-similarity-tuning.md), and the first DeepEval run (docs/eval-results.md) found the right article in 3rd or
4th place for three questions ("Late delivery on 4 October" above "Delivery times and order tracking" for "where is
my food, it is late"), with contextual precision 0.82 in react mode.

## Decision

- services/kb/rerank.py: a cross-encoder reads the question and each candidate article together and scores how well
  the article answers it. kb_search asks hybrid search for its best `KB_RERANK_CANDIDATES` (20), reorders them by
  that score and keeps the top 5. Plan mode uses the same search, so it gets it too (so did the A2A researcher, until ADR 0026).
- Model: `Xenova/ms-marco-MiniLM-L-6-v2` (MiniLM, 6 layers, trained on MS MARCO question-passage pairs, ONNX, about
  90 MB, Apache-2.0), run on the CPU with fastembed, which the embedding model already uses. No key, and no article
  text leaves the machine.
- Supply chain (F13, ADR 0013): its files are pinned in the signed manifest like the embedding model's
  (`sign --pin-model` now pins both, sub-folders included: the model is `onnx/model.onnx`). Pinned files that fail a
  checksum make search refuse in enforce mode. An unpinned model is never loaded: search keeps the hybrid order and
  logs why, because worse ranking is safe and a missing reranker must not take search down. Other load failures
  do the same, with a 5-minute back-off.
- Settings `KB_RERANK` (off by default, see Measurement), `KB_RERANK_MODEL`, `KB_RERANK_MODEL_PATH`, `KB_RERANK_CANDIDATES` (5 to 50), checked
  at startup (ADR 0018). The search artifact (trace, admin retrieval panel) shows each article's `rerank_score`, the
  reranker and how many candidates it saw.
- `python -m services.kb.rerank download` fetches the files without loading them; `python -m services.kb.rerank
  compare` ranks the 55 tuning questions with and without the reranker (found@1, found@5, MRR@5).

## Why

- A cross-encoder is the standard fix for "found but ranked low" and needs no change to the index, the embeddings
  or the similarity floor. A larger embedding model would mean re-embedding, re-tuning the floor and a bigger
  download, for a smaller gain on ranking.
- Asking the chat model to rerank would send every candidate article to the provider and add a model call to every
  search; the local model runs on the CPU with no extra model call.
- MiniLM-L-6 is the smallest of fastembed's rerankers that is trained for question answering in English; the demo
  articles are short, so its 512-token window is enough (title plus the first 1,500 characters).

## Consequences

- Access is unchanged: the reranker only reorders what row-level security already returned
  (tests/test_kb_rerank.py checks it never shows an article the user may not read).
- The similarity floor still decides what is a candidate; off-topic questions still get "No articles found".
- Article text written to manipulate ranking now has a second model to aim at. It can only move articles the
  reader may see anyway; the labels, OPA and the renderer still decide what the agent may do with them.
- The model is downloaded on the PC (Hugging Face is not reachable from the cloud workspace) and pinned there or
  from the downloaded files.

## Measurement, 2026-12-20

MiniLM-L-6 pinned from the PC's download (revision a09144355adeed5f58c8ed011d209bf8ee5a1fec), measured in the cloud
workspace against the demo articles with the local embedding model (hybrid search's 20 best, then reranked):

| Question set | Order | found@1 | found@5 | MRR@5 |
| --- | --- | --- | --- | --- |
| 55 tuning questions | hybrid | 37 | 50 | 0.766 |
| 55 tuning questions | reranked | 42 | 51 | 0.823 |
| 14 DeepEval questions + 3 planner-style late-order queries | hybrid | 10 | 16 of 17 | 0.710 |
| same | reranked | 9 | 14 of 17 | 0.647 |

The reranker helps the tuning set but not the questions it was added for. For "where is my food, it is late" it
scores every candidate as irrelevant (-9.8 to -11.4) and keeps "Payment methods" and "Missing or wrong items" on
top, pushing kb-130 from 5th to out of the top 5. Fusing the two orders (reciprocal rank fusion of the hybrid and the
reranked rank) lands in between and still loses kb-130 there. So `KB_RERANK` is off by default and the pin stays in
the manifest. Next: compare a stronger cross-encoder that fits the same files (`download --model
Xenova/ms-marco-MiniLM-L-12-v2` or `jinaai/jina-reranker-v1-turbo-en`, about 120 to 150 MB); bge-reranker-base
(1 GB) cannot be copied into the cloud workspace and would be measured on the PC.

## A stronger model, 2026-12-26

`Xenova/ms-marco-MiniLM-L-12-v2` (12 layers) against the same candidates, and 78 new questions that nothing was tuned on
(services/kb/tuning_set.py, `CHECK`). Right article first / in the top 5:

| Order | 55 tuning questions | 13 answer-quality questions | 78 new questions |
| --- | --- | --- | --- |
| hybrid | 37 / 50 | 10 / 13 | 42 / 66 |
| MiniLM-L-6 | 42 / 51 | 9 / 12 | 52 / 66 |
| MiniLM-L-12 | 45 / 52 | 10 / 13 | 51 / 69 |
| hybrid with the larger embedding model, no reranker | 41 / 54 | 11 / 13 | 55 / 71 |

MiniLM-L-12 loses nothing on the answer-quality questions, but it reads the question with 20 articles, about 48 ms
each on this machine, so a second per search. A larger embedding model finds more and costs less (ADR 0041), and with
it MiniLM-L-6 adds nothing. So the reranker stays off. Jina's models could not be downloaded here and are not
compared.

## Where

services/kb/rerank.py, services/mcp_servers/kb_search.py, services/integrity.py (pins), services/config.py
(KB_RERANK_*), .env.example; tests/test_kb_rerank.py. Results: docs/eval-results.md, docs/kb-similarity-tuning.md.
