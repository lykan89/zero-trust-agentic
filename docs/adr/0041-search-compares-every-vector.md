# ADR 0041: Search compares every vector, and a larger local embedding model takes over

Status: accepted (2026-12-26). The larger model is in use from the release whose signed manifest pins it.

## Context

Two things were open. kb_search ranked the right article out of its top 5 for 5 of the 55 tuning questions
(docs/kb-similarity-tuning.md), and it has no vector index, so every search compares the question with every article
of the company.

Tuning a search on 55 questions and then praising it on the same 55 proves little. So we first wrote 78 more
questions, and 12 more that nothing in the knowledge base answers, before measuring anything with them. Nothing is
tuned on these (`CHECK` in services/kb/tuning_set.py).

## Decision

- **No vector index.** Search stays exact.
- **The local embedding model becomes `BAAI/bge-base-en-v1.5`** (MIT, 208 MB, 768 numbers per text), after
  `BAAI/bge-small-en-v1.5` (67 MB, 384 numbers). Like every model it is loaded only from files that the signed
  manifest pins (ADR 0013), so the change takes effect with a release that is signed for it.
- **Every local model has its own similarity floor** (`LOCAL_MODELS` in services/config.py): 0.55 for the small one,
  0.49 for the larger one, found with the same rule. A model that nobody measured gets none.
- **Texts are embedded 8 at a time**, not 256.
- **No reranker by default**, as before (ADR 0021).

## Why no index

An index of the usual kind (HNSW) finds near neighbours without looking at every vector. It is one index for all
companies, and row-level security removes the other companies' rows only after the index has named its nearest ones.
We tried it with 20,000 made-up vectors, 18,000 of one company and 2,000 of another:

| | Exact | HNSW | HNSW that goes on looking (`iterative_scan`) |
| --- | --- | --- | --- |
| Large company: time | 13 ms | 1 ms | 1 ms |
| Large company: share of the true 20 nearest | 100% | 90% | 96% |
| Small company: time | 1.2 ms | 1 ms | 8.4 ms |
| Small company: share of the true 20 nearest | 100% | 10% | 36% |

Nobody would see a foreign article, but the small company would miss most of its own, without a word. Real texts may
do better than made-up vectors, but the reason stays: the index doesn't know who asks.

Exact search is fast enough for now. The whole query (meaning and keywords, as the tool server's own login, with its
signed note checked for each row) took 80 ms with 5,000 pieces of text and 356 ms with 20,000. The demo has 99.

**When to look again:** when one company has more than about 20,000 pieces. Then the table should be split by company
first, with an index in each part, so that no company's search ends in another's vectors.

## Why the larger model

Right article first / in the top 5, through kb_search's own query. "Empty" counts the 24 questions without an answer
that rightly got no article:

| | 55 tuning questions | 13 answer-quality questions | 78 new questions | Empty |
| --- | --- | --- | --- | --- |
| bge-small, floor 0.55 (before) | 37 / 50 | 10 / 13 | 42 / 66 | 20 |
| bge-small and the reranker MiniLM-L-6 | 42 / 51 | 9 / 12 | 52 / 66 | 20 |
| bge-small and the reranker MiniLM-L-12 | 45 / 52 | 10 / 13 | 51 / 69 | 20 |
| **bge-base, floor 0.49** | 41 / 54 | 11 / 13 | 55 / 71 | 20 |
| bge-base, floor 0.55 (the small model's) | 41 / 51 | 11 / 13 | 53 / 66 | 24 |
| gte-base, floor 0.75 | 45 / 55 | 11 / 13 | 53 / 73 | 17 |

- bge-base is better than today on all three sets, and it finds all 5 tuning questions that were missed. Counted over
  all 146 questions, 12 are found that were not, and 3 are lost ("which engineers are unassigned right now", "what
  happens after I merge my branch", "how much money do we make on each basket").
- gte-base finds a little more. It is twice as large (416 MB), and its numbers lie so close together that more
  questions without an answer get articles.
- MiniLM-L-12 orders well, but it reads the question with each of 20 articles, about a second per search here.
- Matching any word instead of all words in the keyword half gained nothing, and questions without an answer got more
  articles.

## Consequences

- An article gets its new vector when `python -m services.migrate` or `python -m services.kb.index` runs. Search uses
  only vectors of the model in use. So between the two, an old program finds by keywords only.
- The larger model needs 480 MB of memory instead of 274 MB, and about three times as long per question (86 ms instead
  of 28 ms here). The longest upload we accept, 461 pieces, takes 70 s instead of 29 s here. The page waits 300 s. A
  slow machine can come near that, so an upload's time is worth a look in the next cloud session.
- Embedding 256 pieces at once took 2.2 GB, and 8 at a time takes 0.35 GB (0.7 GB with the larger model), not slower
  (break-it log B-179).
- To change the model: `python -m services.kb.embeddings download --model NAME`, then with `EMBEDDING_MODEL=NAME`
  `python -m services.integrity sign --pin-model`, which needs the release key, then `python -m services.migrate`. The
  old model's pin stays, so going back needs no new signature.
- Not compared: the rerankers of Jina, whose files could not be downloaded here, and models behind an API, which would
  get every article (ADR 0032).
