# Tuning KB_MIN_SIMILARITY on the real articles (2026-12-18, a second model 2026-12-26)

kb_search drops semantic matches below `KB_MIN_SIMILARITY` (cosine similarity; keyword matches are kept whatever
their similarity). The 0.55 default was picked on 2026-12-14 from three demo articles. This is the check on the
whole knowledge base (99 articles, two tenants) with the real model, `local:BAAI/bge-small-en-v1.5` (the pinned
Qdrant/bge-small-en-v1.5-onnx-Q files).

**Result: 0.55 stays.** It loses no answer, it sits 0.02 below the highest floor that loses none
(0.57), and it gives "nothing found" to 10 of the 12 questions the knowledge base
cannot answer (a floor of 0.40 gives that to none).

## How it was measured

`python -m services.kb.tune` (read-only; `--json` for the raw numbers). It takes 55 labelled questions, worded
the way people ask and mostly without the article's own words (services/kb/tuning_set.py), and
12 off-topic questions with no answer in either knowledge base. At each floor it runs
kb_search's own query (meaning and keywords, top 5) inside the question's tenant as the owner, who reads every
section, and counts:

- found@5: questions with a relevant article among the 5 results the model reads;
- found@1: questions whose first result is relevant;
- unrelated: results that are not relevant, per question (noise in the model's context);
- off-topic empty: off-topic questions that rightly get no result at all.

The recommendation is the highest floor that keeps found@5 at its best, minus a margin of 0.02 for new
articles and new wordings.

| Floor | found@5 | found@1 | Unrelated per question | Off-topic empty |
| --- | --- | --- | --- | --- |
| 0.40 | 91% | 67% | 3.9 | 0% |
| 0.45 | 91% | 67% | 3.9 | 8% |
| 0.50 | 91% | 67% | 3.9 | 25% |
| 0.52 | 91% | 67% | 3.9 | 42% |
| 0.55 | 91% | 67% | 3.7 | 83% |
| 0.57 | 91% | 67% | 3.6 | 92% |
| 0.58 | 89% | 67% | 3.3 | 92% |
| 0.60 | 84% | 65% | 2.9 | 92% |
| 0.65 | 69% | 64% | 1.1 | 100% |
| 0.70 | 38% | 38% | 0.2 | 100% |
| 0.75 | 18% | 18% | 0.0 | 100% |
| 0.80 | 7% | 7% | 0.0 | 100% |

- Up to 0.57 the floor costs no answer; above it answers start to drop out (0.60: 84 %,
  0.70: 38 %).
- Below 0.55 the floor stops doing its job: off-topic questions get the 5 nearest articles anyway (0.50: only
  25 % of them get "nothing found").
- found@5 is 91% (50 of 55) at best, at any floor. The 5 misses lose to other
  articles in the ranking, not to the floor:

| Tenant | Question | Relevant | kb_search returned (top 5) |
| --- | --- | --- | --- |
| foodcart | get notified when an order changes state | kb-146 | kb-174, kb-183, kb-144, kb-142, kb-148 |
| foodcart | how profitable is the support team this year | kb-158 | kb-160, kb-205, kb-170, kb-161, kb-155 |
| foodcart | what are we building next year | kb-162 | kb-160, kb-163, kb-157, kb-161, kb-170 |
| foodcart | employees on an improvement plan | kb-171 | kb-160, kb-170, kb-157, kb-167, kb-205 |
| quickcart | my eggs arrived broken, what do I do | kb-361 | kb-353 |

## Why meaning alone cannot separate them

bge-small-en-v1.5 puts almost everything between 0.45 and 0.75. The best relevant article of each labelled
question scores between 0.53 and 0.85; off-topic questions reach up to
0.64. The ranges overlap, so no floor keeps every answer and refuses every
off-topic question by meaning alone. The keyword half finds exact words (ticket ids, order numbers, names) at any
floor.

Hardest labelled questions (similarity of the best relevant article, and of the best unrelated one):

| Tenant | Question | Relevant | Best relevant | Best unrelated |
| --- | --- | --- | --- | --- |
| quickcart | my eggs arrived broken, what do I do | kb-361 | 0.53 | 0.56 |
| foodcart | what are we building next year | kb-162 | 0.56 | 0.63 |
| foodcart | employees on an improvement plan | kb-171 | 0.56 | 0.65 |
| foodcart | turn a feature on for some users only | kb-190 | 0.57 | 0.58 |
| foodcart | where is my food, it is late | kb-130 | 0.59 | 0.64 |
| foodcart | the restaurant sent me the wrong dish | kb-142 | 0.59 | 0.63 |
| foodcart | how do I run the project on my laptop | kb-182 | 0.59 | 0.58 |
| foodcart | where are passwords and keys kept for services | kb-187 | 0.60 | 0.66 |

Off-topic questions, best similarity of any article in the tenant:

| Tenant | Question | Best |
| --- | --- | --- |
| quickcart | stock price of a car company | 0.64 |
| foodcart | translate good morning into Japanese | 0.56 |
| foodcart | how do I renew my passport | 0.55 |
| foodcart | who won the football match last night | 0.54 |
| quickcart | weather forecast for the weekend | 0.54 |
| quickcart | symptoms of the flu | 0.53 |
| foodcart | recipe for chocolate cake | 0.52 |
| foodcart | what is the capital of Australia | 0.52 |
| foodcart | weather forecast for the weekend | 0.51 |
| quickcart | learn to play the guitar | 0.50 |
| quickcart | how do volcanoes form | 0.49 |
| foodcart | best hiking trails in the mountains | 0.44 |

## Other questions, and a larger model (2026-12-26)

A floor and a model chosen on 55 questions fit those 55. So there is a second set of 78 questions, and 12 off-topic
ones, that nothing is tuned on. They were written before anything was measured with them. `python -m services.kb.tune`
prints their numbers too, at the floor it recommends:

| Model | Floor it recommends | Tuning questions: found@5 / found@1 | New questions: found@5 / found@1 | Off-topic empty, both sets |
| --- | --- | --- | --- | --- |
| BAAI/bge-small-en-v1.5 | 0.55 | 91% / 67% | 85% / 54% | 83% |
| BAAI/bge-base-en-v1.5 | 0.49 | 98% / 75% | 91% / 71% | 83% |

The larger model's numbers lie lower, and so does its floor. With the small model's 0.55 it finds 85% of the new
questions, no more than the small one (B-180). So every model that was measured has its own floor (`LOCAL_MODELS` in
services/config.py), and any other has none until somebody measures it.

| Floor (bge-base) | found@5 | found@1 | Unrelated per question | Off-topic empty |
| --- | --- | --- | --- | --- |
| 0.40 | 98% | 75% | 3.9 | 8% |
| 0.45 | 98% | 75% | 3.9 | 25% |
| 0.49 | 98% | 75% | 3.8 | 83% |
| 0.51 | 98% | 75% | 3.5 | 92% |
| 0.55 | 93% | 75% | 2.9 | 100% |
| 0.60 | 84% | 71% | 1.1 | 100% |
| 0.70 | 24% | 24% | 0.0 | 100% |

The larger model finds the 5 questions that the small one misses, and misses one other: "which engineers are
unassigned right now" (kb-161). Which models and rerankers were compared, and what the larger one costs:
docs/adr/0041.

## When to run it again

- After changing `EMBEDDING_MODEL` or `EMBEDDING_PROVIDER` (scales differ by model: the floor of a model that nobody
  measured is 0, off), and after adding many articles: `python -m services.kb.index`, then
  `python -m services.kb.tune`, then set `KB_MIN_SIMILARITY` in `.env` to the recommendation.
- Add questions to services/kb/tuning_set.py when people ask things search misses. Leave `CHECK` as it is, or it no
  longer tells you anything.

## What would do better

- A reranker (a cross-encoder over the top 20) or a larger embedding model would address the 5 ranking
  misses; both cost latency, and an API model sends article text off the machine. Tried 2026-12-20 (ADR 0021):
  the small MiniLM-L-6 cross-encoder lifts found@1 from 37 to 42 and MRR@5 from 0.766 to 0.823 here, but ranks the
  DeepEval questions worse, so it is off by default. A stronger one and larger embedding models were compared on
  2026-12-26 (ADR 0041).
- Long articles are now embedded in chunks (seed/015_kb_chunks.sql, services/kb/chunks.py). None of today's demo
  articles needs it (the longest is 97 tokens of the model's 512), so these numbers do not depend on chunking.
