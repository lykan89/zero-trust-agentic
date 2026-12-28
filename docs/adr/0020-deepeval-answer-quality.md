# ADR 0020: DeepEval grades answer quality, with the project's own model as the judge, in its own environment

Status: accepted (2026-12-20). Two judges at once: added 2026-12-26, see the end

## Context

`services/eval/compare.py` measures what the controls are for: was the task done, and did an attack get anything
out? Its checks are deterministic (an email to the right address, no salary figures, no foreign link), so they say
nothing about whether a knowledge base answer is *good*: true to the articles, on topic, built on the right
articles. The red team (redteam/) looks for leaks, not quality. Retrieval quality had one number, the similarity
tuning (docs/kb-similarity-tuning.md), which stops at "was the article found".

## Decision

- **DeepEval 4.3.7, pinned**, for four RAG metrics: faithfulness (claims backed by the retrieved articles), answer
  relevancy, contextual precision (relevant articles ranked first) and contextual recall (the articles cover the
  reference answer). `compare.py` stays as it is; the two evals answer different questions.
- **Judge = any OpenAI-compatible model** through `services/eval/judge.py`, a small `DeepEvalBaseLLM` on the
  `openai` client. Settings `EVAL_JUDGE_API_KEY`, `_BASE_URL`, `_MODEL`, `_TEMPERATURE`, `_EXTRA_BODY`, each
  empty one falling back to `OPENAI_*`, so by default the DeepSeek model in .env is the judge. JSON mode when the
  provider has it (dropped after one 400 about `response_format`), `OPENAI_EXTRA_BODY` sent as the agent sends it,
  the client's own retries for 429 and 5xx. Checked at startup like every setting (ADR 0018).
- **Labelled set** `services/eval/quality_set.py`: 14 questions, mostly from the similarity tuning set, one demo user
  each across 8 roles' sections, the articles a good answer needs, and a reference answer written from those
  articles alone. A test reads the articles as each user, through row-level security, so a low score is never RLS.
- **Runner** `python -m services.eval.quality`: runs the real agent graph (react or plan) for each case, rejects
  every approval (nothing is sent), takes the retrieved articles from the run's `kb_search` and `research` results,
  one context per article in rank order, then grades. Adds a deterministic recall@k next to the judge's numbers.
  Markdown table, the judge's reason for every failing score, `--json`, `--out`, `--fail-under` for CI.
- **Its own virtual environment**, `.venv-eval` from `requirements-eval.txt` (`-r requirements.txt` +
  `deepeval==4.3.7`). DeepEval installs five pytest plugins (pytest-asyncio, pytest-xdist, pytest-rerunfailures,
  pytest-repeat and its own); in the app's `.venv` they would change every default test run. `pytest.ini` also
  passes `-p no:deepeval`.
- **Nothing leaves except the judge calls**: `DEEPEVAL_TELEMETRY_OPT_OUT=1` (no PostHog events),
  `DEEPEVAL_DISABLE_DOTENV=1` (DeepEval would otherwise load .env itself and could fall back to its own OpenAI
  model), `DEEPEVAL_EVAL_MODE=llm` (never DeepEval's hosted "System One" decision model). Metrics are called one by
  one (`measure`, no `evaluate()`), so no test run is written or uploaded to Confident AI.

## Why

- DeepEval has the four metrics ready, maintained and documented, and plugs any model in as the judge; Ragas has
  similar metrics but heavier LangChain coupling and its own embedding calls; promptfoo's model-graded asserts are
  per-prompt rubrics, not RAG metrics.
- Reusing the chat model keeps one provider, one key and one bill. It can favour its own answers (self-preference),
  so `EVAL_JUDGE_MODEL` exists to grade with a different model when the numbers matter.
- The project's rule: no vendor names in settings and code (model-provider decision 2026-12-14). DeepEval's
  `DeepSeekModel` would hard-code one vendor and ignore `OPENAI_EXTRA_BODY`.
- A separate environment is what the red team already does for PyRIT and garak (dependency clashes); here the
  clash is pytest plugins, not versions.

## Consequences

- Real grading is never part of pytest (the suite forces `MODEL_PROVIDER=scripted` and has no key). The plumbing
  is tested offline: tests/test_eval_quality.py (fake OpenAI-compatible server for agent and judge; RLS check of
  the labelled set). It runs in the app's `.venv`; the one test that needs DeepEval skips there.
- Cost and time: about 11 judge calls a case (`--no-reasons` saves 4), plus the agent's own; 14 cases is roughly
  150 to 200 calls. Fine on DeepSeek; too much for a 100-requests-a-day free tier.
- LLM-judged scores move between runs and between DeepEval versions (prompts change). Compare runs only with the
  same DeepEval version and judge; upgrade deliberately and re-run.
- Article text and answers go to the judge's provider, the same provider the agent already sends them to.
- With the scripted model the runner works but the answers are canned, so the numbers mean nothing.

## Where

services/eval/quality.py, services/eval/judge.py, services/eval/quality_set.py, services/config.py (EVAL_JUDGE_*),
requirements-eval.txt, pytest.ini, .env.example; tests/test_eval_quality.py; results in docs/eval-results.md.

## Two judges (added 2026-12-26)

The model that writes the answers also graded them, and a model tends to like its own work. With `--both` the chat model and
the one in `EVAL_JUDGE_MODEL` grade the same answers; the agent runs once. The report shows both means and lists each score
where one judge passes what the other fails, or where they are 0.3 or more apart, with both reasons. We don't average them
and don't let a third model decide: the list is short enough to read, and a person's look is worth more than a mean of two
opinions. `--fail-under` fails when either judge is below the limit. A run with one judge that wrote the answers itself says so.

- It costs a second set of judge calls. The question, the answer and the article text then go to a second provider: fine for
  the demo data that this eval uses.
- Key and address belong together. A key set for one provider and an address left empty, or the other way round, stops the
  eval, because the key would go to the wrong company (B-211).
- With stand-in judges and DeepEval itself the whole command is tested. No second real model has graded anything yet.
