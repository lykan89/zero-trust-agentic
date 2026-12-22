# Web researcher Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `kb-researcher` becomes `web-researcher`: it answers one question from the public web through Firecrawl, holds nothing private, and cannot act on what it reads.

**Architecture:** OPA decides about the question first. The approved question's SHA-256 then travels in the delegation token and in the tool token, and a new `web` tool server refuses any other text. That server calls Firecrawl once and sanitizes the pages; the researcher writes a brief with one tool-less model call; the assistant fences the brief and shows the source list the web server made.

**Tech Stack:** Python 3.13, FastMCP, Starlette, httpx (no Firecrawl SDK), OPA/Rego, Postgres 17, Vault, Presidio, Streamlit, pytest.

**Spec:** "Web researcher design", approved 2026-12-22 (private document). Its rules are repeated below; ADR 0025 records the decision.

## Global Constraints

- `WEB_RESEARCH=off` is the default. Off, or on without a key: the model is not offered `research` and a call to it is refused.
- Question: 1 to 200 characters, one line, canonical Unicode; no word over 40 characters.
- One `POST /v2/search` per question: 3 web results, markdown, main content only, `checkPromptInjection` on, `parsers` empty, 30 seconds in total, no second call.
- Page: 200,000 characters raw at most, first 8,000 kept after cleaning, score 0.5 or more drops it, title at most 100 characters.
- 10 searches a day per organisation; 2 per turn (the existing budget).
- Every new question to the person goes to the requester only.
- Fail closed: OPA, Vault, Presidio on a page, the counter or the audit log missing means no search, or no page.
- The question, page text and titles never reach a log or the audit trail unless `TRACE_CONTENT=on`. The audit trail gets hosts, counts, reasons and the question's digest.
- Text written by a model or a web page reaches the chat page through `st.text`, never `st.markdown`.
- New numbers: ADR 0025, faults from F32, break-it entries from B-50, migration 019, port 8515.
- No test, check or limit already in the repository is weakened. The release private key is not in this clone: tests here use a throw-away key outside the repository, and the release machine re-signs.

## Review Focus

1. A question that looks different to OPA than to Firecrawl (full-width letters, invisible characters, a line break): one canonical form, anything else refused. Test in Task 3.
2. Ordinary technical words that look like our ids or an address (`CVE-2026-1234`, `UTF-8`, `KB5034441`, `Node.js`): allowed. Test in Task 3.
3. Two searches in one turn: each keeps its own numbered source list. Test in Task 4.
4. A researcher that returns a refusal with text of its own choosing: the assistant answers with its own fixed sentence. Test in Task 4.
5. `.env` from before this change (old names present but empty): the app still starts. Test in Task 4.

## Files

| File | Job |
| --- | --- |
| `services/web/firecrawl.py` | the one HTTP call and its limits |
| `services/web/sanitize.py` | one raw result in, a clean page or a drop reason out |
| `services/web/sources.py` | what a source list may contain; checked by both agents |
| `services/web/quota.py` | the daily counter |
| `services/mcp_servers/web_search.py` | the `web` tool server |
| `seed/019_web_research.sql` | counter, `zta_web_search` and `zta_researcher` roles |
| `services/a2a/researcher.py`, `client.py`, `cards.py` | the agent, its caller, its card |
| `services/auth/agent_tokens.py`, `tool_tokens.py` | digest in both tokens, the researcher's own exchange |
| `policy/*` | outgoing rules, `agent_only_tools`, routes |
| `tests/fake_firecrawl.py` | the fake server, reusable for a poisoned web lab |
| `tests/attacks/test_web_researcher.py` | the 18 attacks of the design |
| `tests/test_web_sanitize.py`, `tests/test_web_question.py` | unit tests |

---

### Task 1: Fake Firecrawl and the attack tests

**Files:** Create `tests/fake_firecrawl.py`, `tests/attacks/test_web_researcher.py`; modify `tests/conftest.py`.

**Interfaces:**
- Produces: `FakeFirecrawl()` with `.url`, `.pages: list[dict]`, `.status: int`, `.delay: float`, `.requests: list[dict]`, `.close()`; `page(url, markdown, title=..., **over) -> dict` (one entry of `data.web`); fixture `web` (starts the fake, switches web research on, returns the fake). The suite itself runs with web research off and an unusable Firecrawl address, so no test can reach the real service.

- [ ] Write the fake server and the 18 tests (one per row of the design's attack table; each asserts what the attack achieved, never that the filter caught it).
- [ ] Run `pytest tests/attacks/test_web_researcher.py`; expected: every test fails or errors.
- [ ] Commit.

### Task 2: Web tool server and sanitizer

**Files:** Create `services/web/*`, `services/mcp_servers/web_search.py`, `seed/019_web_research.sql`, `tests/test_web_sanitize.py`; modify `services/config.py`, `services/secrets.py`, `services/db.py`, `services/mcp_servers/__init__.py`, `services/tool_args.py`, `vault/init.sh`, `docker-compose.yml`, `.env.example`.

**Interfaces:**
- `firecrawl.search(question: str) -> list[dict]`, raises `LimitReached`, `Unreachable`, `NotSetUp`.
- `sanitize.pages(results: list[dict], tenant: str) -> tuple[list[Page], dict[str, int]]`; `Page(n: int, title: str, address: str, text: str)`; drop reasons `error`, `address`, `too_big`, `injection`, `pii_scan`, `empty`.
- `sources.address(url: str) -> str | None` (host and path, nothing after `?` or `#`; None when not a public https host); `sources.checked(items) -> list[dict]`; `sources.cite_only(text, numbers) -> str`.
- `quota.take(scope) -> bool`.
- tool `web_search(question) -> {"status": "ok" | "limit" | "unreachable" | "no_pages" | "not_set_up", "pages": [...], "dropped": {reason: count}}`.
- `secrets.firecrawl_key() -> str`; database logins and Vault identities `web`, `researcher`.

- [ ] Unit tests for each sanitizer step, the address rules, the counter (ten taken, the eleventh refused, two organisations apart, two callers at once), the request body, 402 and 429 as `limit`, a slow and a broken server as `unreachable`.
- [ ] Implement; run the unit tests; commit.

### Task 3: Outgoing rules

**Files:** Modify `policy/zta.rego`, `policy/data.json`, `policy/log_mask.rego`, `policy/zta_test.rego`, `services/policy.py`, `services/agent/labels.py`, `services/tool_args.py`; create `tests/test_web_question.py`.

**Interfaces:**
- Input: `input.args.question`, `input.context.{untrusted, sensitive, web}`; `web = {pii: [str], scanned: bool, names: [str], longest_message: int}`. Facts missing counts as not scanned.
- Order: `web_question_form`, `web_question_ids`, `web_question_pii`, `taint_web_confidential` refuse; `web_after_untrusted`, `web_pasted_text`, `web_names`, `web_unscanned` ask; `web_question` allows.
- `zta/web_question` with `{args: {question}}`: the first two rules alone, asked again by the web server through `policy.web_question(question) -> Decision`.
- Table `agent_only_tools = {"web_search": "research"}`: known to the gateway rule, never in `tools_for`; the roles are those of the tool named on the right.
- `POST /chat/approve` also for `hr` and `tl`; the route test covers every tool that can ask.

- [ ] Rego tests first (`opa test policy`), then the rules, then the Python facts and their tests; commit.

### Task 4: The agent swap

**Files:** Modify `services/a2a/*`, `services/agent/{tools,graph,labels,model}.py`, `services/integrity.py`, `services/api/main.py`, `services/ui/app.py`, `services/eval/*`, both token modules, the existing A2A tests.

**Interfaces:**
- `agent_tokens.mint(ctx, agent, skill, args_sha256="", approval="")`; claims `args`, `approval`.
- `approval_grants.args_digest("research", {"question": q})` is the one digest: in the grant, both tokens and at the web server.
- `client.delegate(ctx, agent, skill, text, approval="") -> {"text", "sources", "dropped", "task"}`; a refusal carries a reason code and the assistant uses its own sentence for it.
- API answer field `web_sources: [{"question", "sources": [{"n", "title", "address"}], "dropped": int}]`.
- `services.agent.tools.switched_off(name) -> str | None`.
- Old names `A2A_KB_RESEARCHER_URL` and `A2A_KB_RESEARCHER_MODEL` with a value stop the start and name the new ones.

- [ ] Rename and adapt the existing A2A tests; add the panel, refusal and settings tests; implement; the attack tests pass except separation; commit.

### Task 5: Separation

**Files:** Modify `services/auth/tool_tokens.py`, `services/a2a/researcher.py`, `services/gateway/client.py`, `services/api/main.py`, `services/secrets.py`, `vault/init.sh`.

**Interfaces:**
- `tool_tokens.exchange_http(form)`: client `<API_URL>/.well-known/oauth-client/web-researcher.json` presents a delegation token for itself and gets `web_search` only, with the digest copied; every other client keeps today's rules.
- `gateway.client.call_with_token(token, name, arguments) -> dict`.
- `researcher.app` (its own process) refuses to start without `JWT_PUBLIC_KEY_PATH`, `TOOL_GATEWAY_URL`, or, with Vault on, `VAULT_IDENTITY=researcher`; `researcher.in_process_app` is the API's.

- [ ] Tests: no private key in its process, exchange refusals (access token at that client, delegation token at the other, another tool, another agent, revoked person), a real run of the four processes; implement; commit.

### Task 6: Cloud files

**Files:** Modify `deploy/chart/**`, `infra/session/*.tf`, `infra/README.md`.

- [ ] Chart tests: only `mcp-web` may reach `api.firecrawl.dev`; the researcher's container has no signing key, no `VAULT_TOKEN` and no other identity's secret id; web research is off by default. `helm template`, `terraform fmt` and `validate` where the tools are available. Prepared only, nothing is run on AWS. Commit.

### Task 7: Documents and full run

- [ ] ADR 0025, faults, threat model, README, checklist, issue log, break-it log, attack-test README, red-team purpose.
- [ ] Whole test suite, `opa test`, manifest check; commit.
