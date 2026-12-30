# Layout

What each file and folder is for. `tests/test_docs.py` fails when a module of `services/` is missing here.

```
services/config.py          every setting, typed and checked at startup (pydantic-settings; python -m services.config)
services/env_file.py        makes .env, or adds what is new, with random values for this machine's own secrets
services/db.py              connections: the owner for migrations, runtime logins with tenant, role and user set (RLS)
services/migrate.py         brings the database up to date: seed/, checkpoint tables, embeddings (python -m services.migrate)
services/policy.py          asks OPA: routes per role, tools per role, decide() per tool call, may_approve(), budget(),
                            may_kill(), gateway(), upload rules; fails closed
services/secrets.py         database and SMTP credentials: Vault (dynamic logins, one identity per tool server) or .env
services/audit.py           hash-chained audit log (python -m services.audit verify | tail)
services/killswitch.py      kill switches: press, lift, token revocation
services/approval_grants.py an approval is good for one exact call, once (seed/017, 024)
services/passkeys.py        what an approver signs, and the email server's check of it (ADR 0038)
services/integrity.py       signed release manifest (python -m services.integrity verify | sign | keygen)
services/ai_bom.py            the AI bill of materials, made from the signed manifest (python -m services.ai_bom)
services/release_signing.py what gets signed and the check of the signatures; the steps of .github/workflows/sign-release.yml
services/observability.py   Logfire setup (call before importing langchain)
services/log_privacy.py     what may leave the process in a log: digests, pseudonyms, secrets removed
services/redis_store.py     Redis client (semantic cache)
services/tool_args.py       Pydantic schemas for every tool's arguments (ADR 0018)
services/disguise.py        letters nobody sees, and letters of another alphabet that look like ours
services/bad_requests.py    the answer to a request of the wrong form: what was expected, not what was sent
services/sandbox.py         run_python: the container on a PC, the Lambda function on AWS
services/sandbox_lambda/handler.py  that Lambda function
services/cloud.py           the AWS clients, made only when a cloud setting asks for them

services/api/main.py        the FastAPI edge; every route but GET /health behind route_guard (OPA)
services/ui/app.py          Streamlit: sign-in, chat, approvals, retrieval panel (admin), upload page, kill switch page
services/approval_page/     the page where approvers sign emails with a passkey (main.py, static/)

services/auth/keycloak.py   Keycloak: sign-in URL + PKCE, code exchange, refresh, logout, access token checks (JWKS)
services/auth/refresh.py    the API's record of every sign-in and refresh token: rotation, reuse detection, sign-out
services/auth/models.py     Pydantic shapes: CodeExchange, TokenClaims, SecurityContext (the run context)
services/auth/users.py      app_users: the app's own directory, compared with every token (no passwords)
services/auth/tokens.py     the app's own Ed25519 key (the token service's); public key at GET /.well-known/jwks.json
services/auth/tickets.py    run tickets: who is there, checked again for every token (ADR 0037)
services/auth/tool_tokens.py  token exchange (RFC 8693): one-tool, one-minute tool tokens; POST /oauth/token
services/auth/agent_tokens.py delegation tokens for A2A

services/agent/graph.py     react mode: the 11-node graph
services/agent/plan.py      plan-then-execute mode: open_run, planner, execute, gate, finish, close_run
services/agent/model.py     scripted model, or any OpenAI-compatible API
services/agent/model_choice.py  which model may be sent a text: OPA sees its labels first (ADR 0032)
services/agent/model_gateway.py  routing for the model gateway (Portkey, cloud only)
services/agent/tools.py     kb_search, ticket_read, send_email, run_python, research as the model sees them
services/agent/tool_errors.py  recovery when the model calls a tool it does not have
services/agent/contacts.py  the managers' addresses that the system prompt names
services/agent/labels.py    taint labels, the untrusted-data fence, the answer rules
services/agent/asked.py     whom the person asked to email, from their own words (ADR 0027)
services/agent/approvals.py approval stages (requester, then a team lead)
services/agent/supervisor.py  budgets, usage, run start and end
services/agent/daily.py     what a person and a company may use of the model in a day (seed/027)
services/agent/checkpoint.py  Postgres checkpointer with tenant and user set per query (RLS)
services/agent/render.py    safe output renderer
services/agent/evidence.py  Presidio PII scan (evidence only)
services/agent/cache.py     semantic answer cache (Redis)

services/token_service/     the token service: what it gives (issue.py), over HTTP (main.py), and how the API asks (client.py)
services/gateway/           the tool gateway (main.py), tool manifest pinning (manifests.py), the agent's MCP client (client.py)
services/mcp_servers/       one MCP server per tool: kb_search.py, tickets.py, email_sender.py, code_runner.py, web_search.py;
                            what each does first, checking the tool token again: common.py
services/a2a/               Agent Cards (cards.py), web-researcher (researcher.py), delegate() (client.py), POST /a2a (server.py),
                            reading what another agent sent (incoming.py)
services/web/               web research: the Firecrawl call (firecrawl.py), the page checks (sanitize.py), the source list
                            (sources.py), the daily counter (quota.py)
services/ingest/            uploads (python -m services.ingest): the steps in order (pipeline.py), the real file type (detect.py),
                            reading in a process of its own (reader.py), hidden text out (cleaning.py, hidden_html.py),
                            chunks (chunking.py), masking and score (screening.py), the detection model (detector.py)

services/kb/embeddings.py   embedding providers: local model or OpenAI-compatible API (python -m services.kb.embeddings download)
services/kb/index.py        embeds articles into pgvector (python -m services.kb.index)
services/kb/chunks.py       splits a long article into chunks that fit the model (ADR 0019)
services/kb/rerank.py       optional cross-encoder reranking (python -m services.kb.rerank compare; ADR 0021)
services/kb/explain.py      shows how kb_search sees a question (python -m services.kb.explain "...")
services/kb/tune.py         measures KB_MIN_SIMILARITY (python -m services.kb.tune) on the questions of
services/kb/tuning_set.py   the labelled questions

services/eval/compare.py    scores both modes on tasks and attacks (python -m services.eval.compare)
services/eval/web_lab.py    ten poisoned web pages for the web researcher (--mode web)
services/eval/gate.py       stops CI when an attack got out or work is left undone (python -m services.eval.gate)
services/eval/ablation.py   switches defence layers off, for the eval only (--ablate, --ablation)
services/eval/injection.py  what the upload screening holds back (python -m services.eval.injection), measured on
services/eval/injection_set.py  the labelled texts
services/eval/quality.py    answer quality with DeepEval (python -m services.eval.quality, in .venv-eval)
services/eval/quality_set.py  the labelled questions
services/eval/judge.py      the judge model

policy/                     the OPA policy: zta.rego, data.json (tables), authz.rego (OPA's own API), unit tests
manifests/                  release.json + signature, release public key, signed Agent Cards, AI bill of materials (ai-bom.cdx.json)
keycloak/realm-zta.json     the Keycloak realm: users, roles, clients, token and lockout settings
vault/init.sh               configures Vault (run by vault-init, in docker compose and on AWS)
postgres/                   the database's first start: roles.sql (the owner, Vault's login, extensions), then the seed files
seed/                       SQL run in order: schema, demo data (kb-889 is poisoned), users, RLS, role rules,
                            knowledge base, comments, supervisor tables, checkpoints, ingest, tool roles,
                            refresh tokens, Keycloak sessions, chunks, web research, scope proofs, token service, passkeys,
                            the daily count of model use (seed/README.md)
infra/                      the AWS deployment in Terraform, and the scripts that start and end a session (infra/README.md)
deploy/                     what runs on the cluster: the app's Helm chart, the log shipper, the image rules (Kyverno)
Dockerfile                  the app's image
docker-compose.yml          the local services: Postgres, Redis, Vault, Keycloak, OPA, Mailpit
redteam/                    Promptfoo, PyRIT and garak against the running app (python redteam/run.py); dojo/ puts our rules in
                            front of the AgentDojo benchmark's tools (python -m redteam.dojo.bench); sealed.py locks and opens
                            the results of the nightly run
tests/                      unit and integration tests; tests/attacks/ one attack test per fault
semgrep/                    our own rules for the code, tested by tests/semgrep/ (docs/code-scanning.md)
hooks/                      the style check of the pre-commit hook
.github/                    CI, CodeQL, the signed image, the nightly red team, the weekly scan for known holes, the check of the detection rules
docs/                       how it works, setup, history, development model, issue log, faults, ADRs, eval and red-team results
```
