# Setup

How to run the app on your own computer, its ports, the tests, and the check before each commit. What the app does with a
request: [how-it-works.md](how-it-works.md). The AWS deployment: [infra/README.md](../infra/README.md).

> Fictional demo data. "foodcart" and "quickcart" are only tenant labels: no ticket,
> person, salary or email address in this repo is real or connected to those companies.
> Demo users, one per role in each tenant (their passwords are in `keycloak/realm-zta.json`, for this computer only):
> FoodCart: tom (manager), hana (HR), ben (team lead), alice (developer), bob (customer).
> QuickCart: murray (manager), nina (HR), raj (team lead), liam (developer), sofia (customer).
> Platform admins: ada (FoodCart), omar (QuickCart).

## Run it

Windows PowerShell; on macOS and Linux use `source .venv/bin/activate` and `cp`.

Python 3.11 to 3.14: the local embedding model runs on ONNX Runtime, which has no Python 3.15
wheels yet. With uv: `uv venv --python 3.14 .venv` instead of the first line below.

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m services.env_file     # makes .env (after an update: adds what is new). A scripted model; a real one: MODEL_PROVIDER, OPENAI_*
docker compose up -d            # Postgres + pgvector with demo data, Mailpit, OPA (policy), Vault, Redis, Keycloak
docker compose wait vault-init  # Vault is set up; without this, the next steps can come too early
docker pull python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534  # run_python's sandbox
python -m services.integrity verify             # prompts, tools, model files, agent cards vs the signed manifest
python -m services.migrate                      # schema, demo data and article vectors (again after each update)
uvicorn services.api.main:app --reload --port 8500   # terminal 1, http://localhost:8500/docs
streamlit run services/ui/app.py                # terminal 2, http://localhost:8501
python -m services.approval_page                # terminal 3, http://localhost:8517: sign an email before it is sent
python -m services.config                       # checks every setting (a bad one stops every start and is named)
pytest                                          # see "Tests" below
docker compose run --rm opa test /policy -v     # the policy's own unit tests
```

In Git Bash, put `MSYS_NO_PATHCONV=1` in front of that last command; otherwise Git Bash turns `/policy` into a Windows
path and OPA finds nothing.

- `python -m services.migrate` applies the migrations and embeds any knowledge base article without a vector
  (without Vault the API does both at startup). With Vault the API holds no owner login: it waits up to
  `MIGRATION_WAIT_SECONDS` for the schema its code expects, then stops naming what is missing. The first run
  downloads the embedding model (~67 MB) into `.cache/fastembed`. After adding or editing
  articles while the API runs: `python -m services.kb.index` (`--rebuild` re-embeds all).
- The model files are pinned (iteration 6): the first run downloads exactly the pinned revision, and every
  start checks each file's SHA-256 against the signed manifest. A folder in `EMBEDDING_MODEL_PATH` must hold
  the same files.
- An existing database from before semantic search is upgraded in place at API startup
  (pgvector extension, vector and full-text columns); no `docker compose down -v` needed.

- Keycloak (http://localhost:8180, admin console `/admin`, its login is in `docker-compose.yml`) imports the `zta` realm from
  `keycloak/realm-zta.json` on its first start: the demo users, their roles and tenants, the clients `zta-web`
  (chat page) and `zta-approve` (approval page). `KEYCLOAK_CLIENT_SECRET` in `.env` is the
  dev realm's, as in `.env.example`; `python -m services.env_file` makes up `APPROVAL_CLIENT_SECRET`. After editing the
  realm file or that line:
  `docker compose rm -sf keycloak` then `docker compose up -d keycloak` (this also clears lockouts and sessions).
  Keycloak takes about 15 seconds to start; until then sign-in answers 503.
- The app creates its own signing key at `.keys/jwt-ed25519.pem` on first start (git-ignored), for run tickets, tool
  and A2A tokens only. The API also adds the `app_users` table, demo users, the runtime role
  `zta_app` and the row-level security policies to an existing database, so no `docker compose down -v`
  is needed.
- `MODEL_PROVIDER=scripted` (default) needs no key and replays the attacks exactly. It knows a few questions only, the ones
  of the demo in the [README](../README.md) among them.
- `MODEL_PROVIDER=openai` uses a real model through any OpenAI-compatible API (OpenAI,
  DeepSeek, OpenRouter, Groq, Ollama, vLLM, ...). Set `OPENAI_API_KEY`, `OPENAI_MODEL`, and
  `OPENAI_BASE_URL` for anything other than OpenAI itself; `.env.example` has examples.
  With `OPENAI_CLEARED_FOR=public`, the default, that model gets no ticket and nothing from a confidential section: a
  trusted model takes over (`TRUSTED_MODEL`, for example Ollama on your computer), or the assistant says that it can't
  answer. For the made-up demo data you can set `confidential` ([ADR 0032](adr/0032-labels-before-the-model.md)).
  If the model calls a tool it does not have (say `rb_search` for `kb_search`), the agent asks it once more
  with the list of real tools, then gives a plain answer (`services/agent/tool_errors.py`).
- Every email lands in Mailpit at http://localhost:9025; nothing leaves your machine. If you map
  Mailpit's web UI to another host port in docker-compose.yml, set `MAILPIT_URL` so the chat page links to it.
- OPA must be running (`docker compose up -d` starts it). Without it every API request but
  `GET /health` gets 503 and every tool is refused: the app fails closed. `GET /health` says whether
  it can reach OPA.
- PII evidence uses Microsoft Presidio with spaCy's small English model, installed by
  `requirements.txt`. Without it (or with `PII_SCAN=off`) the approval card says it was not scanned, uploads are refused
  and web research can't start.

## Ports

One port per service, chosen so that nothing collides with the usual defaults of other local tools (8000, 8080,
3000, 5000) or with each other. Docker services listen on 127.0.0.1 only. Change a port in one place and its
setting in `.env`; nothing else hard-codes them.

| Service | Host port | Where it is set |
| --- | --- | --- |
| API (FastAPI) | 8500 | `uvicorn ... --port 8500`; `API_URL` |
| Chat page (Streamlit) | 8501 | Streamlit's default; `KEYCLOAK_REDIRECT_URI` and the realm's redirect URIs |
| Tool gateway, when run on its own | 8510 | `TOOL_GATEWAY_URL` (empty: inside the API's process) |
| MCP servers, when run on their own | 8511 kb-search, 8512 tickets, 8513 email, 8514 code-runner, 8515 web | `MCP_*_URL` (empty: inside the gateway) |
| web-researcher (A2A), when run on its own | 8520 | `A2A_WEB_RESEARCHER_URL` (empty: inside the API's process) |
| Token service, when run on its own | 8516 | `TOKEN_SERVICE_URL` (empty: inside the API's process) |
| Approval page | 8517 | `APPROVAL_PAGE_URL` and the realm's redirect URIs |
| Postgres | 5432 | docker-compose.yml; `DATABASE_URL`, `APP_DATABASE_URL`, `INGEST_DATABASE_URL` |
| Redis | 6379 | docker-compose.yml; `REDIS_URL` |
| Mailpit SMTP / web UI | 1025 / 9025 | docker-compose.yml; `SMTP_PORT`, `MAILPIT_URL` |
| Keycloak | 8180 | docker-compose.yml (`KC_HOSTNAME` too); `KEYCLOAK_URL` |
| OPA | 8181 | docker-compose.yml; `OPA_URL` |
| Vault | 8200 | docker-compose.yml; `VAULT_ADDR` |

The two Agent Cards carry the API's and the researcher's URLs on one machine and are signed. After changing `API_URL`, run
`python -m services.integrity sign` (needs the release key; with the key in AWS KMS: infra/README.md, "The release key"). Another `A2A_WEB_RESEARCHER_URL` needs no new signature: the
setting says where the researcher is, its card who it is (ADR 0040).

## Tests

`pytest` runs the whole suite, about 2,000 tests. The last full run and its numbers: CHECKLIST.md, "Where we are". Without Docker
the sandbox tests skip; without Keycloak the sign-in tests skip; without the downloaded reranker model its tests skip. `tests/conftest.py` forces the
scripted model and a fake Firecrawl, so the suite never calls a paid API. The policy's own unit tests:
`docker compose run --rm opa test /policy -v`. Attack tests and what each proves: tests/attacks/README.md.

CI (`.github/workflows/ci.yml`) runs the same suite and the policy tests on every pull request and push to
`main`, against the same Docker services, plus gitleaks, Trivy and `python -m services.integrity verify`. Once a week
`weekly-scan.yml` looks for holes that became known since (docs/code-scanning.md, part 4).
[Vanguard](https://github.com/lykan89/vanguard), a bot with a repository of its own, also has an AI review each pull request
and comments on it (docs/adr/0047).

### Before each commit

A pre-commit hook looks at what you are about to commit: leaked secrets (gitleaks), and syntax and style of the lines you
add in Python (Ruff) and shell scripts (ShellCheck). It stops the commit when it finds something and never changes a file.
Set it up once per copy of the repository, in the project's Python environment:

```
pip install pre-commit==4.7.0
pre-commit install --install-hooks --allow-missing-config
```

This downloads the pinned tools and can take a few minutes (gitleaks is built from its source; a missing Go compiler is
downloaded for it). After that a commit takes about a second longer. On a branch from before the hook, which has no
`.pre-commit-config.yaml`, commits go through unchecked, with a message that says so.

- `pre-commit run` checks what is staged, without committing.
- A false alarm: `# noqa: <rule>` on the line for Ruff, `# shellcheck disable=<rule>` above it for ShellCheck, an entry in
  `.gitleaks.toml` for a value that is not a secret.
- `SKIP=lint git commit ...` leaves out syntax and style, and still checks for secrets.

The hook only works where it is installed. CI scans the whole history for secrets again on every pull request; nothing
repeats the style check.
