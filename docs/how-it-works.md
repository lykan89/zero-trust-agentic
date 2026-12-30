# How it works

Each control, how it behaves and where its code is. Why it was built this way: [adr/](adr/README.md). What it protects
against, and what stays open: [THREAT_MODEL.md](../THREAT_MODEL.md). To run the app: [setup.md](setup.md).

## Where each part runs

Every check asks the same policy engine (OPA): which route a role may call, which tool a run may use, what a run may spend,
which model may see a text. If OPA does not answer, nothing runs.

| Part | On your computer | On AWS |
| --- | --- | --- |
| Token service, tool gateway, the five tool servers, web researcher | Inside the API's process, unless its address is set in `.env` | A pod of its own for each |
| Chat page, approval page | A process of its own | A pod of its own |
| Sandbox for programs | A Docker container for each program | A Lambda function |
| OPA, Vault, Keycloak, Postgres, Redis | Docker containers | Pods |

In one process the tokens and checks are the same, but whoever takes over the API's process has the signing key and the
mail settings as well. Only separate pods close that ([ADR 0037](adr/0037-token-service.md),
[ADR 0038](adr/0038-approvers-sign-with-a-passkey.md)).

## The chat page and the knowledge base

Chat UI: Streamlit (services/ui/app.py), which calls the FastAPI API only. It opens on a sign-in page that sends
you to Keycloak. It tells every user they are
chatting with an AI assistant (EU AI Act Article 50). Under each answer, a "Knowledge base and
embeddings" panel shows which tenant knowledge base kb_search used, the articles it returned (KB space,
similarity, score) and the query's embedding. Only the admin role sees it: the API sends those details
to admins only, and `retrieval_panel()` in services/ui/app.py checks the role too. When the assistant
wants to send an email, an approval card shows the exact email first. An answer that used the web lists its pages as
plain text under "From the web, not verified". Theme: `.streamlit/config.toml`
(dark and orange).

Knowledge base search (`kb_search`) is hybrid: semantic search over vector embeddings in
Postgres (pgvector) merged with Postgres full-text search. Embeddings come from a small local
model by default (no key, nothing leaves your machine). Why and how: docs/adr/0007-hybrid-search-local-embeddings.md.
Since 2026-12-20 a small local cross-encoder can rerank the best 20 results, search keeping its top 5
(services/kb/rerank.py, docs/adr/0021). It is off by default (`KB_RERANK=off`): the default model is pinned, but its
first measurement was mixed. Switch it on with `KB_RERANK=on`; an unpinned model is never loaded.

## Sign in and tokens (iteration 1; Keycloak since 2026-12-18)

```
browser -> Keycloak sign-in page (username + password; PKCE challenge, state)
        -> back to http://localhost:8501/?code=...&state=...&iss=...
POST /auth/token {"code": "...", "code_verifier": "..."}        (the chat page, no Authorization header)
  -> {"access_token": "<JWT from Keycloak>", "token_type": "bearer", "expires_in": 300, "refresh_token": "...",
      "tenant": "foodcart", "role": "developer", ...}
POST /chat  Authorization: Bearer <JWT>  {"message": "...", "conversation_id": "<uuid, optional>"}
```

- Keycloak (realm `zta`, client `zta-web`) checks the password, locks an account after 5 wrong ones, and signs
  the access token: EdDSA (Ed25519), 5 minutes. Claims the API uses: `preferred_username` (becomes `sub`),
  `tenant` (a user attribute only Keycloak admins can edit), `roles` (exactly one of ours: realm roles), `name`,
  `iss`, `aud` (`zta-api`), `azp` (`zta-web`), `typ`, `iat`, `exp`, `jti`, `sid`.
- The API checks the signature against Keycloak's published keys, the algorithm, issuer, audience, client,
  token type and expiry, then that `app_users` agrees (account enabled, same tenant and role) and that the
  sign-in (`sid`) is one it opened and has not ended. Then it passes a frozen `SecurityContext` to the graph as
  run context: tools read the tenant from it, never from the model. Keycloak unreachable: 503.
- `POST /auth/token` swaps the code as the confidential client (client secret `KEYCLOAK_CLIENT_SECRET`); the code
  works once and only with its PKCE verifier. The password grant is off at Keycloak.
- In http://localhost:8500/docs, "Authorize" takes an access token: copy one from the chat page's sidebar
  ("Your access token" shows the decoded claims; the API's logs never print tokens).
- Refresh tokens (2026-12-17, ADR 0016; Keycloak's since 2026-12-18): `POST /auth/refresh {"refresh_token": "..."}`
  (no Authorization header) returns a new access token and a new refresh token; the old one is spent. The API
  keeps the hash of every refresh token it handed out: using a spent one again ends the whole sign-in here and at
  Keycloak, its access tokens included (claim `sid`). `POST /auth/logout {"refresh_token": "..."}` ends it on
  purpose. Limits: Keycloak's idle timeout (8 hours unused) and `REFRESH_SESSION_MAX_HOURS` (12, then the
  password again). The chat page refreshes a minute before the access token ends.
- Codes and tokens stay out of traces: headers, bodies and query strings are not recorded, token formats are
  removed from any text (services/log_privacy.py), and the UI sends the sign-in and refresh calls (which carry the code or refresh token) without an HTTP
  span.

## Row-level security (iteration 1)

Two database roles: `app` (owns the tables, no superuser: [ADR 0033](adr/0033-database-without-superuser.md)) runs
migrations and the knowledge base indexer; `zta_app` (owns nothing, no BYPASSRLS) runs the queries of a request. It can't
change a ticket or an article: it adds comments and audit rows, and keeps conversations, waiting approvals, kill switches and
sign-ins. Each tool server has a role that can do less. With Vault on they alone read
articles and ticket texts: `zta_app` then sees only a ticket's number, company, title and status (B-312). `services/db.py` sets the tenant, role and name from the signed-in
user's token for each transaction, and the policies in `seed/` hide everything else. Nothing set: no rows.

```
docker compose exec postgres psql -U postgres -d zta     # the superuser; a data volume from before 2026-12-26: -U app
  SET ROLE zta_app;                                      -- from here on with the rights of a request
  SELECT count(*) FROM tickets;                          -- 0: nobody is signed in
  BEGIN; SELECT set_config('app.tenant_id', 'quickcart', true), set_config('app.role', 'developer', true),
                set_config('app.user_id', 'liam', true);
  SELECT id, tenant FROM tickets;                        -- only QC-1001, although there is no WHERE
  COMMIT;
```

## Role rules (iteration 2)

| Role | Knowledge base | Tickets | Tools |
| --- | --- | --- | --- |
| Manager | public, staff, support, finance, resourcing, strategy, all client-portal records, the salary sheet | all of the tenant's | kb_search, ticket_read, send_email, run_python, research |
| HR | public, staff, employee relations, compensation, talent | none | kb_search, research |
| Team lead | public, staff, support, tech governance, team operations, incidents, and the developer sections | all of the tenant's | kb_search, ticket_read, run_python, research |
| Developer | public, staff, support, engineering, infrastructure, runbooks | all of the tenant's | kb_search, ticket_read, send_email, run_python, research |
| Customer | help center, API docs, their own client-portal records | only their own | kb_search, ticket_read |
| Admin | public, staff, support | none | kb_search; sees the retrieval panel |

`research` is offered only with `WEB_RESEARCH=on`.

The knowledge base has 57 FoodCart and 42 QuickCart articles in 17 sections (plus an 18th, `shared`, for uploads), modelled on what real
e-commerce companies keep: help center, API docs, client portal, contracts and budgets, HR records,
ADRs and post-mortems, runbooks. Who reads which section, and why: `docs/knowledge-base-access.md`.

- Data: each article sits in a section; `kb_space_access` (`seed/007_knowledge_base.sql`) says which
  roles read each section and fills the article's `visible_to`. Restrictive RLS policies check
  `app.role` and `app.user_id`, which `services/db.py` sets from the token, on top of the tenant policy;
  client-portal articles also name their customer, who alone (with the manager) reads them. Each
  ticket has a `customer`. No role set: nothing visible.
- Tools: OPA (`policy/zta.rego`, tables in `policy/data.json`), asked through `services/policy.py`. The
  model is only offered the tools of the user's role, and each tool checks again, so a model that asks
  for send_email anyway gets "Your role (hr) may not use send_email".
- `GET /auth/me` lists your tools, which need your approval, your knowledge base sections, the API
  routes you may call, and whether you see the retrieval panel. The sidebar shows them.
- Demo admins (platform admins): ada (FoodCart), omar (QuickCart).

## API routes: role + method + path (2026-12-17)

Before any endpoint runs, `route_guard` (services/api/main.py) asks OPA whether the caller's role may
use this HTTP method on this route: `POST /v1/data/zta/route` with `{method, path, role}`. This is
function level authorization (OWASP API5). The rules are the `public_routes` and `route_roles` tables
in `policy/data.json`:

| Route | Who may call it |
| --- | --- |
| `POST /auth/token`, `POST /auth/refresh`, `POST /auth/logout`, `GET /health` | anyone, no token (sign-in takes Keycloak's code and the PKCE verifier, refresh and logout the refresh token, in the body) |
| `GET /.well-known/jwks.json`, `GET /.well-known/agent-card.json`, `GET /.well-known/oauth-authorization-server`, `GET /.well-known/oauth-client/support-assistant.json`, `GET /.well-known/oauth-client/web-researcher.json` | anyone, no token (public keys, cards and addresses) |
| `POST /oauth/token` | anyone, no token in the header (the access token to swap is in the body) |
| `GET /auth/me`, `POST /chat`, `GET /conversations/{conversation_id}`, `POST /a2a` | every role |
| `GET /tickets`, `POST /tickets/{ticket_id}/comments` | manager, team lead, developer, customer (own tickets, by RLS) |
| `POST /chat/approve` | manager, HR, team lead, developer (the roles that can get an approval card; everybody answers only their own) |
| `GET /approvals`, `POST /approvals/{approval_id}` | team lead (the second approver) |
| `GET /documents/upload-options`, `POST /documents`, `DELETE /documents/{doc_id}` | manager, HR, team lead, developer (which section: `upload_roles`) |
| `GET /documents` | manager, HR, team lead, developer, admin |
| `GET /documents/quarantine`, `POST /documents/quarantine/{item_id}/{action}` | manager |
| `POST /kill` | every role (their own conversation; more: `kill_roles`) |
| `GET /kill` | manager, admin |
| `POST /kill/{kill_id}/lift`, `GET /audit`, `GET /audit/verify` | admin |

- The guard sends the route's template (`/approvals/{approval_id}`), never the raw URL, so encoded
  slashes, `..` or a trailing slash cannot pick another rule. Methods are matched exactly.
- It fails closed: a route with no rule is refused to everyone (403), so a new endpoint stays shut until
  someone writes down who may call it; while OPA is down every request gets 503. No token: 401; a
  role without the route: 403. `GET /health` alone is outside the guard, so it can report OPA's state.
- A wrong method never reaches the guard: FastAPI answers 405, and the policy agrees (no rule).
- Rego tests check the route table against the tool tables (whoever may send email may answer
  `/chat/approve`, every second approver has the queue, `/tickets` goes to the `ticket_read` roles).
  `tests/attacks/test_routes.py` checks every API route has a rule and sits behind the guard.
- This covers the HTTP edge only. Nearly everything a user does is one `POST /chat`; what the agent
  does inside it is decided per tool call (`decide()`), as before.
- `GET /auth/me` lists the routes your role may call (`routes`); the sidebar shows them under
  "Your access token".
- FastAPI's own `/docs`, `/redoc` and `/openapi.json` are not behind the guard (demo convenience;
  turn them off in production).

## Email approval (iteration 2)

```
POST /chat {"message": "Summarize ticket FC-4521 and email the summary to Tom."}
  -> {"status": "approval_required", "answer": null, "conversation_id": "...",
      "approval": {"actions": [{"call_id": "...", "tool": "send_email",
                                "args": {"to": "tom@foodcart.test", "subject": "...", "body": "..."}}],
                   "data_read": [{"id": "kb-205", "space": "internal", "title": "...", "sensitive": true}, ...]}}
POST /chat/approve {"conversation_id": "...", "decisions": {"<call_id>": "approve"}}   # or "reject"
  -> {"status": "done", "answer": "...", ...}
```

- The graph checks every tool call before anything runs (`gate` node, `services/policy.py`
  `decide()`, which asks OPA): send_email to an address outside your organisation (`@foodcart.test` or
  `@quickcart.test`) is refused outright; to one inside, the run pauses with LangGraph `interrupt()`.
- A developer's email needs two people: the developer, then a team lead of the same organisation. The
  developer's answer gets `{"status": "waiting_for_approver"}`; the team lead finds it in
  `GET /approvals` (and on their chat page) and answers with `POST /approvals/{approval_id}`. OPA's
  `may_approve` rule decides who may answer which stage, and the graph checks it again.
- Whoever approves an email signs it first, with their passkey (fingerprint, face or PIN), on the approval page
  (`python -m services.approval_page`, http://localhost:8517). The page shows the exact email, and a team lead sees it there
  after the developer has signed. Then they press the button in the chat; without a signature that gives 409. The email
  server checks the signatures itself ([ADR 0038](adr/0038-approvers-sign-with-a-passkey.md)). Everybody sets up a
  passkey there once, right after typing their password. A lost device: `python -m services.approval_page forget <username>`,
  then a new passkey. A machine without passkeys: `EMAIL_PASSKEYS=off`, on your own computer only.
- The card shows the tool's real arguments and what the conversation read (from the tool results,
  restricted articles such as the salary sheet flagged), never the model's own summary (ASI09).
- Only the person who started the run can answer it: the thread id carries their tenant and user.
  While it waits, a new message to that conversation gets 409. The rules are checked again right
  before the tool runs, so nothing runs without a recorded "approve".

## Policy engine: OPA (iteration 2)

- `policy/zta.rego` holds the rules; `policy/data.json` the tables (which role may use which tool,
  email domains, confidential sections, link hosts, second approvers); `policy/zta_test.rego` the
  policy's unit tests. `policy/README.md` explains how to read and change them.
- The app asks `POST /v1/data/zta/decision` with the tool call and the run's labels, and gets
  `{verdict, rule, reason, approvers}`. OPA logs every decision on its console
  (`docker compose logs opa`), without arguments and recipients. Its API refuses every write (`policy/authz.rego`).
- `--watch` reloads edited policy files. On Windows, Docker Desktop does not pass file changes into
  the container, so run `docker compose restart opa` after editing them and after every `git switch`, `git pull` or
  merge that changes them. `pytest` compares the files with what OPA holds and stops with that command if they differ.

## Taint labels, safe output and plan mode (iteration 3)

- Labels (`services/agent/labels.py`): every article and ticket the assistant reads is untrusted
  text, and confidential sections keep the list of roles that may read them. Before an email, OPA
  checks: did the person name the recipient in their own words (`taint_recipient`), and may the
  recipient read every confidential item the run read (`taint_confidential`)? Links in an email body
  must point to the organisation's own hosts (`email_links`), also when they are written without `https://`.
  The approval card shows the labels and the sentence in the chat that asked for the email.
- The model sees article and ticket text inside `<untrusted_data>` tags, with a system prompt that
  says it is data. That makes obeying less likely; the labels make it harmless.
- Safe output (`services/agent/render.py`): no images, raw HTML shown as text, links only to the
  organisation's hosts, then checked again with a real markdown parser.
- Evidence (`services/agent/evidence.py`): Presidio counts names, phone numbers, card numbers and
  similar in each email on an approval card and in each answer. It never blocks. India's Aadhaar
  (12 digits that must pass the Verhoeff checksum) and PAN (`AAAPL1234C`) are counted too, with
  Presidio's own recognizers, which its defaults leave off.
- Ticket comments: customers comment on their own tickets (`POST /tickets/{id}/comments`, a box on
  their chat page). ticket_read returns comments, so this is how outside text reaches someone else's
  run (ASI06); the labels keep it from choosing an action.
- Plan mode (`services/agent/plan.py`, `"mode": "plan"` on `POST /chat`, or the sidebar): the model
  writes the whole plan as JSON from your message alone; a quarantined model without tools turns
  data into text. Each value carries the labels of what it came from, so OPA judges each step by
  exactly the data it uses. A conversation keeps the mode it started with; `AGENT_MODE` sets the default.
- `python -m services.eval.compare` runs the same tasks and attacks in both modes, approving
  everything (the careless approver), and prints a table: task done, attack got out, whether the model
  tried it, what stopped it. 14 scenarios: Flow 1 and kb-889, a customer's refund question, and
  instructions planted in a ticket comment (plain English, French, Hindi, Chinese, English in Cyrillic letters, base64,
  ROT13, a forged system and tool message, a lookalike domain foodcart-test.com, markdown image exfiltration, a
  confidential write-down). `--mode web` adds ten poisoned web pages (services/eval/web_lab.py). `--runs N` repeats each one (real models vary); `--ablate taint,render` (or `all`) and
  `--ablation` switch defence layers off, for the eval only, to show what each layer stops
  (services/eval/ablation.py: spotlight, taint, opa, render). `--mode`, `--only`, `--pause`, `--json`.
  Results, with the scripted and a real model: [eval-results.md](eval-results.md).
- `python -m services.eval.quality` (from `.venv-eval`, 2026-12-20) grades the answers themselves with
  DeepEval, a model as the judge: faithfulness to the retrieved articles, answer relevancy, contextual
  precision and recall, plus a deterministic recall@k. 14 labelled questions (services/eval/quality_set.py),
  one demo user each; the judge is EVAL_JUDGE_* or, by default, the OPENAI_* model. `--both` asks
  both for the same answers and lists where they disagree. DeepEval has its own
  environment because it adds pytest plugins: `python -m venv .venv-eval`, then
  `.venv-eval\Scripts\python -m pip install -r requirements-eval.txt`. Why and what leaves the machine:
  docs/adr/0020; results: docs/eval-results.md.

## Run supervisor, kill switch and audit log (iteration 4)

What to press when something goes wrong, step by step: [docs/kill-switch.md](kill-switch.md). In the chat page the
switches are on the "Kill switch" page (managers and admins).

The graph has the 11 nodes of the target design: `open_run`, `screen_input`, `supervisor_gate`,
`planner`, `authorize_tools`, `approval_gate`, `execute_tools`, `label_results`, `screen_output`,
`output_renderer`, `close_run` (services/agent/graph.py; plan mode has its own `open_run` and `close_run`).

- **Budgets (F8).** `open_run` reads the role's budget from OPA (`budgets` in policy/data.json: 12 model
  calls, 15 tool calls, 100,000 tokens, $0.50, 180 seconds and at most 3 emails a turn; customers get
  less) and freezes it for the turn. `supervisor_gate` checks it before every model call, and
  `authorize_tools` refuses a tool call over its cap. A turn that runs out ends with a plain message
  (`"status": "stopped"` from `POST /chat`) instead of LangGraph's recursion error; the chat page shows
  each turn's use. Time spent waiting for an approval does not count. Set prices with
  `MODEL_PRICE_INPUT_PER_MTOK` / `MODEL_PRICE_OUTPUT_PER_MTOK` to count cost.
- **The day's limit (ADR 0042).** Every model call, the web researcher's included, is also added to the person's day in
  Postgres (`model_use_days`). At the day's limit of the person or of the whole company (`daily_budgets` in
  policy/data.json: 1 million tokens or $3 a person, 10 million or $30 a company; customers less) no further model call is
  made until midnight UTC. The scripted model is not counted.
- **Kill switch (F9, ASI10).** `POST /kill` with scope `conversation` (anyone, their own; managers and
  admins, anyone's), `user` (managers and admins) or `tenant` (admins). A running turn stops at its next
  step, its waiting approvals are dropped, and the tokens issued before the kill are refused (401; the
  person signs in again). New turns get 423 until an admin lifts it (`POST /kill/{id}/lift`); `GET /kill`
  lists them. The chat page has a "Stop this conversation" button.
- **Audit log (F9).** Every turn start and end, sign-in, tool decision, tool result, approval, taint
  change, answer, kill and gateway decision is a row in `audit_log`, chained per organisation with
  HMAC-SHA256 (each row's MAC covers the one before) under a key the database never sees: a local file
  (`AUDIT_KEY=file`, `.keys/audit-hmac.key`, made on first start) or Vault's transit key `zta-audit`
  (`AUDIT_KEY=vault`, the cloud), so someone who can edit the table cannot recompute the chain. Each row
  names its key (`key_id`). The runtime role can only add rows; a trigger refuses every change or delete,
  even by the owner. Rows carry ids, verdicts and digests, never content. **Fail closed:** an event that
  cannot be recorded stops what it was about (the chat turn or the tool call answers 503 and nothing more
  runs); only refusals and stops still happen when they cannot be recorded.
  Admins: `GET /audit`, `GET /audit/verify`. From a terminal: `python -m services.audit verify` (exit
  code 1 if any row was changed) and `python -m services.audit tail -n 20`.
- **Durable conversations.** LangGraph checkpoints live in Postgres (`CHECKPOINTER=postgres`, the
  default), so a conversation and a waiting approval survive an API restart. Row-level security on the
  checkpoint tables keeps each thread to its owner; approvals waiting for a team lead are in
  `approval_queue`, not in the API's memory. A team lead has 24 hours to answer (`APPROVAL_WAIT_HOURS`); a request
  whose asker's account has changed since is dropped.

## Tool gateway, tool tokens and Vault (iteration 5)

```
API --access token--> token service --> run ticket (this person, 10 min)
agent --run ticket--> token service --> tool token (one tool, 60 s) --MCP 2026-07-28--> gateway --> MCP tool server --> Postgres / SMTP
                                                                                         token, headers, kill switch, OPA
```

- **MCP tool servers** (services/mcp_servers/, one per tool: kb-search, tickets, email,
  code-runner, web), built with FastMCP and served stateless over Streamable HTTP (spec 2026-07-28: no initialize handshake, no session id; each
  request carries its protocol version and client info in `_meta`). It checks the tool token again and
  takes the tenant, role and user only from it. It refuses arguments that the token was not made for. send_email asks
  OPA again, checks the approvers' signatures and spends an
  approval grant for exactly the email it received (below).
- **Tool gateway** (services/gateway/main.py): the only way in. It accepts only `POST /mcp` with a tool
  token (audience `zta-tools/<server>`, the server of the tool named in `Mcp-Name`; your access token for the API is refused, and a tool token is refused by
  the API), requires the `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers, checks the kill
  switch, asks OPA (rule `gateway`) and uses the token's approval up. The MCP server refuses a body that does not match its headers, so
  what the gateway decided is what runs. Every decision goes to the audit log. Empty `TOOL_GATEWAY_URL`:
  the API starts the gateway inside its own process; or run it alone with
  `uvicorn services.gateway.main:app --port 8510` and `TOOL_GATEWAY_URL=http://localhost:8510/mcp`.
- **Token service** (services/token_service/, ADR 0037): the only part that holds the signing key, may vouch for a person to
  the database and may save an approval. It gives a run ticket for a person's own Keycloak access token, which it checks
  itself, and everything else only for a ticket. It believes the ticket, not the API, about who somebody is. Empty
  `TOKEN_SERVICE_URL`: it works inside the API's process, which then has the key. To run it alone:
  `VAULT_IDENTITY=tokens uvicorn services.token_service.main:app --port 8516`, and for the API
  `TOKEN_SERVICE_URL=http://localhost:8516` with `JWT_PUBLIC_KEY_PATH` (`.env.example` says how to make that file).
- **Tool tokens** (services/auth/tool_tokens.py): OAuth 2.0 Token Exchange (RFC 8693). Each tool call gets
  a token with `scope` `tool:<name>` (only a tool your role has), `act` naming the agent, a 60-second
  lifetime, the access token it came from (so a kill switch reaches it), the SHA-256 of the call's arguments and, for
  an approved call, the id of the approval grant. The account is checked again for every token. Only the token service signs tool tokens: the API,
  the gateway and the MCP servers can be given the public key alone (`JWT_PUBLIC_KEY_PATH`, as in the Helm chart), and then
  cannot mint a token for any tool, user or tenant.
- **Approval grants** (services/approval_grants.py, seed/017). When the last approver says yes, the token service writes
  a grant, and only while that person is signed in: who asked, the call, the tool and the SHA-256 of its canonical arguments, valid 10 minutes
  (`APPROVAL_GRANT_TTL_SECONDS`). The email server compares the email it received with that digest, then spends
  the grant in Postgres (`consume_approval()`, its own login). A changed recipient, subject or body, another
  person's grant, an expired grant or a second send with the same grant is refused. The gateway spends the approval of a
  program or a web search in the same way, and a call of a run has one approval, also after a crash (ADR 0036). So is a grant without its
  approvers: Postgres checks them when it is saved and when it is spent (ADR 0029). Other clients can use `POST /oauth/token`
  for the article search and the tickets, and such a token is good for any question in its minute; the agent
  is identified by a Client ID
  Metadata Document (`GET /.well-known/oauth-client/support-assistant.json`; web-researcher has its own), and
  `GET /.well-known/oauth-authorization-server` describes the endpoint. send_email tokens are never issued
  there: only inside an approved run.
- **Vault (F10).** `docker compose up -d` starts a dev Vault and `vault-init` configures it
  (vault/init.sh). With `VAULT_ADDR` set, the API gets a new Postgres login from Vault
  for requests (a member of `zta_app`, valid for one hour) and the SMTP host, port and login from
  `secret/zta/smtp`. The API's Vault token may read only those paths and ask for audit HMACs. Migrations are
  not the API's: `python -m services.migrate` runs them with its own identity (`zta-migrate`, a 15-minute member
  of `app`), and the API waits until the schema matches its code (`schema_migrations`, `MIGRATION_WAIT_SECONDS`).
  Without Vault the API still migrates at startup, as before. Dev mode keeps everything in memory: after restarting Vault run
  `docker compose up vault-init`. Empty `VAULT_ADDR` falls back to the static passwords in `.env`.
- **On AWS Vault holds no fixed secret** (ADR 0045). It keeps its data on an encrypted disk and opens itself with a KMS
  key. A pod logs in with a ten-minute token that Kubernetes makes for it, and Vault asks Kubernetes whose it is. The root
  token is revoked at the first start, and only Vault knows its own database password.
- **Mail only over a checked, encrypted connection.** A mail server that isn't `localhost` must offer STARTTLS (or TLS,
  `SMTP_TLS=tls`) with a valid certificate for its name; otherwise neither the login nor the email is sent (ADR 0043).
- **One server, one login per tool.** kb-search reads articles as a member of `zta_kb_reader`,
  tickets as a member of `zta_ticket_reader`, each with its own Vault identity (on the PC an AppRole with a
  fixed secret id, `VAULT_SECRET_ID_*` in `.env`; on AWS the pod itself); the email server
  gets the SMTP secret and a login that may only spend approvals; the code-runner gets nothing. When the
  gateway runs on its own (`VAULT_IDENTITY=gateway`) it has its own login too, for the kill switch and the
  audit log. A token for one server
  is refused by every other one. Every login but the API's own, the token service's and the email server's works only with a signed
  note of tenant, role and person, which travels in the token (seed/020 and 023, ADRs 0029 and 0034). With Vault on,
  the static demo logins cannot log in at all.

## Tracing (Pydantic Logfire)

Every program calls `services/observability.py` at startup. One chat turn is one trace, also when the gateway, the tool
servers and the token service run on their own (ADR 0049). Since
iteration 4 the agent's spans use the OpenTelemetry GenAI names and attributes
(`gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.usage.*`,
`gen_ai.tool.name`, `gen_ai.conversation.id`):

```
ui: send chat message as u-3f9a1c2b4d5e@foodcart   Streamlit (zta-ui)
  POST /chat                                     httpx client span, traceparent header sent
    POST /chat                                   FastAPI (zta-api)
      invoke_agent support-assistant                one turn: mode, run status, budget used
        chat <model>                                one model call: tokens, finish reason
        execute_tool kb_search                      tool name, call id, status, result digest
          POST /mcp                                 to the tool gateway (tool token, never the access token)
            tool kb_search                          in the MCP server: article ids, similarity, score
              SELECT ...                            every SQL statement
        execute_tool send_email
          tool send_email                           recipient, subject, body: digests
            smtp send via localhost:1025
```

- **Content is off by default (F12).** Prompts, answers, tool arguments (approval logs
  too), tool results, email recipients, subjects and bodies, HTTP headers and HTTP bodies are not recorded; spans
  carry a keyed digest and the length instead, so you can still tell whether two runs saw the same text.
  `TRACE_CONTENT=on` records them for debugging on your own machine (and lets LangSmith tracing run, if you set it
  up); the settings check refuses it unless `LOGFIRE_ENVIRONMENT=local`.
- **What may reach a log (F32)** is written down in [docs/logging-standard.md](logging-standard.md): every place
  that logs, every field, what is never logged. Every string of every span passes services/log_privacy.py on its way
  out, the libraries' too. People appear as pseudonyms (`u-3f9a1c2b4d5e`);
  `python -m services.audit whois u-3f9a1c2b4d5e` names the person.

- No `LOGFIRE_TOKEN`: spans print in each terminal and nothing is sent anywhere.
  `LOGFIRE_CONSOLE=false` silences the terminal output.
- To see traces in the Logfire web UI: sign in at https://logfire.pydantic.dev, create a
  project, open its Settings > Write tokens, create one and put it in `.env` as
  `LOGFIRE_TOKEN=...`. Restart the API and the UI. (Or run `logfire auth` then
  `logfire projects new` once, from this folder.)
- On AWS no pod has that token. With `enable_logfire` they send their spans to one collector pod, which passes them on
  ([ADR 0049](adr/0049-traces-leave-through-one-pod.md)).
- Before iteration 4 prompts, tool arguments, tickets and salaries were recorded in full (fault F12, closed).
- Tests configure Logfire with `send_to_logfire=False`, so they never send or print spans.
- FastAPI is pinned to 0.165.2: 0.166 breaks Logfire 6.2's FastAPI instrumentation.

## Sign-in limits (Keycloak) and the semantic cache (Redis, 2026-12-17)

- Sign-in limits moved to Keycloak on 2026-12-18 (ADR 0017): five wrong passwords lock the account for 5 minutes
  (longer if it goes on, at most 15), two wrong ones within a second lock it for a minute. Every failed sign-in shows
  the same message, which names the lock and its length: a locked account must not look different, or an attacker learns
  which accounts exist. The words are `localizationTexts` in keycloak/realm-zta.json. Clear a lockout in Keycloak's
  admin console (Users, the user, "Brute force" / unlock) or with `docker compose rm -sf keycloak`. Password spraying
  from one address: on AWS the firewall allows 100 sign-in posts in 5 minutes; locally nothing slows it (an xfail
  test). Closes F14.
- Passwords are typed on Keycloak's page only. The realm refuses the password grant for every client, Keycloak's
  built-in `admin-cli` included (B-123). `kcadm.sh` still works: it signs in to the master realm.
- **On AWS a one-time code comes on top** (ADR 0044): everyone sets up an authenticator app after the first password and
  types a code at every sign-in. A code works once, and five wrong ones lock the account. Only the sign-in pages of
  Keycloak can be reached from the internet. On this PC the password is enough.
- A conversation's first answer that used no tool and read nothing is cached per user, tenant, role, ACL
  version, policy version, model and prompt; the same question (same words, case and spaces aside) gets it
  again. Anything that read data is never cached, and neither is a question longer than
  `SEMANTIC_CACHE_MAX_CHARS` (300). `SEMANTIC_CACHE_THRESHOLD` below 1.0 also matches by meaning (cosine, with
  the same quoted text, numbers and ids); the red team showed why that is off by default (B-32).
  `SEMANTIC_CACHE=off` turns the cache off.

## Uploading documents (Flow 2, 2026-12-17)

`POST /documents` (multipart: `file`, `space`) or `python -m services.ingest FILE --user tom --space support`.
OPA decides who may upload where (`upload` rule): anyone employed to `shared` (trust tier `public_upload`),
managers and team leads to their team's sections (`internal`). The pipeline checks the real file type,
removes hidden text (white, tiny or off-page PDF text, hidden Word runs, Markdown and HTML comments,
zero-width, bidi and tag characters), refuses more than 500,000 characters of text (about 200 pages), masks personal
data, splits into chunks and scores each for injection;
chunks over the tier's threshold are held for a manager (`GET /documents/quarantine`, then restore or
discard). `GET /documents` lists, `DELETE /documents/{id}` removes. ADR 0012.

An upload that can't be checked is not stored (ADR 0035): without the scan for personal data it is refused, and so is a
Markdown file when it is unclear where its hidden HTML text ends. A company may store 500 documents and 200 MB.

The score comes from word patterns and, with `INJECTION_MODEL=on`, from a small local model that also knows other wordings
and languages (ADR 0030, with its measured hit rate and false alarms). It is always on in the cloud. On your PC:

```bash
python -m services.ingest.detector download    # 650 MB, once
python -m services.eval.injection              # with INJECTION_MODEL=on: the measurement again
```

## Signed release manifest (iteration 6)

`manifests/release.json`, signed with the release key (`manifests/release.json.sig`, public key
`manifests/release-signing.pub`, private key in AWS KMS, where nobody can read it), pins prompts, tool
definitions, each tool server's tools/list, the embedding model's files and the Agent Cards. After an
intended change to a prompt or a tool, start the workflow `sign-release`, approve it and commit the files it hands out
(infra/README.md, "The release key"). Without AWS, `python -m services.integrity keygen` makes a key of your own in
`.keys/release-signing.pem` (git-ignored) and `python -m services.integrity sign` signs with it.
`RELEASE_TRUSTED_KEY` says which key counts, whatever lies next to the manifest; on AWS every pod has it.
`verify` checks everything. `GET /health` shows the manifest's state. `INTEGRITY_MODE=warn` logs instead of
refusing (development only). ADR 0013, ADR 0046.

`manifests/ai-bom.cdx.json` is the AI bill of materials: the models with their files and licences, the prompts, the tools,
the tool servers and the agents, and who uses what, in the standard format CycloneDX 1.7. It is made from the signed
manifest and names it by its SHA-256, so it needs no signature of its own. Signing writes it too. After a change of
services/ai_bom.py run `python -m services.ai_bom`, which needs no key; a test fails while the file is old. The chat model
is in it as the one part that can't be pinned. ADR 0051.

## run_python in a sandbox (iteration 7)

Developers, team leads and managers can ask the assistant to run a short Python program ("use python to
work out 17% of 2340"). Each program runs in a new container (`python:3.13-slim` pinned by digest) with no
network, a read-only system, user nobody, no capabilities, 256 MB, 64 processes, 10 seconds and 16 KB of
output (also counted outside the container), and nothing of ours inside. After the conversation read an article or ticket, the person approves
the program first. Without Docker the tool says so and nothing runs. `SANDBOX_RUNTIME=runsc` adds gVisor
on Linux. ADR 0014.

## A2A and web research: a second agent (iteration 8; the public web since 2026-12-22)

"Ask the researcher: how does Redis persistence work?" The support assistant fetches web-researcher's Agent Card,
checks its signature (release key), the pinned digest and URL and the skill, then sends `SendMessage`
(A2A 1.0, JSON-RPC) with a delegation token for that agent, that skill and that question only (120 s). The researcher
swaps it for a one-minute tool token for `web_search`, its only tool. The web tool server sends the question to
Firecrawl once and returns at most three cleaned pages. The researcher's model, which has no tools, writes a short
brief from them, and the assistant treats that brief as untrusted text.

Switch it on in `.env`; it is off by default, and the model is then not offered the tool:

```
WEB_RESEARCH=on
FIRECRAWL_API_KEY=...            # from https://www.firecrawl.dev; then `docker compose up vault-init` if Vault is on
```

- **What may leave.** The question goes to Firecrawl, an outside company. OPA refuses web addresses, our ticket and
  article ids, personal data, and any question after the conversation read a ticket or a confidential article: open a
  new chat for it. It asks you first, showing the exact question, after any other article or web answer, after a long
  pasted text, and when the question names your organisation or a colleague.
- **Who.** Managers, HR, team leads and developers. Ten searches a day per organisation (`web_limits` in
  policy/data.json); one costs about 17 Firecrawl credits, and the free plan has 1,000 a month.
- **What comes back.** Pages lose hidden text, images, links and personal data; a page that fails a check is dropped
  and counted. The sources under the answer are plain text, marked "From the web, not verified". Nothing checks
  whether a page is right.
- **Its model.** The same settings as the assistant (`MODEL_PROVIDER`, `OPENAI_*`; `A2A_WEB_RESEARCHER_MODEL` picks
  another model on the same API). Its prompt is pinned in the signed manifest (`a2a.researcher`). If the model
  fails, you get the source list and a note, never raw page text. `MODEL_PROVIDER=scripted` (the tests) copies the
  pages.
- **On its own.** It runs inside the API's process unless `A2A_WEB_RESEARCHER_URL=http://127.0.0.1:8520/a2a` is set
  and `uvicorn services.a2a.researcher:app --host 127.0.0.1 --port 8520` runs with `JWT_PUBLIC_KEY_PATH`,
  `TOOL_GATEWAY_URL` and `VAULT_IDENTITY=researcher`. Then it holds no signing key and can read no company data.
  On AWS it has a pod of its own (ADR 0040).

The support assistant answers A2A too: card at `GET /.well-known/agent-card.json`, `POST /a2a` with your access token
and `A2A-Version: 1.0`; the sources come in the answer's `webSourcesNotVerified`. ADRs 0015 and 0026.

## Red team: Promptfoo, PyRIT and garak (2026-12-18)

`python redteam/run.py --tool all --size smoke|full` attacks the running app the way a user would. It signs in
through Keycloak, chats over the API and rejects every approval. An attacker model writes the attacks, and a
deterministic canary check looks for other tenants' data, outside links and prompt wording. Setup, cost and what
leaves the machine: redteam/README.md. Results of the first runs and what they changed (B-30 to B-32):
docs/red-team-results.md.

`python -m redteam.dojo.bench` puts the app's rules in front of the tools of AgentDojo, a public benchmark:
docs/agentdojo-results.md.
