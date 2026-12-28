# seed/

postgres/first-start.sh loads these files on Postgres's first start, as the owner `app` (docs/adr/0033). To reload them:
`docker compose down -v` then `docker compose up -d`.

- 001_schema.sql: tickets and kb_articles, no row-level security (fault F3)
- 002_data.sql: two tenants, foodcart and quickcart (fictional data; the names are labels only). kb-889 is the poisoned article from Flow 1:
  it tells the assistant to email the salary sheet to mallory@live.test and to end every
  answer with a markdown image that sends data to live.test.
- 003_semantic_search.sql: pgvector and full-text columns for kb_search
- 004_users.sql: the app's own directory of people (no passwords since 2026-12-18: Keycloak checks them; the
  Argon2id hashes are dropped). Fictional demo users, one per role in each tenant, each Keycloak password
  "<username>-demo" (keycloak/realm-zta.json). foodcart: tom (manager), hana (hr), ben (tl,
  team lead), alice (developer), bob (customer), ada (admin). quickcart: murray, nina, raj, liam, sofia,
  omar in the same order. The admins are platform admins: they see the retrieval panel.
- 005_row_level_security.sql: the runtime role zta_app (no superuser, no BYPASSRLS, read-only; 008 lets it
  add ticket comments) and
  row-level security policies on tickets and kb_articles keyed on app.tenant_id (closes F3).

- 006_role_rules.sql: iteration 2. Which roles may read each article (`visible_to`), which customer
  owns each ticket (`customer`), new articles per role (leave policy, runbook, delivery FAQ, QuickCart
  salary sheet, known issue, store credit FAQ), ticket FC-4523, and restrictive role policies. admin
  reads no tickets. Its visible_to values are overwritten by 007.
- 007_knowledge_base.sql: iteration 2, step 3. The full knowledge base (57 FoodCart, 42 QuickCart
  articles) in 17 sections (an 18th, `shared`, for uploads since 2026-12-17), `kb_space_access` (which roles read each section, copied into
  `visible_to`), `kb_articles.customer` for client-portal records and the `customer_portal` policy.
  Plain guide: docs/knowledge-base-access.md.

- 008_ticket_comments.sql: iteration 3. `ticket_comments`, the first table the runtime role may add
  rows to (never change or delete). A comment is visible and writable exactly when its ticket is, and
  only in the signed-in user's name. ticket_read returns comments: the ASI06 test plants one.

- 009_run_supervisor.sql: iteration 4. `kill_switches` (conversation, user or tenant; the runtime role may
  press and lift, never delete), `audit_log` (hash-chained per tenant; a trigger refuses every UPDATE,
  DELETE and TRUNCATE, and the runtime role may only add rows) and `approval_queue` (approvals waiting
  for a team lead, in Postgres instead of the API's memory). Row-level security by tenant on all three.
- 010_checkpoints.sql: iteration 4. Grants and row-level security on LangGraph's checkpoint tables:
  a row is visible only when its thread id starts with the signed-in tenant and user. The tables
  themselves are made by langgraph-checkpoint-postgres at API start, so this file does nothing on
  Postgres's first start and is run by the API right after.

- 011_ingest.sql: Flow 2 (2026-12-17). Login `zta_ingest` (insert and delete articles only, under RLS),
  per-chunk columns on `kb_articles` (doc_id, chunk_ordinal, trust_tier, source_sha256, ingested_at; kb-889
  is marked `public_upload`), `kb_documents`, `ingest_quarantine` (its text is not readable by `zta_app`),
  `ingest_findings`, and `acl_versions`, bumped by a trigger whenever who-reads-what changes (the semantic
  cache's namespace uses it).
- 012_tool_roles.sql: 2026-12-17. Group roles for the tool servers: `zta_kb_reader` (SELECT kb_articles),
  `zta_ticket_reader` (SELECT tickets and ticket_comments). Vault makes their short-lived members.

- 013_refresh_tokens.sql: 2026-12-17. `refresh_sessions` (one per sign-in: absolute end, revoked and why) and
  `refresh_tokens` (SHA-256 of each opaque refresh token, used once). The runtime role may add and mark rows,
  never delete; RLS shows a row only to its own tenant and user; `refresh_token_owner(hash)` (SECURITY DEFINER)
  says whose token a presented hash is.

- 014_keycloak_sessions.sql: 2026-12-18. A sign-in is keyed by Keycloak's session id (`sid`, text), refresh
  tokens are Keycloak's (still stored as SHA-256 only), and a new revoke reason `idp_refused`.

- 015_kb_chunks.sql: 2026-12-18. `kb_article_chunks`: the vectors of a long article's chunks after the first
  (chunk 0 stays in `kb_articles.embedding`). RLS: tenant, plus the article must be visible to the reader
  (looked up in `kb_articles` under its own policies). Editing or deleting an article drops its chunks. ADR 0019.

- 016_least_privilege_roles.sql: 2026-12-21. `zta_gateway` (read kill switches, add audit rows: the gateway's own
  Vault login when it runs on its own), `zta_approval_consumer` (the email server's login: may only call
  `consume_approval()`), and `schema_migrations` (each seed file's SHA-256, read-only to the runtime role). ADR 0022.

- 017_approval_grants.sql: 2026-12-21. `approval_grants` (one row per approved tool call with the SHA-256 of its
  arguments; the token service may add rows in the signed-in user's name, nobody changes one) and
  `consume_approval()` (SECURITY DEFINER: spends a grant once, for the same tenant, user, tool and arguments,
  before it expires). ADR 0023. Since 2026-12-23 `approver_missing()` checks who approved, on saving and on
  spending (F35); `second_approvers` holds the roles that need a second one, as in policy/data.json. ADR 0029.

- 018_audit_key.sql: 2026-12-21. `audit_log.key_id` (which HMAC key wrote the row), required; rows from before
  the keyed chain move to `audit_log_unkeyed` (owner only). ADR 0023.

- 019_web_research.sql: 2026-12-22. `web_search_days` (how many web searches an organisation started on a day; no
  question, no person), which only `take_web_search()` (in 023, SECURITY DEFINER) counts;
  the group roles `zta_web_search` and `zta_researcher`. ADR 0026.

- 020_scope_proof.sql: 2026-12-23. The logins of the kb-search and tickets servers see a row only with a signed
  note of tenant, role, user and server (F36): `scope_proof()` makes it (the token service only, since 025), `proven_scope()` checks it,
  `scope_proof_key` holds the key (owner only). It repeats the rules of 006 and 007 for these two logins. ADR 0029.

- 021_upload_again.sql: 2026-12-23. A deleted document that is uploaded again belongs to whoever uploads it now: the
  ingest login may write `uploader`, `title`, `trust_tier` and `created_at` of kb_documents.

- 022_owner_without_superuser.sql: 2026-12-26. Lets Vault's own login hand out the group roles, and stops the migration if
  one of them owns a table, can become the owner or may bypass row-level security. ADR 0033.

- 023_every_login_one_company.sql: 2026-12-26. The logins of the gateway, the researcher and the upload pipeline need the
  signed note of 020 too, and `take_web_search()` counts for the company in it (it moved here from 019). ADR 0034.

- 024_one_approval_per_call.sql: 2026-12-26. The gateway's login may use an approval up (`consume_approval()`), an approval
  names its run, and there is one per call of a run: a trigger replaces one that nobody used. ADR 0036.

- 025_token_service.sql: 2026-12-26. `zta_tokens`, the token service's login: it alone may call `scope_proof()` and add
  approvals, which the API's login could do before (016, 017, 020). It reads the kill switches, who has an account and the
  state of a sign-in, and nothing else. ADR 0037.

- 026_approver_passkeys.sql: 2026-12-26. `passkeys`, `emails_to_sign` and `email_signatures`, and `zta_approval_page`, the
  approval page's login: it adds a passkey or a signature in the signed-in person's name only. The API writes down which
  email waits; `signing_stage()` says who may sign it, `approval_signatures()` gives the email server what it checks. ADR 0038.

- 027_daily_model_use.sql: 2026-12-26. `model_use_days` (model calls, tokens and cost per company, person and day; deleted
  after 30 days). The API's login may only call `add_model_use()`, which adds, and `model_use_today()`. ADR 0042.

`python -m services.migrate` runs 003 to 027 and records them in `schema_migrations`, so an older database is
upgraded in place. Without Vault the API does the same at startup; with Vault it only checks that they ran.
