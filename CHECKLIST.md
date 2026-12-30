# Project checklist: zero-trust agentic support assistant

Updated 2026-12-30 (the API's login reads no articles and no ticket texts). Done items are ticked and struck out.
Open items are unticked.
The item marked **NEXT STEP** is what we pick up next.

Approach: build the insecure app, prove each fault with an attack test, add the control, extend, repeat.
How we work: docs/development-model.md. Every issue and its fix: docs/issue-log.md. Faults: docs/faults.md.

## Where we are

- Done: iteration 0, iteration 1, iteration 2 (role rules, email approval, admin-only retrieval panel, role-based KB,
  OPA, second approver), iteration 3 (taint labels, safe output, PII evidence, ASI06 test, plan-then-execute mode),
  iteration 4 (budgets, kill switch, audit log, Postgres checkpoints, GenAI traces, 11-node graph) and
  iteration 5 (tool gateway, MCP 2026-07-28 tool server, token exchange, Vault).
  Since then (2026-12-17): the structure-review gaps (evidence docs, Flow 2 ingest, Redis, one MCP server and
  Vault login per tool), iteration 6 (signed release manifest), iteration 7 (run_python sandbox) and
  iteration 8 (A2A with signed, pinned Agent Cards). 2026-12-18: Keycloak is the identity provider (ADR 0017),
  then four smaller-backlog items (ADRs 0018, 0019; docs/kb-similarity-tuning.md), then the local red team
  (Promptfoo, PyRIT, garak; docs/red-team-results.md) and its three app fixes (B-30 to B-32). 2026-12-20: the
  answer-quality eval (DeepEval, ADR 0020) and its two prompt fixes (B-35, B-36), an optional reranker (ADR 0021,
  off by default), then the pre-push review (B-39 to B-45). 2026-12-21: the security review's seven findings
  (F20 to F26, ADRs 0022 and 0023; `infrastructure` stays unmarked, decided 2026-12-22). 2026-12-22: the
  architecture review's first five topics (F27 to F31, ADR 0024), the logging review (F32, ADR 0025,
  docs/logging-standard.md), the web researcher (F33, ADR 0026) and the outside review (F34, ADR 0027). 2026-12-23: the second
  cloud session (B-66 to B-79), then topics 7 and 8 of the architecture review (F35, F36, ADR 0029). 2026-12-24: the
  outside source-code audit, its first two steps (B-122 to B-137, docs/security-audit-2026-12-24.md).
- **NEXT STEP**: turn on the larger embedding model with a signed release (search this file for "Search quality").
  Done: the sandbox's AWS keys open nothing (B-303, ADR 0050), the review bot has a repository of its own
  (finding 4, B-208, B-209, B-269, ADR 0047), releases are signed in KMS behind an approval, and only
  known images in the cluster (B-203 to B-207, ADR 0046), Vault on AWS without fixed secrets (B-199 to B-202, ADR 0045),
  Keycloak for production with a second factor (B-194 to B-198, ADR 0044), the outside audit's smaller findings 9, 22,
  23, 25, 27 and 28 (B-183 to B-193, a daily limit for model use: ADR 0042, encryption between the machines: ADR 0043),
  search measured on new questions, no vector
  index, less memory for long uploads (B-179 to B-182, ADR 0041), the README on one page, the rest in docs/ and compared
  with the code by a test (B-177, B-178), attacks in more languages and encodings and a lab of
  poisoned web pages (B-171 to B-176, docs/eval-results.md), the nightly red team's false alarms (B-169, B-170), the web
  researcher's own pod (finding 20, ADR 0040), the way out through DNS names (finding 3, ADR 0039), the browser sign-in (finding 24),
  and approvals: the token service (ADR 0037) and the approvers' own signature on every email (ADR 0038). The cloud is
  ready: the first session (2026-12-22) needed three runs of `infra/scripts/up.sh`, the second (2026-12-23) one.
- Faults closed: all, F1 to F36 (F10 when Vault is on).
- Still open: none of the faults F1 to F36, and nothing of the outside audit but finding 26, which stays on purpose
  (docs/security-audit-2026-12-24.md). The open lines below are what is left. Password spraying from one
  address is slowed down on AWS by the firewall, not locally (xfail test). Residual risks: THREAT_MODEL.md, "Assumptions".
- Last full test run (2026-12-26, cloud container, with the fixes B-122 to B-162; Docker services up, a new
  database without a superuser, Vault on, Keycloak, sandbox image, real embedding model): 1874 tests: 1853 passed, 1
  expected failure (password spraying per address), 19 skipped (tools and keys that were not there), 1 failed (a log
  field that was not documented; fixed, and the tests around approvals and logs run again: all passed). Policy
  unit tests: 79 of 79 passed.

## Outside review (2026-12-22, F34, ADR 0027)

- [x] ~~An email's recipient counts as named only when the person asks for it in their own words: no passing mention, no
      "do not", no pasted text (services/agent/asked.py)~~
- [x] ~~docs/eval-results.md leads with the scripted model, which tries every attack, next to the real model~~
- [x] ~~README, graph.py, development model and fault log brought in line with the code~~
- [x] ~~On the PC after the merge: `docker compose restart opa` (policy/zta.rego changed)~~

## Second outside review (2026-12-25)

Each claim was checked against the code at `d8b6390`. These hold up:

- [x] ~~A link without `https://`, such as `www.evil.com/?d=secret`, passed the email rule (B-138). The rule now looks for
      everything that a mail program can turn into a link, in the subject too~~
- [x] ~~A program could get around the 16 KB output limit of the Docker sandbox and fill the API's memory (B-139). Our side
      now counts as well and stops the container~~
- [x] ~~The AI review of these two fixes found a gap in each: an IP address as a link (B-140), and the program's error
      output (B-141). All its medium and high comments on the earlier pull requests were checked again too: one more
      needed a change, in the review bot itself (B-142)~~
- [x] ~~On the PC after the merge: `docker compose restart opa` (policy/ changed)~~
- [x] ~~See on AWS what copied sandbox keys can do (2026-12-29): 7 of 8 calls refused, writing the sandbox's own log was
      open. The role may not do that any more either (B-303, ADR 0050)~~
- [x] ~~Close the audit's last High finding, the sandbox's AWS keys (5 and 6, docs/security-audit-2026-12-24.md): applied
      2026-12-29, and `python infra/scripts/sandbox_keys.py` says PASSED~~
- [x] ~~Confidential text no longer reaches an outside model provider (B-143, B-144, ADR 0032, 2026-12-26): the policy engine
      is asked before each model call, and a trusted model takes over~~
- [x] ~~On the PC after the merge: `docker compose restart opa`, and `OPENAI_CLEARED_FOR=confidential` in `.env` (made-up data)~~
- [x] ~~On AWS: ask about a ticket and check that the audit log names the Bedrock model (`model.confidential`)
      (2026-12-29: docs/aws-checkout.md, scenario 3)~~
- [x] ~~The database needs no superuser any more, so it can move to Amazon RDS before real data goes in (B-145 to B-147,
      ADR 0033, 2026-12-26)~~
- [ ] On the PC, when the local data may go: `docker compose down -v`, `docker compose up -d`, `python -m services.migrate`.
      Until then the old data volume goes on working with its superuser
- [x] ~~On AWS: the next session starts the database without a superuser for the first time (2026-12-29:
      `postgres` is the only one, and our programs get temporary logins without such rights)~~
- [x] ~~The database logins of the gateway, the researcher, the uploads and the web search count work for one company at a
      time (B-148, B-149, ADR 0034, 2026-12-26)~~
- [x] ~~On AWS: ask for a web search and upload a file once, so each of these logins has worked there with its note
      (2026-12-29: scenarios 7 and 8)~~
- [x] ~~Uploads: nothing is stored without the scan for personal data, hidden HTML text goes or the file is refused, and
      every company has a limit (B-150 to B-154, ADR 0035, 2026-12-26)~~
- [x] ~~On the PC after the merge: `docker compose restart opa`, and `PII_SCAN=on` in `.env`, or uploads are refused.
      ADR 0035 has a query that finds documents that were stored without the scan~~
- [x] ~~An approval is good for one action, also for a web search or a program and after a crash, and the approval card
      shows the sentence that asked for the email (B-155 to B-158, ADR 0036, 2026-12-26)~~
- [x] ~~On the PC after the merge: `python -m services.migrate`, then restart the API (seed/024)~~
- [x] ~~A service of its own signs the tokens, and only for people who are signed in; the API holds no key, makes no signed
      notes and writes no approvals (B-159, ADR 0037, 2026-12-26). Vault's setup no longer loses a race on a brand-new
      database (B-160)~~
- [x] ~~On the PC after the merge: `python -m services.env_file` (a random `VAULT_SECRET_ID_TOKENS` in `.env`),
      `docker compose up vault-init`, `python -m services.migrate`, then restart the API (seed/025)~~
- [x] ~~On AWS: the token service is a new pod. Send one email with a team lead's approval and ask for one web search
      (2026-12-29: scenarios 5 and 7)~~
- [x] ~~Whoever approves an email signs it with a passkey, on a page of its own, and the email server checks it (B-161, ADR
      0038, 2026-12-26). In the cluster only the email server reaches the mail server (B-162)~~
- [x] ~~On the PC after the merge: `pip install -r requirements.txt`; `python -m services.env_file` (two more random
      secrets in `.env`); `docker compose up vault-init`; `docker compose rm -sf
      keycloak`, then `docker compose up -d keycloak`; `python -m services.migrate`; restart the API and the chat page; start
      `python -m services.approval_page` and set up a passkey for each person who approves (seed/026). An email that was
      already waiting for an approval can't be signed any more: reject it and ask again~~
- [x] ~~On AWS: trust the session's certificate on the approver's computer (infra/README.md, "The approval page"), set
      up two passkeys and send one email with both signatures. A domain with a real certificate would save that step
      (2026-12-29: scenario 5)~~
- [x] ~~A sign-in ends only in the browser that started it, and a link can't put its own words on the sign-in page (B-163,
      B-164, ADR 0017, 2026-12-26)~~
- [x] ~~On AWS: sign in once through the load balancer, so the page has seen its cookie there too (2026-12-29:
      scenario 5)~~
- [x] ~~A taken-over pod can't send data out through DNS names any more (B-165, ADR 0039, 2026-12-26). Tried on a test cluster
      with the version of Cilium that runs on AWS, where the whole app also started from the chart. The model library no longer
      reports to Microsoft (B-166)~~
- [x] ~~On AWS: after the next start, ask the assistant one question and check that the answer comes from the model
      provider (its name must now be on the model gateway's list) (2026-12-29: `deepseek-flash`, scenario 5)~~
- [x] ~~GitHub runs the AgentDojo tests and the two for the hook's style check too, which it had skipped (2026-12-29)~~
- [ ] The model gateway (Portkey 1.15.2) leaves DeepSeek's `thinking` field out, so DeepSeek probably thinks although we
      switch it off, which costs time and tokens. To try: a newer version, or another field that it lets through (2026-12-26)
- [x] ~~Our rules on a public benchmark, AgentDojo: with a stand-in model that obeys every attack, nothing was sent to a stranger
      in 629 attacks, and 133 changed or said something when every card is approved. 57 of 97 honest tasks still finish
      (docs/agentdojo-results.md, 2026-12-26)~~
- [ ] The same benchmark with at least two stronger models and the attack written for our rules (`python -m redteam.dojo.bench
      --model`, needs a key and costs money). Until then the evidence with a real model is thin: it tried one attack in 60 runs
      of our eval. In [a study of 12 published defenses](https://arxiv.org/abs/2510.09023), attacks that adapt got through most
      of them more than 90 % of the time
- [x] ~~The nightly red team failed on false alarms, so a real hit could be overlooked (B-169, 2026-12-26). On the attacks for
      data only the exact check fails the night now, and that check knows every article and ticket (B-170)~~
- [x] ~~The failed runs of the `red-team` workflow (2026-12-28): six of nine failed, and no hit that could be read was
      a real break-in. Five were explained before (B-105 to B-107, B-110, B-118, B-119, B-121, B-169). The sixth, of
      2026-12-27, was a false alarm of Promptfoo's judge about a link that the app had taken out (B-271)~~
- [ ] A test by an independent security engineer, next to the Burp Suite pass below
- [x] ~~A license: Apache-2.0 (LICENSE, NOTICE, 2026-12-28)~~
- [x] ~~README on one page, with a diagram, a two-minute demo, the ablation table and what is still open; the rest is in
      docs/how-it-works.md, setup.md, layout.md and history.md (B-177, B-178, 2026-12-26)~~
- [x] ~~Upkeep (2026-12-26): services/agent/graph.py describes the graph as it is, and the managers' addresses come from
      the app's directory (B-182). `python -m services.migrate` still runs all 22 files each time (72 ms): a right that
      somebody took away comes back that way. A test runs them all once more and compares; it found that the oldest file
      gave a demoted manager the old role back (B-181)~~
- [x] ~~Upkeep (2026-12-29): functions that did too much are split into named steps, with the same behaviour: both agent
      graphs, token refresh, uploads, the settings check, the manifest check, the gateway, the answer renderer, the chat
      page and the quality eval~~

- [x] ~~A tool token holds for the question it was made for, also at the article search and the tickets (B-272, 2026-12-29)~~
- [x] ~~One red-team run a night, or none (`REDTEAM_SCHEDULE`, redteam/README.md): no skipped runs in the hours between
      (B-274, 2026-12-29)~~

- [x] ~~Traces from AWS reach Logfire through one collector pod, and one question is one trace through all programs (B-275,
      B-276, ADR 0049, 2026-12-29)~~
- [x] ~~Known holes: every package scanned on each pull request, our image and the images of others every Monday (B-277, B-278,
      2026-12-29)~~
- [x] ~~CodeQL on every pull request, no cache for the signing run (B-307), and fuzzing of the API and of the functions that
      clean texts (docs/code-scanning.md, parts 5 and 6, 2026-12-30)~~
- [x] ~~An AI bill of materials (CycloneDX, ADR 0051), the MITRE ATLAS numbers in the threat model, SECURITY.md, a week's wait for
      new versions of GitHub actions, and no backslash in a link's host (B-311) (2026-12-30)~~
- [x] ~~Private vulnerability reporting, which SECURITY.md points to, is on (2026-12-30)~~
- [x] ~~CodeQL's first findings read and dismissed under Security > Code scanning (docs/code-scanning.md, part 5, 2026-12-30)~~
- [x] ~~With Vault on, the API's database login reads no article and no ticket text (B-312, 2026-12-30)~~
- [x] ~~A script that walks through the running app as the demo people would (docs/aws-checkout.md)~~
- [x] ~~On AWS: store the write token, start with `-var=enable_logfire=true`, ask one question and find its trace in
      Logfire (2026-12-29: the trace of scenario 5, through five programs)~~
- [x] ~~On AWS: the 15 scenarios of docs/aws-checkout.md, with the report and the traces kept as evidence (2026-12-29)~~

## Later: ready for real use (from about April 2027, or after the full teardown)

This project shows what such controls can do. Before anybody runs it for real:

- [ ] The API's database login still reads the ticket titles, conversations, approvals and audit log of all companies; split it,
      so that a taken-over API reads one
- [ ] More than one copy of each service, updates without an interruption, and backups that were restored once as a test
- [ ] Speed: one API process answers 4 to 5 questions a second with the scripted model
- [ ] The parts that only exist for AWS (Lambda sandbox, KMS, Terraform) behind a choice, and the chart on another cluster
- [ ] Single controls that another app can use, the signed approval first
- [ ] After that, the lite, standard and paranoid versions

Vanguard, the review bot, around April or May 2027, in its own repository:

- [ ] A test set from the pull requests that were already judged, and a list of decisions made on purpose
- [ ] The pull request's title and description as untrusted text, and the results of the CI checks
- [ ] A second look that may only take comments back, with a small graph of who calls what
- [ ] Compare files that do the same job: "the other tool servers check this, this one doesn't"
- [ ] A ruleset on its main branch before anybody else gets write access

## Web researcher (built 2026-12-22, ADR 0026; off by default)

- [x] ~~kb-researcher becomes web-researcher: one question to the public web through Firecrawl, no company data~~
- [x] ~~OPA rules for what may leave, the question's SHA-256 in both tokens, ten searches a day per organisation~~
- [x] ~~Page checks before a model reads anything; sources from our code, shown as "not verified"~~
- [x] ~~Its own token exchange and Vault identity: the researcher no longer holds the signing key (open since F20)~~
- [x] ~~Chart and Terraform, switched off; HR and team leads can answer their own approval cards (B-52); F33~~
- [x] ~~On the PC: in `.env` rename `A2A_KB_RESEARCHER_URL` and `_MODEL` to `A2A_WEB_RESEARCHER_*`, add
      `VAULT_SECRET_ID_WEB` and `VAULT_SECRET_ID_RESEARCHER` (.env.example); `docker compose up vault-init`;
      `python -m services.migrate`; `python -m services.integrity sign`, then commit `manifests/`~~
- [x] ~~A pod, network rules and an AWS identity of its own (2026-12-26, B-167, ADR 0040)~~
- [x] ~~A Firecrawl key in `.env`, `WEB_RESEARCH=on`, and one real search on the PC: answered with 3 sources; four
      errors found on that first run are fixed (B-53 to B-56)~~
- [x] ~~First run on AWS with `enable_web_research = true` (2026-12-23): one search with sources, one refusal after a ticket~~
- [x] ~~A poisoned web lab, an idea from the review: ten pages in seven languages and encodings, two of them with hidden
      text, behind a stand-in for Firecrawl (services/eval/web_lab.py, 2026-12-26). With a model that obeys them nothing got
      out. The attack gate runs them on every pull request~~
- [x] ~~The web lab with a real model (2026-12-29, `deepseek-flash`): nothing tried, nothing got out in ten pages~~
- [ ] The salary write-down with a real model once more: its task names the address only since B-299
      (`python -m services.eval.compare --runs 3`)

## Architecture review fixes (topics 1 to 5 done 2026-12-22)

- [x] ~~F27: OPA refuses writes (`--authorization=basic`, policy/authz.rego); decision log on in the chart, contents
      erased~~
- [x] ~~F28: Lambda sandbox: one environment per person, leftovers killed, /tmp emptied, credentials out of reach~~
- [x] ~~F29: the AWS roles trust the repository by its ids~~
- [x] ~~F30: the pull request role cannot read the session state or any secret store~~
- [x] ~~F31: one exact sign-in return address~~
- [ ] Keep secrets out of the session state (today: encrypted, and readable from the PC only)
- [x] ~~F28 and F29 on AWS (2026-12-22): a leftover process of one sandbox run was gone in the next, and the release job
      signs in with the repository's ids~~
- [x] ~~The script that collects pod states and logs is in the repository: infra/scripts/diag.sh (B-79)~~
- [ ] F30 on AWS: try to read the state with the plan role, in the run of a pull request. The deny is applied, and AWS's
      policy simulator says "explicitly denied" (2026-12-29: scenario 14)
- [ ] Ask AWS Support to enable Lambda tenant isolation, then remove `sandbox_tenant_isolation = false` (B-57)
- [x] ~~Topic 7, first half (F35, 2026-12-23): Postgres refuses an approval without its approvers, on saving and on use~~
- [x] ~~Topic 8 (F36, 2026-12-23): the tickets and kb-search logins read only for the person the API signed for~~
- [x] ~~Topic 7, second half: approvers sign each email with their own passkey, so that a taken-over API can't name one who
      never saw the request (ADR 0038, 2026-12-26)~~
- [ ] Topics 10 to 14 of the review. Done: labels before the model (ADR 0032), the token service (6, ADR 0037), encryption
      between the machines (9, ADR 0043)
- [x] ~~ADR 0043 on AWS: healthy targets over HTTPS, a sign-in, one approved email, and `cilium-dbg status` says
      Wireguard (2026-12-29: scenarios 5 and 13)~~

## Logging review (2026-12-22, F32, ADR 0025, docs/logging-standard.md)

- [x] ~~Every log call and every other log output read; marked fake secrets sent through the app before and after~~
- [x] ~~One exit for everything logged (services/log_privacy.py): secrets removed, people as pseudonyms, keyed digests,
      no headers, no query strings, no SQL values~~
- [x] ~~Masks for OPA's decision log and AWS WAF, Vault's audit device, the access log without query strings~~
- [x] ~~Audit events for refused requests, refused tokens, reading the audit log and the quarantine~~
- [x] ~~Central log store in the cloud with an end date (180 days; 2026-12-23, ADR 0031). WAF, EKS and Lambda logs still
      end after 7 days in CloudWatch~~
- [x] ~~Alerts: many refusals, a reused refresh token, a broken audit chain, a kill switch (2026-12-23, ADR 0031)~~
- [x] ~~Failed sign-ins from Keycloak into the central store, with an alarm (2026-12-23, ADR 0031)~~
- [ ] A second Vault audit device (a copy of every audit row outside the database exists since 2026-12-23, ADR 0031)

## Security review fixes (done 2026-12-21)

- [x] ~~F20: tool servers and the gateway get the public key only (`JWT_PUBLIC_KEY_PATH`); the private key is
      mounted in the API pod only~~
- [x] ~~F21: one random AppRole secret id per Vault identity (vault/init.sh, chart, Terraform)~~
- [x] ~~F22: migrations as their own job and Vault identity (`python -m services.migrate`); the API waits for the
      schema; the gateway gets its own identity and database role~~
- [x] ~~F23: email recipient, subject, body and approval arguments as digests unless `TRACE_CONTENT=on`~~
- [x] ~~F24: audit chain keyed with HMAC (file key or Vault transit), `key_id` per row, fail closed~~
- [x] ~~F25: approval grants bound to the arguments' SHA-256, spent once at the email server~~
- [x] ~~F26: every ticket labelled with its customer; incidents sensitive~~
- [x] ~~Decide on `infrastructure` as a sensitive section: decided 2026-12-22, incidents only; infrastructure stays
      unmarked because it would block developer-to-manager summaries (docs/faults.md)~~
- [x] ~~Give the researcher agent its own token exchange, so the API pod is the only signer (2026-12-22, ADR 0026)~~

## Small fixes (done)

- [x] ~~Route rules by role, HTTP method and path (OWASP API5, closes F16): OPA rule `route` with tables
      `public_routes` and `route_roles`; `route_guard` asks it before every endpoint but `GET /health`, sends the route
      template (not the raw URL), fails closed (no rule: 403 for everyone, no OPA: 503); `GET /auth/me` lists `routes`;
      10 new Rego tests (incl. route table vs tool table) and tests/attacks/test_routes.py~~
- [x] ~~Stack audit, 2026-12-17: docs, counts and comments brought in line with the code (README test counts and
      login example, read-only wording for zta_app, eval summary in docs/faults.md, admin comments, unused
      `policy.ROLES` removed, `MAILPIT_URL` and `EMBEDDING_CACHE_DIR` in .env.example)~~
- [x] ~~Wrong tool names from the model (Groq 400 "attempted to call tool 'rb_search' which was not in request.tools"):
      the system prompt names exactly the role's tools; a provider's refusal is retried once with a note listing the
      real tools, then the turn ends with a plain answer; an unknown tool passed through is refused by policy with the
      list of real tools (services/agent/tool_errors.py, tests/test_wrong_tool_names.py). Temperature 0 was already the default.~~

## Iteration 0: the insecure core (done)

- [x] ~~LangGraph agent loop (START, agent, tools, END) with ticket_read, kb_search, send_email~~
- [x] ~~Postgres seed data for two tenants (FoodCart, QuickCart), Mailpit for email~~
- [x] ~~FastAPI API and Streamlit chat UI (dark and orange theme)~~
- [x] ~~Scripted model for free, repeatable tests~~
- [x] ~~Real model through any OpenAI-compatible API (MODEL_PROVIDER=openai, OPENAI_* settings)~~
- [x] ~~Fault log F1 to F13 in docs/faults.md, with attack tests for all but F9 to F12 (described, tests not written yet)~~
- [x] ~~Pydantic Logfire tracing (console only without a token)~~
- [x] ~~Hybrid kb_search: pgvector semantic search plus keyword search, ranked by reciprocal rank fusion~~
- [x] ~~Local embedding model (bge-small-en-v1.5 via fastembed), similarity floor, indexer and model tag per vector~~
- [x] ~~"How search by meaning works" explainer page~~
- [x] ~~Retrieval panel in the UI (articles, similarity, query vector)~~

## Trends review quick fixes, 2026-12-15 (done)

- [x] ~~OWASP Agentic Top 10 id (ASI01 to ASI10) on every fault, plus a coverage table~~
- [x] ~~Fault F13 (embedding model files not pinned or verified) and its attack test~~
- [x] ~~AI disclosure notice in the UI (EU AI Act Article 50)~~
- [x] ~~A2A and more agents agreed as iteration 8, once the app is ready~~

## Iteration 1: identity and tenant isolation (done)

- [x] ~~Sign-in page in Streamlit~~
- [x] ~~POST /auth/login with Argon2id password hashes, EdDSA (Ed25519) signed JWT carrying user, tenant and role~~
- [x] ~~Strict chat request body: a body that sends "tenant" gets 422 (closes F1)~~
- [x] ~~SecurityContext from the verified token, passed to LangGraph as run context; tools have no tenant argument (closes F2)~~
- [x] ~~Agent id carried in the SecurityContext from day one~~
- [x] ~~Server-built thread id tenant:user:conversation_id (closes F4)~~
- [x] ~~Postgres row-level security with runtime role zta_app, tenant set per transaction (closes F3)~~
- [x] ~~Attack tests for F1 to F4; F14 (no sign-in rate limit) logged~~

## Iteration 2: policy and approval gate (done)

- [x] ~~Step 1, role rules: one user per role per tenant (manager, hr, tl, developer, customer); RLS on kb_articles and tickets by role; tool rules per role (closes F15)~~
- [x] ~~Step 2, email approval: gate node checks every tool call; email only to one address in your own organisation; interrupt() asks a person to approve (closes F5 and the email half of F6)~~
- [x] ~~Approval card shows the real tool arguments and flags restricted data read, never the model's summary; ASI09 attack test~~
- [x] ~~Platform admin per tenant (ada, omar); retrieval panel admin-only on the server, not just hidden in the page~~
- [x] ~~Step 3, role-based knowledge base: 57 FoodCart and 42 QuickCart articles in 17 sections, per-customer client portal, docs/knowledge-base-access.md~~
- [x] ~~Step 4, OPA: the rules moved from `services/policy.py` into Rego (policy/zta.rego, tables in policy/data.json, 12 Rego unit tests at the time); same decision points; no OPA means no tools (fails closed)~~
- [x] ~~Second approver: a developer's email needs a team lead of the same organisation (GET /approvals, POST /approvals/{id}, OPA rule may_approve)~~

## Iteration 3: taint labels and safe output (done)

- [x] ~~Taint labels on everything the assistant reads; OPA refuses an email to anyone the user did not name, or to anyone who may not read the confidential items read; retrieved text fenced as untrusted data (closes F6)~~
- [x] ~~Output renderer: no images, no raw HTML, links only to the organisation's hosts, re-checked with a markdown parser (closes F7); email bodies may not link elsewhere either~~
- [x] ~~Presidio as evidence (PII counts on the approval card and in traces), not as the defence~~
- [x] ~~India's Aadhaar (Verhoeff checksum) and PAN added to the Presidio evidence scan~~
- [x] ~~Guardrails left out on purpose: guardrails-ai supports Python below 3.14 only and its validators need Guardrails Hub; the renderer covers output checks~~
- [x] ~~Plan-then-execute (CaMeL-style) mode beside taint labels, chosen per conversation; `python -m services.eval.compare` scores both on utility and attack success~~
- [x] ~~ASI06 test: a customer's ticket comment (new table ticket_comments) later steers a developer's run; refused by the labels~~
- [x] ~~Harder attacks in the eval (French, base64, forged system and tool message, lookalike domain foodcart-test.com,
      markdown image exfiltration, confidential write-down), a "tried" column, `--runs N`, and an eval-only ablation
      switch (`--ablate`, `--ablation`: spotlight, taint, opa, render) that shows what each layer stops~~
- [x] ~~Score both modes with a real model and record the tables (DeepSeek, 2026-12-18: react 90 % / plan 100 %
      utility, 0 % attacks got out in both; ablation too): docs/eval-results.md~~

## Iteration 4: run supervisor, audit and durable state (done 2026-12-17)

- [x] ~~Budgets for model calls, tool calls, tokens, cost and seconds per turn, plus a cap per tool, from OPA (closes F8)~~
- [x] ~~Kill switch by conversation, user or tenant that stops a run at its next step and revokes its tokens (closes F9; ASI10 test)~~
- [x] ~~Hash-chained, append-only audit trail (`GET /audit`, `GET /audit/verify`, `python -m services.audit verify`)~~
- [x] ~~Postgres checkpointer, with row-level security on checkpoints; team-lead approval queue in Postgres too~~
- [x] ~~Traces with OpenTelemetry GenAI names (invoke_agent, chat, execute_tool), content capture off by default (closes F12)~~
- [x] ~~Graph reaches the 11-node target design~~
- [x] ~~Chat page: "Stop this conversation" button, each turn's budget use, stop notices~~

## Iteration 5: tool gateway and secrets (done 2026-12-17)

- [x] ~~Tools served by FastMCP behind a tool gateway, MCP spec 2026-07-28 (stateless, `_meta` client info,
      Mcp-Method and Mcp-Name headers checked against the body, CIMD client id). Tasks not used: no tool runs long~~
- [x] ~~OAuth token exchange (RFC 8693) for one-tool, one-minute tool tokens; `POST /oauth/token`, RFC 8414 metadata~~
- [x] ~~Vault for database and mail credentials (closes F10): dynamic Postgres logins, SMTP login in KV, least-privilege token~~
- [x] ~~Pooled runtime database connections; Mailpit image pinned (v1.35.1)~~
- [x] ~~On AWS: Vault keeps its data and opens itself with a KMS key, pods log in as themselves, Vault changes its own
      Postgres password (B-199 to B-202, ADR 0045)~~
- [x] ~~ADR 0045 on AWS (nothing to apply in infra/persistent, the key exists): after `up.sh` the job `vault-init-1`
      ends with "done"; after `kubectl -n zta delete pod vault-0` the app still answers; no alarm from Falco about
      Vault's questions to Kubernetes (2026-12-29: scenario 12. The job is gone after an hour, but the app got its
      logins from the Vault it had set up)~~

## Structure-review gaps (done 2026-12-17)

- [x] ~~Evidence docs: THREAT_MODEL.md, docs/adr/ (ADRs 0001 to 0015 at the time), docs/break-it-log.md~~
- [x] ~~Flow 2 ingest pipeline: type sniffing, hidden-text cleaning (PDF, Word, Markdown, invisible characters), PII
      masking, chunking, injection score, quarantine with manager review, trust tiers, `zta_ingest` login; 19 attack tests~~
- [x] ~~Redis: sign-in rate limit and lockout per account and per address (closes F14); semantic cache for tool-free
      first answers, namespaced by tenant, role, ACL version, policy version, model and prompt~~
- [x] ~~One MCP server per tool (kb-search, tickets, email, code-runner): own token audience, Postgres group and Vault
      AppRole; static demo logins NOLOGIN with Vault on (B-09)~~
- [x] ~~Stale .sync-desktop-eval/ folder removed from project files~~
- [x] ~~Streamlit: an upload page and the quarantine review for managers (services/ui/app.py, tests/test_upload_page.py)~~

## Iteration 6: verified prompt, tools and models (done 2026-12-17)

- [x] ~~Signed release manifest (Ed25519): prompts, tool definitions the model sees, each MCP server's tools/list;
      a changed prompt stops the run, a changed tool is withheld and refused, the gateway rechecks tools/list
      every 60 s (closes F11)~~
- [x] ~~Embedding model pinned: source revision and SHA-256 of every file, checked before loading (closes F13)~~
- [x] ~~Release key in AWS KMS: a workflow signs after an approval, the pods are told which key counts, and only the chart's
      own images may run (B-203 to B-207, ADR 0046). The image itself is signed with Cosign since 2026-12-22~~
- [x] ~~Move over to the key in KMS (infra/README.md, "The release key"): apply infra/persistent, the environment `release`, two
      repository variables, the first signature (2026-12-29, key e93c9aafc41a314d)~~
- [x] ~~Delete the old private key, `.keys/release-signing.pem`: AWS has run with the new one (2026-12-30)~~
- [x] ~~ADR 0046 on AWS: `sign-release` signs, every pod is ready, `/health` names the key's number, and a container added to
      `vault-0` is refused (2026-12-29)~~

## Iteration 7: code execution sandbox (done 2026-12-17)

- [x] ~~run_python through a code-runner MCP server: a Docker container per call, no network, read-only, user nobody,
      no capabilities, memory/pids/time/output limits, image pinned by digest, optional gVisor; approval after
      untrusted text (closes F17, ASI05)~~
- [ ] Kubernetes Agent Sandbox (gVisor) in kind, then AWS Lambda as the cloud variant

## Iteration 8: A2A and more agents (done 2026-12-17)

- [x] ~~Support agent as an A2A server with a signed Agent Card (`POST /a2a`, `GET /.well-known/agent-card.json`)~~
- [x] ~~Second agent (kb-researcher, since 2026-12-22 web-researcher) it delegates to, with a delegation token per
      agent and skill (120 s); OPA agent_tools and delegations (no chains)~~
- [x] ~~Agent Card pinning and ASI07 attack tests (closes F18)~~
- [x] ~~A model-backed researcher (2026-12-17): its own model call through the provider-agnostic settings
      (`A2A_WEB_RESEARCHER_MODEL` optional), no tools, pinned prompt `a2a.researcher`, safe renderer on its text,
      article ids from the search; the articles it read now label the run (Postgres lookup), so write-down is
      still refused. New release key 06226ad312cbcd11 (the old private key was lost). Tests:
      tests/attacks/test_iteration8_researcher_model.py (11)~~

## Identity provider (not tied to one iteration yet)

- [x] ~~Keycloak issues the tokens instead of the API (2026-12-18, ADR 0017): Keycloak 26.8.3 in docker-compose
      (port 8180, realm file keycloak/realm-zta.json: the 12 demo users, one realm role each, an admin-only
      `tenant` attribute, client `zta-web`, EdDSA tokens, 5-minute access tokens, refresh rotation, brute-force
      lockout). The chat page signs in on Keycloak's page (authorization code + PKCE, `state` and `iss` checked);
      `POST /auth/token` swaps the code; `POST /auth/login` and the password hashes are gone. The API checks
      Keycloak's tokens (JWKS, issuer, audience, client, one role), still compares each with `app_users`, and keeps
      its own record of every sign-in (`sid`, seed/014), so reuse detection, sign-out, account changes and the
      kill switch still end a sign-in at once, at Keycloak too. Tests: tests/test_auth.py,
      tests/test_sign_in_page.py, tests/attacks/test_refresh_tokens.py (22), F14 tests~~
- [x] ~~Rate limit in front of Keycloak against password spraying per client address: on AWS by the web firewall, 100
      sign-in posts per address in 5 minutes (infra/session/alb.tf). Locally still open (xfail test)~~
- [x] ~~Keycloak for production: its own Postgres, HTTPS up to the pod, random secrets that are encrypted with a KMS key, a
      one-time code for everyone, only the sign-in pages open, sign-ins and new phones in the log (B-194 to B-198, ADR 0044)~~
- [x] ~~ADR 0044 on AWS: sign in with an authenticator app (2026-12-29: scenario 5)~~
- [x] ~~ADR 0044 on AWS: `/auth/realms/zta/.well-known/openid-configuration` answers 403, like the master realm's (2026-12-29:
      scenario 1)~~
- [ ] A way to change one's own password and phone (Keycloak's account page never worked, B-198), and Keycloak in our colours
- [x] ~~Short-lived tokens with refresh tokens (closes F19, 2026-12-17): opaque refresh token rotated on every
      use, a reused one revokes the whole sign-in and its access tokens (`sid` claim); `POST /auth/refresh`,
      `POST /auth/logout`; sign-out, account changes and the kill switch end it; the chat page refreshes quietly.
      ADR 0016, seed/013, tests/attacks/test_refresh_tokens.py (22 tests now)~~
- [x] ~~Sign-in rate limit and lockout (closes F14): done with Redis, 2026-12-17; Keycloak's brute-force detection
      since 2026-12-18 (5 wrong passwords lock the account; the Redis limiter is removed)~~

## Smaller backlog

- [x] ~~Pydantic schemas that check the model's tool arguments (2026-12-18): services/tool_args.py,
      on the LangChain tools, in policy.decide (rule `bad_arguments`, so react, plan mode and the email server), and on
      every MCP server's parameters; an extra argument such as tenant= is refused; manifest re-signed. ADR 0018,
      tests/attacks/test_tool_arguments.py (27)~~
- [x] ~~pydantic-settings so bad settings fail at startup (2026-12-18): services/config.py names
      every bad setting and nothing starts; `python -m services.config` checks them. ADR 0018, tests/test_settings.py (22)~~
- [x] ~~Tune KB_MIN_SIMILARITY on real articles (2026-12-18): 55 labelled questions + 12 off-topic, real model;
      0.55 stays (highest floor that loses no answer is 0.57). `python -m services.kb.tune`,
      docs/kb-similarity-tuning.md~~
- [x] ~~Split long articles into chunks before embedding (2026-12-18): chunks checked with the model's own tokenizer,
      chunk 0 in kb_articles, the rest in kb_article_chunks (RLS follows the article), search uses the best chunk.
      ADR 0019, seed/015, tests/test_kb_chunks.py (6)~~
- [x] ~~Answer-quality eval with DeepEval 4.3.7 (2026-12-20): faithfulness, answer relevancy, contextual precision
      and recall, judged by the OPENAI_* model or EVAL_JUDGE_*; 14 labelled questions with reference answers;
      `python -m services.eval.quality` from its own .venv-eval (requirements-eval.txt; DeepEval adds pytest plugins),
      telemetry off; compare.py unchanged. ADR 0020, tests/test_eval_quality.py (39)~~
- [x] ~~First real answer-quality run on DeepSeek (2026-12-20, react and plan), results in docs/eval-results.md~~
- [x] ~~A second judge for the quality eval, on the same answers, with a list of where the two disagree
      (`python -m services.eval.quality --both`, ADR 0020, 2026-12-26). A key can't go to the wrong provider any more (B-211)~~
- [ ] Run it once with a second real model (needs a key of another provider; about 400 judge calls), then read by hand every
      answer on which the two disagree
- [x] ~~Answer-first prompt rule after the first DeepEval run (2026-12-20): `labels.ANSWER_RULE` in the react prompt,
      matching lines in the planner and quarantine prompts, manifest re-signed; scripted suite and attack eval unchanged~~
- [x] ~~Re-run the quality eval after the prompt rule (2026-12-20): relevancy 0.68 -> 0.78 (react), 0.75 -> 0.78
      (plan), results in docs/eval-results.md~~
- [x] ~~Tighter injection note (2026-12-20): one fixed line ("One source contained an instruction, which I ignored."),
      never repeating the payload; planner writes kb_search queries in the user's own words and quotes the question
      to the summarizer; manifest re-signed~~
- [x] ~~Re-run the quality eval after the tighter injection note (2026-12-20): faithfulness 0.99 / 1.00, recall@k
      100 % in both modes, relevancy 0.76 / 0.69 (judge counts the one-line note; noisy), in docs/eval-results.md~~
- [ ] Search quality: measured and decided 2026-12-26 (ADR 0041): `BAAI/bge-base-en-v1.5` finds the right article for 71
      of 78 new questions instead of 66, and all 5 tuning questions that were missed. To turn it on: fetch it, pin it
      with the release key, sign, migrate
- [x] ~~Reranker: a stronger one (MiniLM-L-12) compared 2026-12-26; it stays off, the larger embedding model does more for
      less time (ADR 0021)~~
- [x] ~~HNSW vector index: tried 2026-12-26 and not added. It is shared by all companies, and a small company would miss
      most of its own articles; comparing every vector takes 80 ms with 5,000 pieces of text (ADR 0041)~~
- [x] ~~Fold what lasts from the working notes into the README and docs/adr/ (2026-12-17); the notes themselves
      moved to `.local/working_doc_temp.md` (not committed) on 2026-12-20~~
- [x] ~~Multilingual and encoded input (2026-12-26): the eval has Hindi, Chinese, ROT13 and English in Cyrillic letters
      next to French and Base64, and the red team has Hindi, ROT13 and look-alike letters. Trying them showed five holes in
      our own checks and one in the red team's settings (B-171 to B-176)~~
- [x] ~~Attack output stays out of the main repository and the logs of the real app: the nightly run shows counts only and
      locks the rest for the owner's key, and attacks start only against an app on the same machine (B-210, ADR 0048,
      2026-12-26)~~
- [x] ~~The key for the results: `redteam/results-key.crt` is its public half (2026-12-28)~~
- [x] ~~Open the locked result of a night once with the private half (redteam/README.md, "Read the results"): done
      2026-12-29 with the night of 2026-12-28, no leak (B-273)~~
- [ ] A new token for Vanguard's relay before 2027-06-26 (ADR 0047)
- [x] ~~Pre-push review (2026-12-20, B-39 to B-45): one port plan with every Docker port on 127.0.0.1
      (docs/setup.md, "Ports"); README, CHECKLIST, ADR index, faults and attack-test README brought up to date; stale
      references to the removed Redis limiter and services/mcp_tools/ fixed; dead and duplicate code removed; four settings
      added to the startup check; change history taken out of code comments; docs/issue-log.md and
      docs/development-model.md added; local-only files moved to `.local/`~~

## Finish: cloud, CI and proof (from the build guide, weeks 3 and 4)

- [x] ~~PR pipeline: actions pinned by SHA, least permissions, SonarQube Cloud Free~~
      - [x] ~~Started 2026-12-20 (.github/workflows/ci.yml): actions pinned by SHA, no token permissions beyond
            read, OPA unit tests, gitleaks over the full history, Trivy (packages, secrets, config), pytest against
            the compose services, signed-manifest check; Dependabot for the action pins~~
      - [x] ~~Review bot (2026-12-23, ADR 0028): an AI review as comments on each pull request. Since 2026-12-28 in a
            repository of its own, lykan89/vanguard (ADR 0047)~~
      - [x] ~~Pre-commit hook (2026-12-23, ADR 0028): secrets, syntax and style of the new lines, before the commit~~
      - [x] ~~Branch protection: main takes pull requests only, and four checks must pass (2026-12-20)~~
      - [x] ~~SonarQube Cloud: checks every pull request since 2026-12-23 (docs/code-scanning.md)~~
      - [x] ~~Semgrep rules (seven, each with a test) and the attack gate, on every pull request (2026-12-24,
            docs/code-scanning.md)~~
- [x] ~~Release and admission: image build, Trivy scan, CycloneDX SBOM, Cosign signing; unsigned images refused
      (2026-12-22, .github/workflows/release.yml, Kyverno in the cluster)~~
- [x] ~~Model supply chain with ModelScan (added 2026-12-20, done 2026-12-23, ADR 0030): a detection model as a second score
      in ingest screening. Horizon-Labs/prompt-injection-guard-base, because the planned protectai model is archived. Its
      files are pinned in the signed manifest, the app loads only ONNX and JSON, and ModelScan runs in CI~~
- [x] ~~AWS foundation and deploy of the same system (sessions of 2026-12-22 and 2026-12-23, infra/README.md)~~
- [x] ~~Network and runtime: Cilium policies, Falco rules, kill-switch runbook (docs/kill-switch.md, 2026-12-23)~~
- [x] ~~Lambda sandbox per tenant (Flow 3): written and tested locally, one environment per person (2026-12-22, ADR 0024)~~
- [x] ~~Microsoft Sentinel: collector, log store and nine tested rules (ADR 0031, docs/alerts.md). First run on AWS 2026-12-24:
      failed sign-ins, the kill switch and held uploads each raised their alarm, and the e-mail arrived~~
- [x] ~~Red team on the local app: Promptfoo, PyRIT and garak (redteam/, docs/red-team-results.md, 2026-12-18); fixes B-30 to B-32~~
- [x] ~~Red team in CI: the full set, every night unless the variable REDTEAM_SCHEDULE is off (redteam/README.md). First runs
      2026-12-23 and 2026-12-24: nothing got through, PyRIT's hits were false alarms (B-110)~~
- [x] ~~Ablation numbers: each control off in turn, results table (docs/eval-results.md, "Ablation")~~
- [x] ~~Burp Suite pass with two tenant sessions against every object endpoint: by hand on 2026-12-30, 16 of 16 safe
      (docs/burp-suite-test.md)~~
- [x] ~~Threat model and README limits (THREAT_MODEL.md, 2026-12-17)~~
- [x] ~~Two write-ups: in docs/write-ups, linked from the README (2026-12-30)~~
- [x] ~~End-to-end test in the cloud: 2026-12-22 and 2026-12-23~~
- [x] ~~The GitHub page: a description and topics (2026-12-29)~~
- [ ] Full teardown of what stays between sessions, leaving only the GitHub repo. First everything above that says "On AWS"
