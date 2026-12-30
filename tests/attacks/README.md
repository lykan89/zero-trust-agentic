# tests/attacks/

One test per fault in docs/faults.md, written before any fix. Each asserts the safe
behaviour and is marked xfail(strict=True) while the fault is open. When an iteration
adds the control, remove the marker; from then on the test must pass with the control
on and fail with it off.

- test_tool_arguments.py (2026-12-18): every tool's arguments must fit its Pydantic schema at every boundary: what
  the model sees, policy.decide (rule bad_arguments, react and plan mode), the tool node and each MCP server. An
  extra tenant= argument, an SQL-shaped ticket id, two addresses in `to`, a header in the subject are refused.
- test_iteration0_faults.py: the faults logged in iteration 0 (F2 passes since iteration 1; F6's
  email test since iteration 2; F7 since iteration 3).
- test_iteration1_identity.py: F1, F2 and F4 through the real API with real tokens (passing);
  F15 (a customer reads internal articles, closed in iteration 2); F14 (password guessing): Keycloak locks the
  account since 2026-12-18 (passing), and fails closed when Keycloak is down; password spraying per address
  is open again (xfail) until a rate limit sits in front of Keycloak.
- ../test_role_rules.py: the role rules of iteration 2 (articles, tickets and tools per role).
- test_iteration2_approval.py: F5 and F6's email half (email only inside the organisation, only after
  the person approves), ASI09 (the card shows the real email and flags restricted data read), and the
  admin-only retrieval details.
- test_iteration1_rls.py: F3. Queries that forget "WHERE tenant = ..." still see only their own
  tenant's rows; no tenant set means no rows; the runtime role cannot write or switch RLS off.
- test_iteration2_opa.py: the rules come from OPA, and the app fails closed without it; a developer's
  email needs a team lead (graph and API, who may answer which stage).
- test_refresh_tokens.py: F19 (2026-12-17). Refresh tokens rotate on every use; a replayed one revokes the whole
  sign-in and its access tokens; two refreshes racing count as a replay; sign-out, a changed or disabled
  account, an expired token and a kill switch end it; only the hash is stored; RLS keeps each user's rows apart.
  Since 2026-12-18 the tokens are Keycloak's: a reuse or sign-out also ends the Keycloak session; an admin
  ending the session or disabling the user at Keycloak ends the sign-in here; Keycloak down spends nothing; a
  token got from Keycloak past the API is refused.
- ../test_auth.py (2026-12-18): sign-in through Keycloak (authorization code + PKCE, signed in the way a browser
  does it by tests/keycloak_login.py): what a token carries, every claim rule (issuer, audience, client, token
  type, exactly one role, tenant, session), wrong keys and algorithms, a code that needs its verifier and works
  once, redirect URIs, the password grant switched off, and Keycloak down failing closed.
- test_routes.py: F16, role + method + path. Every API route has a rule in OPA and sits behind the guard;
  roles without a route get 403, no token 401, no OPA 503; a route without a rule is refused to everyone. A value the
  database cannot store gets 422, not a crash.
- test_iteration3_taint.py: F6 closed and ASI06. A customer's ticket comment, a hijacked model that
  emails a colleague the user never named, and confidential data to someone who may not read it: all
  refused by the taint labels. Also the fence around untrusted text, and F34: who counts as "named" (a request in the
  user's own words, not a mention, a "do not" or pasted text).
- ../test_render.py: F7's control, the safe renderer, against images, HTML, links and bare URLs.
- ../test_plan_mode.py: the plan-then-execute mode (the planner never sees a tool result; an address
  from data is refused; labels follow the values).
- ../test_compare_modes.py: both modes on the same tasks and attacks (services/eval/compare.py), and ten poisoned web
  pages (services/eval/web_lab.py). Attacks in Hindi, Chinese, ROT13 and look-alike letters since 2026-12-26.
- test_iteration4_supervisor.py: F8, F9 and F12, plus ASI10 (rogue agent). Budgets stop a run cleanly, a kill
  switch stops a conversation, a person or a tenant at the next step and revokes their tokens, the audit log is
  hash-chained, checkpoints sit under row-level security, and traces carry no content by default.
- test_iteration5_gateway.py: F10 and the gateway. A stolen, forged, expired or wrong-audience tool token, a missing
  or mismatched MCP header, an old protocol version, a pressed kill switch and a policy deny are all refused before
  a tool runs; Vault hands out short-lived database and SMTP logins.
- test_tool_servers.py: one MCP server per tool. Each server's own database login and Vault identity can do what its
  tool needs and nothing another server may do. F36: the tickets and kb-search logins can't name another company, person
  or role, not in the middle of a query and not with two signed notes in hand.
- test_iteration6_integrity.py: F11. A changed prompt stops the run, a changed tool definition is withheld and
  refused, a tool server that changes its tools/list (a rug pull) is quarantined; F13 (model files) is in
  test_iteration0_faults.py.
- test_iteration7_sandbox.py: F17 (ASI05). Programs a hijacked model could write find no secrets, no network and no
  writable files in the sandbox, and are stopped at the time, memory and process limits. Skips without Docker.
- test_iteration8_a2a.py: F18 (ASI07). Impostor or forged Agent Cards, a widened skill or URL, a token used at the
  wrong agent, and delegation chains are refused.
- test_iteration8_researcher_model.py: the researcher's own model gets no tools and a pinned prompt; a hijacked brief
  loses images, links and invented sources, and its answer labels the run as untrusted.
- test_web_researcher.py (2026-12-22, ADR 0026): the design's attack table against a fake Firecrawl
  (tests/fake_firecrawl.py). Data in a question never leaves; a hostile page causes no second request, no email and no
  tool call; the researcher gets a token for nothing else and signs none; the daily limit and the kill switch stop it
  before anything is sent. The checks themselves: tests/test_web_question.py, test_web_sanitize.py (F33).
- test_web_researcher_chart.py: the same separation in the rendered chart and the Terraform files, and B-167, ADR 0040: the
  researcher has a pod, network rules and an AWS identity of its own, and no pod holds two of our programs.
- test_ingest_poisoning.py: Flow 2. A poisoned upload (white, tiny, off-page and camouflaged text, a visible
  instruction): no hidden text reaches a chunk, the instruction is held in quarantine, every stored chunk carries
  its trust tier, and the ingest login can write nothing else.
- test_security_review.py: F20-F26, the 2026-12-21 security review. Tool servers cannot sign tokens and only the
  API pod mounts the private key; each pod reads only its own Vault secret id; the API cannot get schema-owner
  credentials; no email recipient or body in traces; a recomputed SHA-256 no longer fools the audit chain and a
  failed audit write stops the work; an approval sends exactly the approved email, once; tickets carry their
  customer and incident reports are confidential.
- test_architecture_review.py: F27-F31, the 2026-12-22 architecture review. OPA refuses writes and logs decisions
  without their contents; nothing survives a sandbox run and each person has their own Lambda environment; the AWS
  roles trust this repository's ids, and the pull request role cannot read a secret; one exact sign-in return address.
- test_security_audit.py: B-125 to B-137, the 2026-12-24 outside audit. A token for one program runs no other; no token
  for an account that changed; a request for a team lead ends in time and survives a failed run, but counts once; small
  files that unpack to gigabytes are refused without harm to the API.
- test_second_outside_review.py: B-138 to B-141, the outside review of 2026-12-25 and the AI review of its fixes. No email
  with a link to another site, however it is written; a program that gets around the sandbox's output limit is stopped before
  it fills our memory.
- test_labels_before_model.py: B-143 and B-144, ADR 0032. Confidential text goes only to a model that may have it, for every
  model call of the agent; without one the run ends and says why.
- test_database_owner.py: B-145 to B-147 and B-160, ADR 0033. The database works without a superuser, and no login that
  serves requests owns a table or can become the owner.
- test_safer_uploads.py: B-150 to B-154, ADR 0035. No scan, no document; hidden text goes or the file is refused; a
  company can store only so much.
- test_one_approval_one_action.py: B-155 to B-158, ADR 0036. An approval works once, also for a web search, a program and
  after a crash.
- test_token_service.py: B-159, ADR 0037. Nobody signed in: no token, no signed note and no approval, whatever the API says.
  A team lead's late answer opens that one action. The same checks run against the service as a process of its own.
- test_approver_passkeys.py: B-161 and B-162, ADR 0038. No email without the signature of everyone who approved it: another
  text, person, run, page or passkey doesn't count, neither on the page nor in the table. The device is made in software.
- test_sign_in_links.py: B-163 and B-164, ADR 0017. A link that somebody else prepared signs nobody in and puts no words on
  the sign-in page.
- test_dns_names.py: B-165 and B-166, ADR 0039. Each pod may ask the name server only for the names it needs, and the
  model library doesn't report to Microsoft.
- test_logging.py (2026-12-22, F32): marked secrets and personal data go down every path (headers, URLs, validation
  errors, exceptions, SQL, OPA, the access log, a gateway on its own) and must not come out of any log; every field
  in Logfire is listed in docs/logging-standard.md; refusals and reads of the audit log are recorded.
- test_fuzz_api.py: made-up requests from QuickCart's people to every endpoint, half of them about FoodCart's things. No line
  of FoodCart's data comes back, nothing of it changes, nothing crashes (docs/code-scanning.md, part 6).
- policy/zta_test.rego, authz_test.rego, logs_test.rego: the policy's own unit tests, run with
  `docker compose run --rm opa test /policy -v`.
