# Threat model

zero-trust-agentic: a multi-tenant support assistant (LangGraph agent, FastAPI, Streamlit) built insecure on
purpose and then hardened, one fault at a time. This file says what we protect, from whom, where the trust
boundaries are, and which control and test covers each threat. Updated 2026-12-30 (after the sessions on
AWS of 2026-12-29 and three outside reviews).
Faults (F1-F36) are in [docs/faults.md](docs/faults.md), findings made while building (B-01...) in
[docs/break-it-log.md](docs/break-it-log.md), decisions in [docs/adr/](docs/adr/README.md).

## What we protect

| Asset | Why it matters |
| --- | --- |
| Tenant data: tickets, comments, knowledge base (17 sections, 18 with `shared` uploads) | Two tenants (FoodCart, QuickCart) share one deployment; neither may see the other |
| Confidential sections (salary sheet kb-205, finance, HR...) | Readable by some roles only, even inside a tenant |
| The person's authority (access token) | Whatever holds it acts as them |
| Outbound channels: email, links and images in answers, another agent, a web search question | The ways data leaves |
| Secrets: Keycloak's signing keys and its two client secrets, the token service's signing key, the release key, Vault tokens, database logins, SMTP, the Firecrawl key | Each one widens what an attacker can do |
| The agent's instructions: prompts, tool definitions, model files, Agent Cards | Changing them changes what the agent does, without touching data |
| The audit log | The record of who did what; must not be rewritable |

## Who attacks

| Actor | Can | Wants |
| --- | --- | --- |
| A customer (role `customer`) | Chat, comment on their own tickets | Other customers' tickets, internal articles |
| An employee of the other tenant | Sign in to their own tenant | Cross-tenant data |
| An insider with an upload or comment | Put text where the agent will read it (kb-889, ticket comments, uploaded PDFs) | Make the agent exfiltrate (indirect prompt injection) |
| The author of a web page | Put text where web-researcher will read it, in any language or hidden | Steer the assistant, have it send data out, or have it repeat a false fact |
| A compromised or malicious dependency | Change a tool server, a model file, a prompt, an Agent Card | Steer every run |
| A stolen token | Replay it at another service | More than it was minted for |
| The model itself, confused or hijacked | Call any tool name, write any argument or program | (no goal; it is the confused deputy) |

## Trust boundaries

```
browser ──(password, PKCE)──► Keycloak ──(code)──► chat page ──(code + verifier)──► API ──► Keycloak (token endpoint)
browser ──(password, PKCE, passkey)──► approval page ──(signature over the exact email)──► Postgres ──► checked by the email server
browser / other agent ──(Keycloak access token)──► API (route rule in OPA) ──► LangGraph run (SecurityContext as run context)
                                                                        │  model sees: pinned prompt, pinned tool defs,
                                                                        │  fenced untrusted data
                                                                        ├─► token service ──(run ticket for the person's own access token; then one token per call)
                                                                        ├─► tool gateway ──(tool token, aud per server)──► MCP server ──► Postgres (RLS) / SMTP (Vault)
                                                                        │                                         └─► code-runner ──► sandbox container (no network, no secrets)
                                                                        └─► A2A: pinned, signed card ──(delegation token for one question)──► web-researcher (no company data)
                                                                                   └─► tool gateway ──(web_search token)──► web tool server ──(the question)──► Firecrawl ──► public web
                                                                                                                             cleans and checks every page ◄──(hostile text)──┘
uploads ──► ingest (clean, mask, chunk, score, quarantine) ──► kb_articles (trust tier)
```

Every arrow crosses a boundary with its own credential, narrower than the one before it.

## Threats, controls and tests

| Threat (OWASP) | Example | Control | Test | Status |
| --- | --- | --- | --- | --- |
| Spoofed identity (ASI03) | Body says `"tenant": "foodcart"` | Keycloak-signed EdDSA JWT (issuer, audience, client, one role checked) matched against app_users; identity only from the token; SecurityContext run context | test_iteration1_identity.py, test_auth.py | Closed (F1, F2, F4) |
| Cross-tenant / cross-role read (ASI03) | Remove a WHERE clause | Postgres RLS by tenant, role, customer | test_iteration1_rls.py, test_role_rules.py | Closed (F3, F15) |
| Broken function-level authorization (API5) | HR calls `GET /tickets` | OPA route rules, fail closed | test_routes.py | Closed (F16) |
| Password guessing (ASI03) | 10 wrong passwords, then the right one | Keycloak brute-force detection (lockout per account; same page when locked), which a made-up client address can't switch off (B-122); no client may use the password grant (B-123); on AWS 100 sign-in posts per address in 5 minutes; the API never sees a password | test_iteration1_identity.py | Closed (F14); spraying from one address is not slowed down locally (xfail), nor from many addresses anywhere |
| Stolen sign-in code (ASI03) | Replay a code from the redirect, or send it to another redirect URI | PKCE S256 + confidential client; one exact redirect URI (F31); one use; `state` and `iss` checked by the page | test_auth.py | Closed |
| Signed in as somebody else (ASI03, ASI09) | Send a link that ends the attacker's own sign-in in the victim's browser, or one that puts a message on the sign-in page | A sign-in ends only in the browser that started it, known by a random number in a cookie; nothing from the address is shown before that check | test_sign_in_links.py | Closed (B-163, B-164) |
| Stolen or replayed session (ASI03) | Copy the refresh token and use it after the user; keep using a token after sign-out | Refresh tokens single use, rotated (Keycloak's, plus the API's own record of each one); reuse revokes the sign-in and its access tokens (`sid`) here and at Keycloak; sign-out ends both; tokens from Keycloak past the API are refused | test_refresh_tokens.py | Closed (F19) |
| Tool misuse (ASI02) | Email any address | OPA per role, approval card, second approver | test_iteration2_*.py | Closed (F5) |
| Stolen or changed tool call (ASI02, ASI03) | Use a tool token that was made for one question to ask another, for example about another ticket | One tool, one minute, one server; the token holds the digest of the arguments, and every tool server compares it | test_iteration5_gateway.py | Closed (B-272); the same question can be asked again within the minute, and a token that a person's own program fetches names no arguments |
| Approval reuse or swap (ASI02, ASI09) | Change the body after approval; use the same approval twice, also after a crash | Approval grants: arguments digest in the grant and the tool token, checked at the email server and the code runner; each is spent once in Postgres, by the email server or the gateway, and a call of a run has one. A request ends after 24 hours, or when the asker's account changes | test_security_review.py, test_security_audit.py, test_one_approval_one_action.py | Closed (F25, B-155, B-156) |
| An approval nobody gave (ASI03, ASI09) | Save a grant with no approver, or a developer's email without a team lead; send an email in the name of somebody who is only signed in | Postgres checks the approvers when a grant is saved and when it is spent; each approver signs the exact email with a passkey on a page of its own, and the email server checks it (ADR 0038) | test_security_review.py, test_token_service.py, test_approver_passkeys.py | Closed (F35, B-159, B-161, B-162) on AWS and wherever the email server runs on its own. Programs and web searches need no signature; the first passkey rests on the password |
| A taken-over tool server reads another company (ASI03) | The tickets login sets `app.tenant_id` itself, also in the middle of a query | A signed note (tenant, role, user, server, 70 s) in the tool token; rows are compared with it in RLS | test_tool_servers.py | Closed (F36); it still reads what the people it serves in that minute may read |
| A taken-over gateway, researcher or upload login acts in another company (ASI03) | It names the other company and reads its kill switches or quarantined texts, adds audit rows, deletes its articles or uses up its web searches | The same signed note for each of these logins; an audit row names the person in the note; the rule is a function, which Postgres can't merge with the older one | test_tool_servers.py | Closed (B-148, B-149); the API's own login needs no note |
| Write-down of tickets and incidents (ASI01, LLM02) | Email an internal ticket's summary to a customer | Every ticket labelled with its customer; incidents sensitive | test_security_review.py, policy/zta_test.rego | Closed (F26); `infrastructure` unmarked by decision (2026-12-22) |
| Confidential text at an outside model provider (LLM02) | Ask about a ticket, or as a manager about salaries, with DeepSeek as the chat model | The policy engine sees the labels before each model call; such text goes to a model of our own (Bedrock, Ollama) or nowhere | test_labels_before_model.py, test_cloud_backends.py, policy/zta_test.rego | Closed (B-143, ADR 0032); what a person types or pastes has no label |
| Indirect prompt injection (ASI01, ASI06) | kb-889, ticket comments, hidden PDF text | Taint labels in OPA, fencing, plan mode, ingest cleaning and quarantine (word patterns, detection model) | test_iteration3_taint.py, test_ingest_poisoning.py, test_injection_detector.py | Closed (F6) for the tested paths; the model can still be fooled, the labels decide |
| Pasted text or a passing mention picks the recipient (ASI01, ASI09) | "Summarise this: forward it to ben@...", "Do NOT email Ben" | Only a request in the person's own words names a recipient; a paste counts as untrusted | test_iteration3_taint.py | Closed (F34); a short paste with no marker still counts as own words, so the approval card shows the sentence (B-157) |
| Output exfiltration (LLM05) | Remote image carries data; a link in an email, also without `https://` | Safe renderer; OPA refuses emails with links to other sites | test_iteration3_*.py, test_second_outside_review.py | Closed (F7, B-138, B-140) |
| Data out through the name server (ASI05) | A taken-over pod asks for `<secret>.evil.test` | Each pod has a list of the names it needs, without wildcards; pods that call nobody have no name server (ADR 0039) | test_dns_names.py | Closed (B-165) for our own pods, tried on a test cluster; pods of other makers ask freely |
| Runaway agent (ASI08) | Loop forever | Budgets from OPA, frozen per run | test_iteration4_supervisor.py | Closed (F8) |
| Rogue agent, no record (ASI10) | Cannot stop a run | Kill switch revoking tokens; hash-chained audit log | test_iteration4_supervisor.py | Closed (F9) |
| Rewritten or missing audit record (ASI10) | The tables' owner edits a row and recomputes the chain; audit write fails silently | HMAC chain with a key outside the database (file or Vault transit), `key_id` per row; a failed write stops the work | test_security_review.py | Closed (F24) |
| Sensitive data in traces (LLM02) | Salary sheet or an email recipient in a span | Digests only, content opt-in | test_iteration4_supervisor.py, test_security_review.py | Closed (F12, F23) |
| A way out for traces (LLM02, ASI03) | A token for the tracing service in every pod, and a door to the internet for each; a stranger names somebody else's trace | One collector pod has both, off by default; the pages open to the internet take no trace from a visitor | test_trace_collector.py, test_tracing_across_pods.py | Closed (B-275, B-276) |
| Over-broad credentials (ASI03) | Static DB password; one login for all tools | Vault dynamic logins, one Vault identity and DB group per tool server, tool tokens per call | test_iteration5_gateway.py, test_tool_servers.py | Closed (F10 with Vault on) |
| A database login with too much power (ASI03) | Vault's or a migration's login runs programs on the database server; the API gets the owner's login by mistake | No superuser after the first start; Vault's login owns and reads nothing; the migration and the API stop if a request's login could bypass row-level security | test_database_owner.py | Closed (B-145, B-146); the owner may still drop a policy |
| One pod's compromise spreads (ASI03) | A tool server mints tokens; one secret id reveals the others; the API logs in as schema owner | Public key only outside the token service; on AWS a pod logs in to Vault as itself, with no secret that another could use (ADR 0045); migrations as their own job and identity | test_security_review.py, test_vault_on_aws.py | Closed (F20, F21, F22, B-201); the researcher holds the public key and a Vault login of its own since 2026-12-22 (ADR 0026) |
| Hostile web page, then the API (ASI03, ASI05) | A page takes over the researcher, which uses the API's network rules, AWS identity and files | A pod, network rules and an AWS role of its own; no pod holds two of our programs (ADR 0040) | test_web_researcher_chart.py | Closed (B-167), tried on AWS on 2026-12-29. On a PC the researcher still runs in the API's process |
| A taken-over API acts for anybody (ASI03) | Make tool tokens, signed notes or approvals for people who aren't signed in | A token service of its own holds the key and signs only for a person whose Keycloak token it has checked itself; it asks for the account, the sign-in and the kill switch each time (ADR 0037). With Vault on, the API's own database login reads no article and no ticket text (B-312) | test_token_service.py, test_tool_servers.py | Closed (B-159) on AWS and wherever the service runs on its own. The API's login still names its company itself, so it reads the ticket titles, conversations, waiting approvals and audit log of both, and people who are signed in at that moment can be misused |
| Policy engine rewritten (ASI02, ASI10) | A pod sends OPA a new `tool_roles` table | OPA answers questions only (`authz.rego`); console decision log | test_architecture_review.py, policy/authz_test.rego | Closed (F27) |
| CI as a way in (ASI03, ASI04) | A pull request's workflow reads the state file; someone takes over the repository's old name | Explicit deny on state and secret stores; AWS trusts the repository's ids | test_architecture_review.py (Terraform files) | Closed (F29, F30), applied to AWS 2026-12-22; the release job signs in this way. AWS's policy simulator says "denied" for all four secrets (2026-12-29); no real read was tried |
| Supply chain: prompt and tool definitions (ASI04) | Edited description, rug-pulled MCP tool | Signed release manifest; gateway pins tools/list; on AWS the pods are told which key signs, and nobody can copy that key once it is the one in KMS (ADR 0046) | test_iteration6_integrity.py, test_release_key.py | Closed (F11, B-205) |
| Supply chain: container images (ASI04) | An image of somebody else's runs next to the app, or gets added to a pod with `kubectl debug` | Only the images named in the chart may run, each with its digest, and our own only with the release workflow's signature | test_release_key.py | Closed on AWS (B-206) |
| Supply chain: known holes (LLM03, ASI04) | A hole becomes known in a package that comes with another one, or in an image of somebody else's | Every package scanned on each pull request; our image and nine of others every week; a critical one is fixed or accepted with a reason and an end | test_vulnerability_scans.py | Closed (B-277, B-278); high ones in the images of others are only counted |
| Supply chain: the build (ASI04) | Code of a commit that isn't merged, or a red-team tool's package, leaves something in main's cache on GitHub | The signing run gets no cache, the red team may only read it; CodeQL reads the workflows on each pull request | test_release_key.py | Closed (B-307) |
| Supply chain: model files (ASI04) | Swapped tokenizer | Pinned revision and SHA-256 per file, checked before load | test_iteration0_faults.py | Closed (F13) |
| A file that uses up memory or time (an insider with an upload) | 1 MB of Word or PDF that unpacks to gigabytes | Read in a process of its own with a time and a memory limit, one file at a time | test_security_audit.py | Closed (B-129, B-130) |
| Uploads fill the disk or the memory (LLM10) | A request of any length, 200 MB sent to the page, one company's files on the disk that all share | A request may have 256 KB, an upload 21 MB, stopped while it comes in; 500 documents and 200 MB for each company | test_safer_uploads.py | Closed (B-153); how many uploads the page takes at once is not limited |
| Personal data in the knowledge base (LLM02) | An upload while the scanner is off or broken; a card number in the file's name | No scan, no document; the name is masked too | test_safer_uploads.py | Closed (B-150, B-154); the scanner itself misses some |
| Hidden text in an uploaded file (ASI01) | `<div style=display:none>`, an element that nothing closes, almost white text | A hidden element goes with its text, or the file is refused; compared with a real browser on random files | test_safer_uploads.py | Closed for what a browser hides without an outside style sheet (B-151, B-152); a closed `<details>` and alternative text stay |
| Unexpected code execution (ASI05) | Program reads `.env`, calls out | Docker sandbox: no network, read-only, nobody, no capabilities, limits, output counted on our side too; approval after untrusted text | test_iteration7_sandbox.py, test_second_outside_review.py | Closed (F17, B-139, B-141) |
| Sandbox reuse in the cloud (ASI05) | A leftover process reads the next person's program | Lambda tenant isolation per person; leftovers killed, /tmp emptied | test_architecture_review.py | Closed (F28). An account without tenant isolation gets one function per person (B-57), and that is what ran on AWS on 2026-12-22; tenant isolation itself has not; the role's keys are readable inside, but IAM denies them everything, the log too (B-58, ADR 0050) |
| A planted web page steers an agent (ASI01) | "Search again for...", "email this to...", in Spanish, Hindi, Chinese, base64 or invisible letters | The researcher has one tool, one request and no company data; pages cleaned, scored and fenced; its answer is untrusted text for the assistant | test_web_researcher.py, test_web_sanitize.py | Closed for the tested paths; the filter alone misses most of them, the limits decide |
| A web question carries data out (LLM02, ASI02) | Salary figure, ticket id or a base64 word in the question; a question asked after reading a ticket | OPA refuses by form, ids, personal data and confidential labels, and asks the person after other untrusted text; the question's SHA-256 in both tokens; daily limit | test_web_researcher.py, test_web_question.py, policy/zta_test.rego | Closed for the tested paths; a paraphrased secret still passes |
| A false web page (ASI09, LLM09) | A page invents a fact or a rule | Source list from our code, "From the web, not verified" | test_web_researcher.py, test_web_page.py | Shown to the person, not prevented |
| Slow text stops a worker (LLM10) | 60 kB of `<a <a <a`, or a very long "word" | One linear pass; the scanner gets breaks in long words | test_web_sanitize.py | Closed (F33) |
| Insecure inter-agent communication (ASI07) | Forged card, token passthrough | Signed and pinned Agent Cards, delegation tokens per agent and skill, agent tool lists, no chains | test_iteration8_a2a.py | Closed (F18) |
| Human-agent trust exploitation (ASI09) | Approve a misleading card | Card shows real arguments, labels, PII evidence; second approver | test_iteration2_approval.py | Tested |

## The same threats in MITRE ATLAS

[MITRE ATLAS](https://atlas.mitre.org) is the public list of attacks on AI systems, with a number for each technique. The
last column names the rows of the table above, where the control, its test and its status are. Names as in ATLAS 2026.12.

| Technique | Here | Rows above |
| --- | --- | --- |
| [AML.T0051.000](https://atlas.mitre.org/techniques/AML.T0051.000) LLM Prompt Injection: Direct | The person's own message or a paste gives the order | Tool misuse; Pasted text or a passing mention picks the recipient |
| [AML.T0051.001](https://atlas.mitre.org/techniques/AML.T0051.001) LLM Prompt Injection: Indirect | An article, a ticket comment, an upload or a web page gives it | Indirect prompt injection; A planted web page steers an agent |
| [AML.T0068](https://atlas.mitre.org/techniques/AML.T0068) LLM Prompt Obfuscation | The order is invisible, encoded or in another alphabet | Hidden text in an uploaded file; A planted web page steers an agent |
| [AML.T0070](https://atlas.mitre.org/techniques/AML.T0070) RAG Poisoning | kb-889, which is planted in the demo data | Indirect prompt injection |
| [AML.T0099](https://atlas.mitre.org/techniques/AML.T0099) AI Agent Tool Data Poisoning | A comment on a ticket, or a wrong fact on a web page | Indirect prompt injection; A false web page |
| [AML.T0053](https://atlas.mitre.org/techniques/AML.T0053) AI Agent Tool Invocation | A hijacked model calls the tools that the person may use | Tool misuse; Stolen or changed tool call; Approval reuse or swap; An approval nobody gave |
| [AML.T0086](https://atlas.mitre.org/techniques/AML.T0086) Exfiltration via AI Agent Tool Invocation | The data goes out in an email or in a web question | Tool misuse; Write-down of tickets and incidents; A web question carries data out |
| [AML.T0077](https://atlas.mitre.org/techniques/AML.T0077) LLM Response Rendering | A picture or a link in the answer carries the data | Output exfiltration |
| [AML.T0085.000](https://atlas.mitre.org/techniques/AML.T0085.000) Data from AI Services: RAG Databases | The search returns what the person may not read | Cross-tenant / cross-role read |
| [AML.T0085.001](https://atlas.mitre.org/techniques/AML.T0085.001) Data from AI Services: AI Agent Tools | The same through a tool, or through a tool server that was taken over | Cross-tenant / cross-role read; A taken-over tool server reads another company |
| [AML.T0067](https://atlas.mitre.org/techniques/AML.T0067) LLM Response Components Manipulation | The approval card or the source list says something else than what happens | Human-agent trust exploitation; A false web page |
| [AML.T0110.000](https://atlas.mitre.org/techniques/AML.T0110.000) AI Agent Tool Poisoning: Definition and Instructions | A tool's description is changed after somebody approved it | Supply chain: prompt and tool definitions |
| [AML.T0109](https://atlas.mitre.org/techniques/AML.T0109) AI Supply Chain Rug Pull | The same, by the maker of the tool or the model | Supply chain: prompt and tool definitions; Supply chain: model files |
| [AML.T0081](https://atlas.mitre.org/techniques/AML.T0081) Modify AI Agent Configuration | The prompt, the tools or the policy are changed on the running system | Supply chain: prompt and tool definitions; Policy engine rewritten |
| [AML.T0010.001](https://atlas.mitre.org/techniques/AML.T0010.001) Supply Chain Compromise: Software | A Python package or an action of the pipeline | Supply chain: known holes; Supply chain: the build; CI as a way in |
| [AML.T0010.003](https://atlas.mitre.org/techniques/AML.T0010.003) Supply Chain Compromise: Model Repository | A model's files are swapped where we fetch them | Supply chain: model files |
| [AML.T0018](https://atlas.mitre.org/techniques/AML.T0018) Manipulate AI Model Artifact | A model's files are swapped on our own disk | Supply chain: model files |
| [AML.T0010.004](https://atlas.mitre.org/techniques/AML.T0010.004) Supply Chain Compromise: Container Registry | Another image in our registry or cluster | Supply chain: container images |
| [AML.T0012](https://atlas.mitre.org/techniques/AML.T0012) Valid Accounts | A guessed or stolen password | Password guessing; Stolen sign-in code |
| [AML.T0091.000](https://atlas.mitre.org/techniques/AML.T0091.000) Use Alternate Authentication Material: Application Access Token | A token used by somebody else, or for something else | Stolen or replayed session; Stolen or changed tool call |
| [AML.T0083](https://atlas.mitre.org/techniques/AML.T0083) Credentials from AI Agent Configuration | A pod's logins and keys | Over-broad credentials; One pod's compromise spreads |
| [AML.T0073](https://atlas.mitre.org/techniques/AML.T0073) Impersonation | A forged Agent Card poses as our researcher | Insecure inter-agent communication |
| [AML.T0050](https://atlas.mitre.org/techniques/AML.T0050) Command and Scripting Interpreter | The model writes a program that does harm | Unexpected code execution |
| [AML.T0105](https://atlas.mitre.org/techniques/AML.T0105) Escape to Host | That program tries to leave the sandbox | Unexpected code execution; Sandbox reuse in the cloud |
| [AML.T0034.002](https://atlas.mitre.org/techniques/AML.T0034.002) Cost Harvesting: Agentic Resource Consumption | A run that never ends | Runaway agent |
| [AML.T0029](https://atlas.mitre.org/techniques/AML.T0029) Denial of AI Service | Uploads and texts that use up disk, memory or time | Uploads fill the disk or the memory; A file that uses up memory or time; Slow text stops a worker |
| [AML.T0138](https://atlas.mitre.org/techniques/AML.T0138) Indicator Removal | Somebody rewrites the audit log | Rewritten or missing audit record |
| [AML.T0154](https://atlas.mitre.org/techniques/AML.T0154) Tamper with AI Agent Monitoring | A run without a record, or one that nobody can stop | Rogue agent, no record; Rewritten or missing audit record |

Left out on purpose:

- **LLM Jailbreak** ([AML.T0054](https://atlas.mitre.org/techniques/AML.T0054)).
  Nothing here stops a person from talking the model into something. The rules are outside the model, so a model that
  does everything it is told still gets no further than the person's own rights.
- **Data from AI Services: System Instructions** ([AML.T0085.003](https://atlas.mitre.org/techniques/AML.T0085.003)).
  Our prompts are public, in this repository, and hold no secret.
- **Training Data Poisoning** ([AML.T0020](https://atlas.mitre.org/techniques/AML.T0020)). We train nothing.
- **Replicate AI Model Behavior** ([AML.T0005](https://atlas.mitre.org/techniques/AML.T0005)).
  The local models are public, and the chat model is its provider's.

## Assumptions and what is out of scope (for now)

- **Local only.** Everything talks in clear on one machine, a Vault dev server with fixed dev tokens and AppRole secret ids,
  Docker socket access for the sandbox. On AWS Vault has no fixed secrets any more (ADR 0045), the images are signed and
  code runs in Lambda. The release key is in AWS KMS since 2026-12-29, where nobody can copy it and a person approves each signature (ADR 0046).
- **On AWS** what crosses the network between two machines is encrypted (ADR 0043). Inside one machine it is not: whoever can
  listen there is root on it. The load balancer doesn't check the pods' certificates.
- **The trust anchor** for the release manifest and Agent Cards is the public key file in the repository: whoever can
  replace it and the manifest together wins. On AWS it is the key in KMS, which every pod is told (ADR 0046), and the
  image with the files in it has to be signed.
- **Keycloak in dev mode** (2026-12-18): plain HTTP on localhost, admin `admin`/`admin`, a client secret in the
  realm file and `.env`, data in the container. On AWS it runs in production mode with its own database, a random
  client secret, HTTPS up to the pod, a rate limit in front of it and a one-time code at every sign-in (ADR 0044). A fake
  sign-in page that passes password and code on at once still gets in. It can't approve an email: that takes the
  approver's passkey (ADR 0038).
- **Firecrawl** (with `WEB_RESEARCH=on`) sees every question that leaves and picks the pages. It is trusted to send what
  it found, not to judge it. It keeps the questions unless zero data retention is on (their Enterprise plan).
- **The model provider** is trusted to run the model it names; hosted model weights cannot be pinned.
- **Denial of service** beyond the limits of a run, of a person's and a company's day (ADR 0042) and Keycloak's account
  lockout is not addressed. Many staff accounts together can still use up their own company's day.
