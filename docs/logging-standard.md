# Logging standard

What this application writes down, what it never writes down, who may read it and for how long it is kept. Every new
log line, span field and audit event follows this page; tests/attacks/test_logging.py checks it. Decision and reasons:
[ADR 0025](adr/0025-what-may-reach-a-log.md).

## The rule in one sentence

A log says **who did what, to which record, when, from where, and how it ended**. It never holds the thing itself: not
the message, the email, the document or the secret.

## The four kinds of record

| Kind | Answers | Written to | Names people? |
| --- | --- | --- | --- |
| Audit log | Who did what, and was it allowed? | Postgres `audit_log`, chained with HMAC-SHA256 (services/audit.py) | Yes, by username: that is its purpose |
| Traces and app logs | What did the software do, how long did it take, what failed? | Logfire and the console (services/observability.py) | No: a pseudonym such as `u-3f9a1c2b4d5e` |
| Sign-in events | Who signed in or failed to? From which address: on AWS, the firewall's log | Keycloak's own event store and console | Yes, username |
| Platform logs | Which verdict, which secret was read, which request was blocked? | OPA, Vault, uvicorn, WAF, Kubernetes | No: masked at the source |

A trace id is in every audit row (`detail.trace_id`), so an investigator goes from a person's row to the technical
trace. The way back is `python -m services.audit whois u-3f9a1c2b4d5e`, for whoever holds the database and the key.

## Always write down

Each of these has an audit event, with time (UTC), actor, organisation, result and rule:

| What happened | Audit event |
| --- | --- |
| Sign-in, refused sign-in, sign-out, refresh, a refresh token used twice | `auth.sign_in`, `auth.sign_in_refused`, `auth.sign_out`, `auth.refresh`, `auth.refresh_refused`, `auth.refresh_reuse` |
| A genuine token that no longer counts (account changed, kill switch, sign-in ended) | `auth.token_refused` |
| A signed-in person asks for something their role may not do | `access.refused` |
| A chat turn starts and ends | `run.start`, `run.end` |
| Every tool call: the rule engine's verdict, the gateway's verdict, the outcome | `tool.decision`, `gateway.decision`, `tool.result` |
| An approval is asked for, answered, or refused because the asker's account or sign-in changed | `approval.requested`, `approval.answer`, `approval.refused` |
| The kill switch is pressed or lifted | `kill.pressed`, `kill.lifted` |
| A document is added, refused, held back, released or deleted | `document.*`, `ingest.restored`, `ingest.discarded` |
| Somebody reads the audit log or the texts held back | `audit.read`, `quarantine.read` |
| Work is handed to the second agent, or refused | `a2a.delegated`, `a2a.task`, `a2a.refused` |
| A prompt, a tool or the detection model does not match the signed manifest | `integrity.*` |
| Untrusted text entered a conversation; an answer was cleaned and sent | `taint.raised`, `output.release` |
| Confidential text was sent to a chat model, or to none because no model may have it: the ids of the items and the model's name | `model.confidential`, `model.refused` |

A request without a valid token names nobody we could believe, so it is in the traces only (`rejected access token`,
`gateway ? -> unauthenticated`); a wrong password is in Keycloak's events.

## Never write down

| Never | Instead |
| --- | --- |
| Passwords, access and refresh tokens, sign-in codes, cookies, API keys, Vault tokens, private keys, database passwords | Nothing, or the token's id (`token_id`) |
| Chat messages, answers, search questions, tool arguments and results, email addresses, subjects and bodies, ticket and document text, file names | A digest: `{"hmac": "...", "chars": 42}` |
| Usernames in traces | A pseudonym |
| Card numbers, Aadhaar and PAN numbers, salaries, health data | A count per kind: `{"CREDIT_CARD": 2}` |
| Headers, request and response bodies, the part of a URL after `?` | Method, path, status, names of the wrong fields |
| Values inside SQL | The statement with `'?'` |
| The text of an exception | Its type and `log_privacy.safe_error(exc)`; its place in the code |
| Reasons typed by people (kill switch) | The record's number: `kill switch #7` |
| Line breaks and control characters from outside | A space (nobody can forge a second log line) |

`TRACE_CONTENT=on` puts messages and results back into traces for debugging. The settings check refuses it unless
`LOGFIRE_ENVIRONMENT=local`. Never use it with real people's data.

A **digest** is HMAC-SHA256 with a key (`LOG_KEY`), not a plain SHA-256. Anybody can hash "alice" or every ten-digit
phone number and compare; without the key that does not work. The same text gives the same digest, so two records can
still be matched. Pseudonymised data is still personal data under GDPR and the Indian DPDP Act: the traces need
access control and an end date too.

## Two layers

1. **At the call.** The code passes ids, counts, our own words and digests. A field that is not in the table below makes
   a test fail, so adding one means writing down what it holds.
2. **On the way out.** Libraries log too (FastAPI, httpx, psycopg). Every string of every span passes
   services/log_privacy.py before it reaches Logfire or the console: known secret formats are removed, URLs lose their
   password and query, SQL its values, IP addresses their last part, people their names. uvicorn's access log goes
   through the same rules. OPA has its own mask (policy/logs.rego) and Vault hashes by itself.

The second layer is a net, not a plan: it knows the shape of a token, not that a sentence is confidential.

## Every field in Logfire

In the last column: *word* is one of our own fixed words, *id* an identifier we made, *number* a number or yes/no,
*pseudonym*, *digest*, and *cleaned text* is text that went through `safe_error()`.

<!-- fields:start -->
| Field | Holds | Kind |
| --- | --- | --- |
| `tenant`, `role`, `stage`, `scope` | Organisation, role, approval stage, how far a kill switch reaches | word |
| `user`, `by`, `requested_by`, `target_user` | A person | pseudonym |
| `verdict`, `decision`, `rule`, `status`, `event`, `accepted`, `required`, `decisions` | What was decided and by which rule; `decisions`: call id to approve or reject | word, id |
| `reason` | Why something was refused or stopped: a rule's name or cleaned text | word, cleaned text |
| `reasons` | Web pages dropped, counted per safety check | number |
| `error`, `problem`, `problems` | What failed | cleaned text |
| `error_type` | The exception's class | word |
| `tool`, `bad_tool`, `tools_offered`, `agent`, `function`, `kind`, `kinds` | Tool, agent or function name; kind of file or of removed item. `bad_tool` was written by the model: a plain identifier or empty | word |
| `conversation_id`, `approval_id`, `ticket_id`, `doc_id`, `article_ids`, `embedded`, `id`, `kill_id`, `token_id`, `family`, `client_id` | Which record. `family` is the sign-in, `token_id` the token's id (not the token), `client_id` ours or "not one of ours" | id |
| `method`, `path`, `space` | HTTP method, or how a program logged in to Vault; the route's template, OPA rule or Vault path; the section, if it looks like one | word |
| `url`, `host`, `port` | One of our own services, without password and query | word |
| `count`, `chunks`, `chunked`, `held`, `dropped`, `quarantined`, `comments`, `candidates`, `size`, `seconds`, `ttl`, `used`, `exit_code`, `timed_out`, `too_much_output`, `untrusted`, `rebuild`, `rerank` | How many, how large, how long, yes or no; `used`: calls, tokens and cost of the run | number |
| `similarity`, `score`, `rerank_score` | How well the articles matched | number |
| `found`, `findings` | Personal data found, counted per kind; for a ticket, whether it exists | number |
| `args`, `result`, `zta.plan` | Tool arguments, tool result, the model's plan | digest |
| `model`, `gen_ai.response.model`, `embedding_model`, `image`, `runtime`, `container` | Model (the second one: the model that answered, which may be the fallback), container image, sandbox type, the random name we gave a sandbox container | word |
| `identity`, `policies`, `username` | Which service read which secret from Vault; `username` is the short-lived database login Vault made, not a person | word, id |
| `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `zta.usage_estimated` | Tokens used | number |
| `gen_ai.response.finish_reasons`, `zta.status`, `zta.tool_calls`, `zta.tools_called`, `zta.tools_offered`, `zta.plan_tools`, `zta.invalid_tool_call` | How a turn or call ended, tool names | word |
| `zta.message_digest`, `zta.output_digest`, `zta.result_digest` | Message, answer and tool result | digest |
| `gen_ai.input.messages`, `gen_ai.output.messages`, `gen_ai.tool.call.result` | The text itself, **only with `TRACE_CONTENT=on` on a local machine** | content |
<!-- fields:end -->

The span helpers also set `gen_ai.operation.name`, `gen_ai.agent.*`, `gen_ai.conversation.id`, `gen_ai.provider.name`,
`gen_ai.request.model`, `gen_ai.tool.name`, `gen_ai.tool.call.id` and `zta.tenant`, `zta.role`, `zta.mode`,
`zta.purpose` (words and ids), `zta.user` (pseudonym) and digests with names ending in `_digest`.

## Every place that logs

"Today" is what the code and Terraform set; "Target" is what the rules below ask for. A difference is an open item.

| Where | Holds | Read by | Kept today | Target |
| --- | --- | --- | --- | --- |
| `audit_log` (Postgres) | Actor, event, ids, digests | Admins, own organisation only (row-level security) | No end date; lost with the session's database in AWS | 1 year, 3 months at hand |
| Microsoft Sentinel, `ZTAAudit_CL` and `ZTAEvents_CL` (cloud only, `enable_sentinel`; [ADR 0031](adr/0031-central-log-store-and-alarms.md)) | A copy of every audit row, Keycloak's events, OPA's decisions, Vault's audit device, Falco's alerts | Whoever may sign in to your Azure account | 180 days, the first 90 searchable at once | 180 days; the audit table 1 year with real people's data (`keep_days`) |
| Keycloak events | Username, result, IP address (on AWS the load balancer's own). On AWS successes too, and an administrator's changes; ids of sessions and tokens and the renewal of tokens stay on the machine (B-197) | Keycloak admins | 7 days; 180 in Sentinel | 180 days |
| Logfire (only with a token, on AWS only with `enable_logfire`; [ADR 0049](adr/0049-traces-leave-through-one-pod.md)), in the US or EU | Spans as described above | Members of the Logfire project | [30 days on the Personal and Team plans](https://pydantic.dev/pricing) | 30 to 90 days |
| Firecrawl, an outside company (only with `WEB_RESEARCH=on`; [ADR 0026](adr/0026-web-researcher.md)) | The question itself, by design; our own logs hold its digest | Firecrawl | By their terms, in the United States | [Zero data retention, offered on their Enterprise plan](https://www.firecrawl.dev/enterprise) |
| Pod consoles: API, UI, gateway, tool servers, researcher, token service, approval page | The same spans, access log without query | Cluster admins | As long as the pod lives; only the audit rows go to Sentinel | As long as the pod lives |
| OPA decision log | Organisation, role, tool, verdict, rule, names of arguments | Cluster admins | As long as the pod lives; 180 days in Sentinel | 180 days |
| Vault audit device | Which identity read which path; tokens and values as HMAC | Cluster admins | As long as the pod lives; 180 days in Sentinel | 180 days |
| AWS WAF | Client address, path, headers; Authorization, Cookie, Referer and query redacted | AWS account | 7 days | 180 days |
| EKS audit and authenticator | Kubernetes API calls. The Lambda sandbox writes no log ([ADR 0050](adr/0050-the-sandbox-writes-no-log.md)) | AWS account | 7 days | 180 days |

## Where the rules come from

| Source | What it asks | Applies here? |
| --- | --- | --- |
| [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html), [ASVS 5.0 V16](https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md) | Which events, which fields, an inventory of logs, never credentials, session tokens only hashed, no forged lines, generic errors to the user | Baseline of this page |
| [OWASP MCP Top 10, MCP08](https://owasp.github.io/www-project-mcp-top-10/2025/MCP08-2025%E2%80%93Lack-of-Audit-and-Telemetry) | Agent id, session, tool, user and result of every tool call; secrets redacted | Yes: tools run over MCP |
| [OpenTelemetry, sensitive data](https://opentelemetry.io/docs/security/handling-sensitive-data/) | Collect the least; a plain hash of a small set of values can be reversed; drop the last part of an IP address | Yes |
| [CERT-In Directions 2022](https://nishithdesai.com/research-and-articles/hotline/technology-law-analysis/cert-in-releases-faqs-explaining-the-direction-on-cybersecurity-6139) | Organisations: 180 days of logs of all systems, incident report in 6 hours, synchronised clocks. Individuals are not covered | As soon as an organisation runs it in India |
| [DPDP Rules 2025, Rule 6](https://dpdpa.com/dpdparules/rule6.html) | Masking or virtual tokens for personal data, access logs, logs kept one year | From 13 May 2027, with real people's data |
| GDPR (data minimisation), [EDPB 01/2025](https://www.edpb.europa.eu/our-work-tools/documents/public-consultations/2025/guidelines-012025-pseudonymisation_en) on pseudonyms | Only what is needed; keyed pseudonyms; pseudonyms are still personal data | With people in the EU |
| PCI DSS 4.0.1, 3.3.1, 3.5.1 and Requirement 10 | No card number in any log; 12 months, 3 at hand; daily review | Only if card payments are handled |
| ISO 27001:2022 A.8.15, SOC 2 CC7, NIST 800-53 AU | Logs protected from change, reviewed, clocks synchronised, retention set | If a customer asks for the certificate |
| [EU AI Act](https://www.whitecase.com/insight-alert/eu-ai-omnibus-enters-force-amending-ai-act), Art. 12, 19, 26 | Automatic event logs, kept 6 months | Only for a high-risk system; a support assistant is normally not one |

This is an engineer's reading of the rules, not legal advice.

## Open

- **Retention in AWS.** WAF and EKS logs end after seven days and are not in the central store.
- **Vault** recommends two audit devices: Vault stops answering when it cannot write to its only one.
- **The audit chain's last row** is copied to Sentinel in the cloud. Comparing it with the database is a step for a
  person (docs/alerts.md); on a PC without Sentinel, cutting off the end of the chain still goes unnoticed.
- **A collector that stops** raises no alarm (ADR 0031).
- **Changing `LOG_KEY`** changes every pseudonym and digest. Keep the old key for as long as the old traces.

## Adding a log line

1. Name the event with a fixed text in lower case and put the facts into fields: `logfire.info("policy: {tool}",
   tool=...)`.
2. Pass ids, counts and our own words. For anything a person, a model or a document wrote, use
   `observability.content_attrs(...)` or `digest(...)`.
3. For an exception, pass `log_privacy.safe_error(exc)`, never `str(exc)`.
4. If it is about who may do what, add an `audit.record(...)` too. Should somebody be told? Add a rule to
   `infra/detection/rules/` and a line to docs/alerts.md.
5. Add a new field to the table above, then run `pytest tests/attacks/test_logging.py`.
