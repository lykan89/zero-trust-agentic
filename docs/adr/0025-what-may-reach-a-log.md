# ADR 0025: What may reach a log

Status: accepted (2026-12-22, logging review)

## Context

The rule "no content in traces" existed since iteration 4 (F12, F23), but it was checked at our own log calls only. A
run with marked fake secrets in every input, read back from everything the processes export or print, found what gets
past that:

- Logfire's HTTP integrations wrote the Vault tokens (`X-Vault-Token`), Referer, X-Forwarded-For and the query string
  of every URL. Its own scrubber looks at names such as "password" and never at `http.url` or `db.statement`.
- FastAPI's validation errors quoted the refused value: a whole chat message, a sign-in code, a refresh token.
- The chat page wrote the full message into its span, also with `TRACE_CONTENT=off`.
- Exceptions carried what they quote: ticket text from SQL, URLs with a query.
- Usernames were in most spans, and digests were plain SHA-256: hashing a list of names gives them back.
- OPA's decision log had the recipient, subject and body of an email.
- The gateway, tool servers and researcher, started on their own as in the cloud, never configured Logfire: their
  refusals went nowhere. Where they did reach Logfire, its scrubber hid the verdict "unauthenticated" ("auth").

## Decision

- **A written standard**, docs/logging-standard.md: what is always and never logged, every place that logs, and every
  field in Logfire. A test compares its table with the code, so a new field needs a line there.
- **One exit.** services/log_privacy.py sees every string of every span through Logfire's `transform_string` and
  `exception_callback`, for our calls and for the libraries'. Secret formats are removed, URLs lose password and query,
  SQL its literals, addresses their last part, exceptions the input they quote. The console gets the same.
- **No headers at all** from FastAPI and httpx. A list of bad headers would miss the next one.
- **Keyed digests and pseudonyms.** HMAC-SHA256 with `LOG_KEY` (32 characters or more; the cloud gives every pod the
  same one) or `.keys/log-digest.key`. Usernames in traces become `u-` and 12 hex digits. The audit log keeps the
  name, and each of its rows now has the trace id. `python -m services.audit whois` goes the other way.
- **Content only on a local machine.** The settings check refuses `TRACE_CONTENT=on` unless
  `LOGFIRE_ENVIRONMENT=local`.
- **Masks at the source** for what does not pass through Logfire: policy/logs.rego for OPA (an allow list of input
  fields), Vault's audit device (hashes by itself), redacted fields for AWS WAF, a filter for uvicorn's access log.
- **More audit events**: `access.refused`, `auth.token_refused`, `audit.read`, `quarantine.read`.
- **Every service sets up its own logs** when it is started on its own (`observability.Standalone`).

## Consequences

- Debugging a wrong answer needs the local switch or the conversation itself (`GET /conversations/{id}`): the traces
  show which tools ran and which articles matched, not the text.
- Old digests (`sha256`) and new ones (`hmac`) cannot be compared. Changing `LOG_KEY` breaks the match again.
- The pattern list knows formats, not meaning: it is the net under the first rule, which is to pass no text at all.
- Audit rows still name people, by design. Anyone who gets a copy of the audit log gets the names.
- Not decided here: where the cloud keeps its logs, for how long, and who is alerted (docs/logging-standard.md, "Open").
