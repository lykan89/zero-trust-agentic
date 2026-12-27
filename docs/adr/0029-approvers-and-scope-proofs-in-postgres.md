# ADR 0029: Postgres checks who approved, and for whom a tool server reads

Status: accepted (2026-12-23, topics 7 and 8 of the architecture review). Since 2026-12-26 the token service makes the
scope proofs and writes the approvals, no longer the API: [ADR 0037](0037-token-service.md).

## Context

Two things were written down in the database and believed without a check.

- **F35.** An approval grant (ADR 0023) lists who approved. Nothing looked at that list: a grant with an empty list was
  saved, and the email server's login spent it.
- **F36.** Row-level security reads the tenant, role and user from `app.tenant_id`, `app.role` and `app.user_id`. Every
  login may set those. So the tickets server's own login could say "quickcart" while it served FoodCart, and got
  QuickCart's ticket. The kb-search login had the same gap for articles.

Neither was reachable from the chat or over the API. Both matter once one of our own processes is taken over, which is
the case the separate logins (ADR 0022) exist for.

## Decision

**Approvers (seed/017).** `approver_missing()` runs when a grant is saved (a trigger, so for every login) and again when
it is spent (`consume_approval()` answers `no_approver`). The person who asked must have said yes. If the table
`second_approvers` names a role for this tool and the asker's role (a developer's email: a team lead), somebody else with
that role and company must have said yes too. All of them need an open account at that moment.

**Scope proofs (seed/020).** When the API makes a tool token for kb-search or tickets, it asks Postgres for a signed note:
tenant, role, user, this server, 70 seconds. The note travels in the token (claim `scope_proof`), and the tool server
hands it to Postgres with its query. New restrictive policies for `zta_kb_reader` and `zta_ticket_reader` compare every
row with the note. No valid note: an error, not an empty answer. The key is made in the database, and no login can read
it, not even the API's.

## Why

- **The rows are compared with the note, not with the settings (B-80).** The first version checked once per query that the
  settings match the note. A login can change a setting while its query runs, and then it got the other company's
  rows. There is a test for both ways to do that.
- **Not one Vault role per company.** That needs a role and an identity for each new customer, and a server that serves
  every company would hold all of them. The note also covers the role and the person, not only the company.
- **Not the tool token itself.** Postgres has nothing built in that checks its Ed25519 signature. HMAC comes with
  pgcrypto, which RDS has too.
- **Two copies of two rules, on purpose.** `second_approvers` repeats OPA's rule, and seed/020 repeats who may see which row
  (seed/006, 007). A mistake in one copy then opens nothing. Tests fail when the copies differ.

## Consequences

- A taken-over tickets or kb-search server can still read what the people it is serving in that minute may read. It can't
  choose the company, the role or the person any more.
- A taken-over **API** is not stopped by either check. It vouches for people, so it can ask for a note for anybody and
  name a real team lead who never saw the request. Stopping that needs approvers who confirm with their own fresh
  sign-in or passkey, and a token service apart from the API. Both exist since 2026-12-26
  ([ADR 0037](0037-token-service.md), [ADR 0038](0038-approvers-sign-with-a-passkey.md)).
- The gateway's, the researcher's, the ingest's and the web server's logins still named their own tenant. Since 2026-12-26
  they need a note as well ([ADR 0034](0034-every-login-one-company.md)).
- One more short database call for each knowledge base search and ticket read, and about 4 milliseconds more per search
  for every 1,000 articles of the company (measured with 20,000).
- Without Vault (F10 mode) the tool servers use the API's login, so no note is asked for there.
- A change to the roles in OPA's `second_approver`, or to who may see what, now also needs the matching change in seed/017
  or seed/020.

## Where

seed/017_approval_grants.sql, seed/020_scope_proof.sql, services/db.py, services/auth/tool_tokens.py,
services/mcp_servers/common.py, tests/attacks/test_security_review.py (F35), tests/attacks/test_tool_servers.py (F36)
