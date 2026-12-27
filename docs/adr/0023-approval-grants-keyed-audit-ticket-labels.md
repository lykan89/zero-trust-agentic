# ADR 0023: Approvals bound to the exact call, a keyed audit chain that fails closed, every ticket labelled

Status: accepted (2026-12-21, security review findings 4-7). Since 2026-12-26 only the token service can write an
approval: [ADR 0037](0037-token-service.md).

## Context

The same review found four gaps in controls the project already had:

4. With `TRACE_CONTENT` off, the approval log line still carried the raw tool arguments, and the email server's
   span carried the recipient (F12 only covered documents and model text).
5. The audit chain was plain SHA-256: anyone who could edit `audit_log` (a superuser who drops the trigger) could
   recompute every hash after a change. And `audit.record()` swallowed its own failures, so the work it recorded
   went ahead unrecorded.
6. The email server sent whenever the tool token carried any approval id. It never looked the approval up or
   compared the email with what the approvers saw, and the id could be used more than once.
7. `ticket_read` results were labelled not sensitive, so a manager could email one customer's ticket, or an
   internal ticket, to another customer. Incident reports were not in `sensitive_spaces`.

## Decision

- **Digests for email fields.** Approval logs carry `content(args)`; the email server's span is
  `tool send_email` with `content_attrs(to, subject, body)`. Raw values only with `TRACE_CONTENT=on`.
- **Keyed chain.** Each row's MAC is HMAC-SHA256 over the previous MAC and the row, with a key the database
  never sees: `AUDIT_KEY=file` (32 random bytes in `.keys/audit-hmac.key`) or `AUDIT_KEY=vault` (Vault transit
  key `zta-audit`, which the API and gateway may use and never read). Each row stores its `key_id`;
  verification reports a row written with another key. seed/018 moves the old unkeyed rows to
  `audit_log_unkeyed` (owner only) and makes `key_id` required.
- **Fail closed.** `record()` raises `AuditUnavailable`; the API answers 503 and stops the turn, the gateway
  answers 503 and runs no tool. Refusals, stops and sign-out are recorded with `required=False`: they happen even
  if the record cannot be written.
- **Approval grants.** When the last approver says yes, the agent writes a grant (seed/017): tenant, user,
  thread, call, tool, SHA-256 of the canonical arguments (validated by the tool's schema), approvers, 10-minute
  expiry. The tool token carries the grant id and the digest. The email server checks the digest of what it
  received, then calls `consume_approval()` (SECURITY DEFINER, its own login `zta_approval_consumer`), which
  refuses unknown, other person's or other tool's, changed, used or expired grants and marks the grant used in
  the same transaction. The runtime role may add grants only in the signed-in user's name and never change one.
- **Ticket labels.** The tickets server returns the ticket's customer; every ticket is confidential, readable by
  staff who read tickets and by its own customer only (an internal ticket: no customer). `incidents` joins
  `sensitive_spaces`.
- **Not done: `infrastructure`.** The review also asked to mark `infrastructure` sensitive. Its readers are team
  leads and developers, so Flow 1 (a developer emails a summary to their manager) would be refused whenever an
  infrastructure article was retrieved: the eval's utility dropped from 90% to 20% (react) and 100% to 30%
  (plan). The owner decided (2026-12-22) to leave it unmarked; see docs/faults.md.

## Why

A control that records nothing when it cannot record, or an approval that is not tied to what was approved, is
only as strong as the least careful caller. Binding each step to a digest checked at the last hop makes the
gateway and the agent unable to change what the person approved.

## Consequences

- Since 2026-12-26 the gateway spends the approvals of the other tools, and a call of a run has one approval
  ([ADR 0036](0036-one-approval-one-action.md)).
- An approval card that is approved but whose email then fails is not reusable: the person approves again. Only when the
  run failed before it took a team lead's answer in does the request go back into the queue (B-128).
- A team lead has 24 hours to answer. A role change, a closed account or a stolen sign-in ends the request before that;
  signing out does not (2026-12-24, B-126, B-127).
- Audit writes cost one Vault call per row in the cloud (batch HMAC on verify).
- Rows written before seed/018 are kept, unchecked, in `audit_log_unkeyed`.

## Where

services/approval_grants.py, services/agent/approvals.py, services/gateway/client.py,
services/mcp_servers/email_sender.py, services/audit.py, services/api/main.py, services/gateway/main.py,
services/mcp_servers/tickets.py, services/agent/labels.py, policy/data.json, seed/017_approval_grants.sql,
seed/018_audit_key.sql, tests/attacks/test_security_review.py
