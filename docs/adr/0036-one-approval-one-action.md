# ADR 0036: One approval is good for one action, and the card shows who asked for it

Status: accepted (2026-12-26). Tested in local containers, and with one approved email on AWS on 2026-12-29
([checkout](../aws-checkout.md)). Adds to
[ADR 0023](0023-approval-grants-keyed-audit-ticket-labels.md) and [ADR 0027](0027-who-the-person-asked-to-email.md).

## Context

Three findings of [the outside audit](../security-audit-2026-12-24.md) were about approvals (10, 12 and 15). We made each of
them happen, and found one more bug on the way (B-155 to B-158):

- Only the email server used an approval up. The approval of a web search or a Python program stood in the token and was
  never looked at again, so whoever held the token could repeat the call until it ran out.
- When the API stopped after an email had gone out but before the run was saved, the same request was open again. A second
  yes made a second approval, and a second email.
- The approval card said "The requester asked to email this person in their own words". Nobody can tell a short paste from
  typed text, so that was sometimes not true.
- In plan mode the second email of a conversation was never put in front of the person, and so never sent: the first
  step of every plan has the same id, and the old answer counted for the new plan.

## Decision

- **The gateway uses the approval up** right before it forwards a call, if the tool's own server doesn't
  (`Server.spends_approval` in services/mcp_servers). It has a database login already. The email server goes on doing it
  itself, with the real email in front of it. A call that is refused for another reason leaves the approval unused. When
  Postgres can't be asked, no tool runs.
- **One approval per call of a run.** An approval names its run, and Postgres lets in one per call (seed/024). A second
  answer replaces an approval that nobody used. After one that was used there is no second one, and the assistant says
  that the action may have happened already.
- **An answer counts for its run only.** The next message starts without any, in both agent modes.
- **The card shows the sentence** that the email rests on, as plain text, to the asker and to the team lead: "This
  sentence in the chat asks to email this person. If it was pasted, check who wrote it". Characters that nobody sees
  don't count, neither on the card nor in the check, so none of them hides a "not" (B-231) or a quote (B-234).

## Why

- **At most once, not exactly once.** After a crash nobody knows whether the mail server took the email. Sending it twice
  can't be taken back; asking a person to look can.
- **The gateway, not the code runner or the web server.** Each of them would need a login for this, and the code runner has
  no secret at all today. The gateway already refuses calls and writes them down.
- **Showing the sentence, not a better guess.** More patterns would still not know who typed a line. The person does.

## Consequences

- A token for an approved search or program works once. A call without an approval can still be repeated until its token
  runs out: nobody was asked about it, and it is the same question or program.
- When the audit log fails right after an approval was used up, no tool runs and the approval is gone. The person asks
  again. The other order would write down calls as allowed that are then refused.
- A taken-over gateway could use up approvals whose ids pass through it. It could already drop those calls.
- The migration gives older approvals a run of their own. An API from before this change can't save approvals in the new
  table, so migrate and restart it together. The new API doesn't start before the migration has run.
- The team lead sees one sentence that the asker wrote to the assistant. It is the one that asks for this email.
- Whether a person really pressed the button is still only the API's word (finding 11). For emails that changed with
  [ADR 0038](0038-approvers-sign-with-a-passkey.md).

## Where

seed/024_one_approval_per_call.sql, services/approval_grants.py, services/gateway/main.py, services/agent/approvals.py,
asked.py, labels.py, graph.py and plan.py, services/ui/app.py, tests/attacks/test_one_approval_one_action.py
