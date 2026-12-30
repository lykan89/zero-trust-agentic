# ADR 0037: A token service signs, and only for people who are signed in

Status: accepted (2026-12-26). Tested in local containers, and it ran on AWS on 2026-12-29
([checkout](../aws-checkout.md)). Changes
[ADR 0022](0022-least-privilege-keys-and-vault-identities.md) (the API no longer holds the key) and
[ADR 0029](0029-approvers-and-scope-proofs-in-postgres.md) (the API no longer makes scope proofs or approvals).

## Context

The API held the key that signs tool tokens and delegation tokens, the right to make a scope proof (the signed note that
the database logins of the other parts need), and the right to write approvals. It is also the part with the largest
attack surface: it reads chat messages, tickets, articles and uploads, and runs the agent. We tried what a program inside
the API could do (B-159). Nobody was signed in. It

- made a token for "murray, manager at QuickCart" and read QuickCart's salary sheet with it,
- got a signed note for any company,
- wrote an approval with the name of a team lead who had never seen the email.

Everything after the API checks these tokens carefully, and all of it rested on the API saying who is there.

## Decision

- **One small service signs** (services/token_service, port 8516). It alone has the private key, may call `scope_proof()`
  and may add approvals (seed/025: a login of its own, `zta_tokens`). It runs no agent, reads no content and calls no model.
- **It believes Keycloak, not the API.** The API hands it the person's own access token. The service checks that itself, with
  Keycloak's public keys, and gives a *run ticket* for it: a signed note of who the person is, for 10 minutes.
- **No ticket, no token.** Every tool token, delegation token, upload note and approval needs a ticket. Company, role
  and agent come from the ticket, never from the request. The account, the sign-in and the kill switch are checked each time.
- **When a team lead answers later**, the asker is no longer there. The run goes on with the team lead's ticket, and that
  opens one thing: the action in the approval that was just written, once, in the asker's name. For any other tool the
  asker has to send a new message.
- **An approval needs its approver.** The last yes must be the ticket holder's own.
- **A ticket is never kept**: not in the saved conversation, the approval queue, a log or an answer. It is in memory while
  a request runs.
- **On the PC nothing extra has to run.** With an empty `TOKEN_SERVICE_URL` the same code works inside the API's process,
  which then has the key, as before. In the cluster it is a pod of its own, and only the API's pod can reach it. (Since ADR
  0040 the web researcher's pod too: it swaps its delegation token there, and holds no ticket.)

## Why

- **Not the person's access token in every request.** It would open the API itself, and with a team lead's answer it would
  have to go along with somebody else's run. The ticket is good for this service only.
- **Not Keycloak's own token exchange.** It can't know our approvals, our kill switch or that a token is for one exact
  email, so our own check would still be needed next to it.
- **10 minutes.** A run ends after three minutes, and an access token lives for five. The rest is room for a slow model.
- **The team lead's ticket, not a saved one of the asker.** A saved ticket would be a key lying in the database for up to
  a day.

## Consequences

- A taken-over API can no longer do anything for a person who isn't there, and it can't make tokens to use later. It can
  still misuse the people who are signed in at that moment, because their access tokens pass through it.
- **What it can still do:** its own database login reads the company that it names itself (`app.tenant_id`), without a note.
  Since 2026-12-30 that no longer includes articles and ticket texts, with Vault on ([ADR 0034](0034-every-login-one-company.md)).
  And it can still say that the asker approved, while a team lead is signed in. The approver's own signature closes that
  for emails ([ADR 0038](0038-approvers-sign-with-a-passkey.md)).
- The service doesn't ask who is calling. Whoever reaches it needs a real access token or ticket to get anything. In the
  cluster the network rules let only the API's pod in.
- After a team lead's late answer the assistant can finish that email but not start another tool. It says so.
- The token service writes no audit rows. The gateway writes down each call that uses one of its tokens, as before, and the
  service's own log has each refusal.
- One more pod (about 90 MB), and one more thing that has to run: without it nobody gets a tool token, and the API answers
  503.
- An API with `TOKEN_SERVICE_URL` but without `JWT_PUBLIC_KEY_PATH` doesn't start: it would still have the key.
- Its secret id for Vault has no fixed value on the PC, unlike the older ones (B-236): `python -m services.env_file` makes
  one up in `.env`, and vault-init takes it from there.
- The migration takes these rights away from the API's login. Migrate and restart the API together.

## Where

services/token_service/, services/auth/tickets.py, tool_tokens.py and agent_tokens.py, services/approval_grants.py,
seed/025_token_service.sql, vault/init.sh, deploy/chart, infra/session/app.tf, tests/attacks/test_token_service.py
