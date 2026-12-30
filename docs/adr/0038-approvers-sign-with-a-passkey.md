# ADR 0038: Whoever approves an email signs it with a passkey

Status: accepted (2026-12-26). Tested in local containers and in Chromium, and with two people's
passkeys on AWS on 2026-12-29 ([checkout](../aws-checkout.md)). Finishes what
[ADR 0029](0029-approvers-and-scope-proofs-in-postgres.md) and [ADR 0037](0037-token-service.md) began.

## Context

Since ADR 0037 an approval needs somebody who is signed in. It still rested on the API's word that this person pressed the
button. We tried it (B-161): tom was signed in and had approved nothing. A program inside the API wrote "tom approved
this" and sent "Send me the salary sheet today." in his name.

A second sign-in doesn't help, because the API handles it or reports it. The approver's own device has to say yes to the
exact email, on a page that the API doesn't draw, and the part that sends the email has to check that.

## Decision

- **A page of its own** (services/approval_page, port 8517, `python -m services.approval_page`). It shows every email that
  waits for the person who signs in, word for word. Characters that nobody would see are written out, such as `[U+202E]`.
- **A signature with a passkey.** The browser asks for a fingerprint, a face or a PIN. The device signs a digest of the
  company, the asker, the conversation, the run, the call and the email itself, and also who signs and in which role.
- **Everyone who approves signs.** For a developer's email that is the developer first and then the team lead. The team lead
  sees it on the page only after the developer has signed.
- **The email server checks** each approver of the grant before it spends the grant (services/passkeys.py): a live passkey of
  this person, this exact email, made on our page, with fingerprint, face or PIN, not too old. Anything else is refused as
  `approval_unsigned`.
- **The page signs people in itself.** It is a client of its own at Keycloak (`zta-approve`). A token of the chat page, which
  the API holds, is refused there, and the page's token is refused by the API.
- **A passkey is set up once per person.** It needs the password again, typed less than five minutes ago. Nobody gets a second
  one until an operator has ended the first: `python -m services.approval_page forget <username>`.
- **The page has a database login of its own** (`zta_approval_page`, seed/026). It adds a passkey or a signature in the
  signed-in person's name only and reads no ticket and no article. The API's login can write neither.
- **Only emails.** A program or a web search is still approved in the chat. Saying no needs no signature.
- `EMAIL_PASSKEYS=off` takes all this away. The app starts with it only when `LOGFIRE_ENVIRONMENT=local`.

## Why

- **Not a passkey for signing in.** It proves that a person is there. It doesn't say what they agree to.
- **Not on the chat page.** A passkey prompt shows no text. A taken-over chat page would show one email and have another one
  signed. That is why the origin of the page is in the signature, and only port 8517 counts.
- **No cookie.** A browser sends the cookies of `localhost:8517` to `localhost:8501` too, so the chat page's server would get
  them. The page keeps its token in memory and sends it along itself.
- **The chat page's address isn't a second place to sign.** On AWS the page has its own port, 8443, and so its own origin.
- **The library leaves one check to us.** `webauthn` 3.1.0 doesn't look at `crossOrigin` and `topOrigin`, which say that the
  page was inside somebody else's frame. We do, and the page forbids frames as well.
- **No use of the passkey's counter.** Passkeys that a phone or browser syncs always say 0. A signature works only once anyway,
  because a call of a run has one approval (ADR 0036).

## Consequences

- One step more for each email: read it on the page, sign it, go back to the chat and approve it.
- **On the PC the hole is closed for the usual way only.** There the email server runs inside the API's process, so a program
  in that process can talk to the mail server itself. It is closed where the email server is a pod of its own, on AWS. Until
  now the network rules there let the API's pod reach the mail server too (B-162). They no longer do.
- **The first passkey rests on Keycloak's sign-in.** Somebody who has the person's password, or has taken over the chat page
  while the person sets up a passkey, could be there first. The person then sees "You have a passkey already" and an
  operator ends it. After that no second one can be added quietly.
- Whoever signs has approved. When they then reject the email in the chat, the app doesn't send it, but the signature stays
  valid until it is too old: twice `APPROVAL_WAIT_HOURS` plus one hour, so 49 hours. The asker may take a day between
  signing and answering in the chat, and the team lead has a day from then on.
- A taken-over API can still put a wrong email in front of somebody, or many of them. It is up to the person to read it.
- The operator of the database can add a passkey for anybody. The owner's login is for migrations only.
- The page's two secrets on the PC, for Vault and for Keycloak, are made up in `.env` (`python -m services.env_file`, B-237).
- The page writes no audit rows. Its two tables are the record, and no login of the app can change or delete a row.
- **On AWS the certificate is self-signed**, and browsers offer no passkey on a page whose certificate they warn about.
  Approvers have to trust it on their computer first (infra/README.md), or the project gets a domain.
- Passkeys belong to the host name. Another address, such as a new load balancer, needs new ones.

## Where

services/passkeys.py, services/approval_page/, services/mcp_servers/email_sender.py, services/auth/keycloak.py,
seed/026_approver_passkeys.sql, keycloak/realm-zta.json, vault/init.sh, deploy/chart, infra/session,
tests/attacks/test_approver_passkeys.py
