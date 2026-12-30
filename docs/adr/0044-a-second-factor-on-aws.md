# ADR 0044: On AWS everyone signs in with a password and a one-time code

Status: accepted (2026-12-26)

## Context

Keycloak ran on AWS in production mode with its own database, random secrets and HTTPS up to the pod. What was missing for
production (ADR 0017, THREAT_MODEL.md): a second factor. The sign-in page is on the internet, and a stolen password alone
was enough. Going through the rest of the setup turned up four more gaps (B-195 to B-198).

## Decision

- **A one-time code at every sign-in, for everyone.** The realm file holds a sign-in of our own, "password and one-time
  code": password and code are both required steps. Whoever has no authenticator app yet sets one up right after the
  first password. Terraform switches it on for AWS (`browserFlow` in infra/session/app.tf).
- **On this PC the password stays enough.** The demo passwords are published, and the tests and the red team sign in by
  script. The tests build the AWS realm beside the demo realm and attack that one.
- **Passwords people choose have at least 15 characters** on AWS, and are not the username or the email address.
- **The internet reaches the sign-in pages and nothing else of Keycloak.** The load balancer lists what is open: the start
  of a sign-in, its forms, and their files. The admin console, the master realm, the token endpoint and the registration of
  new apps answer 403. Before, it listed what is closed.
- **Keycloak writes down successes too**: sign-ins, new passwords and phones, and what an administrator changes. Ids of
  sessions and tokens, and the renewal of tokens every few minutes, don't leave the cluster.

## Why

- Two required steps, and not Keycloak's own "conditional" second factor: that one asks only people who have set one up, so
  whoever holds a password of somebody who hasn't, gets in.
- A code from an app, and not a passkey for signing in: it needs nothing from the browser, and the load balancer's
  self-signed certificate is no obstacle. A code can be fished for with a fake page that passes it on at once. The step
  that does damage, approving an email, has a passkey of its own, which a fake page can't use (ADR 0038).
- 15 characters: what [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) asks of a password that stands
  alone. With a code 8 would do, but we have no list of known bad passwords to compare with, which NIST also asks for.

## Consequences

- The realm is new in every AWS session, so everybody sets up their phone again in each one. Old entries in the app can go.
- Whoever has the first password and signs in before the person does, sets up their own phone. The passwords are random
  and come out of Terraform, so this is as safe as handing them over is.
- A code works once. Whoever goes on to the approval page within half a minute, and has to sign in again there, waits for
  the next code.
- Five wrong codes lock the account for a while, like five wrong passwords.
- A lost phone: an administrator takes it off the account (infra/README.md, "Somebody lost their phone").
- Nobody can change their own password or phone on a page of ours. Keycloak's account page never worked with our realm
  (B-198), and on AWS it is closed now. An administrator does it. Open in CHECKLIST.md.
- Keycloak's administrator (`zta-admin`) signs in with a password only, from inside the cluster. Whoever gets that far has
  administrator rights on the cluster already.
- The client secrets are random, new in every session, and lie in Kubernetes Secrets that are encrypted with a KMS key. They
  move to Vault with the other secrets, if they do (CHECKLIST.md).
- Keycloak's look is unchanged: a theme of our own would have to be checked at every update.

## Checked

- The real Keycloak, with the settings Terraform writes: a password alone, a code used twice, guessed codes, a weak new
  password, and the other ways into the realm (password grant, device sign-in, forgotten password, new account, a new app
  without signing in): tests/attacks/test_second_factor.py.
- The whole chart on a small Kubernetes, in a real browser, behind a stand-in that lets through what the load balancer
  does: two people set up a phone, signed in, signed an email with their passkeys and it arrived; signing out and in again
  asked for a new code. The commands for a lost phone ran there too.
- On AWS on 2026-12-29 ([checkout](../aws-checkout.md)): a password alone opens nothing, and the load balancer answers 403 for
  Keycloak's admin pages, its metrics and the master realm.

## Where

`keycloak/realm-zta.json` (`authenticationFlows`), `infra/session/app.tf` (`browserFlow`, `passwordPolicy`),
`infra/session/alb.tf` (what is open), `deploy/chart/templates/keycloak.yaml`, `deploy/log-shipper/files/select.lua`,
`tests/attacks/test_second_factor.py`, `tests/test_detection.py`.
