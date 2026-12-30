# Security

## Report a hole

Please don't open a public issue for it. Use GitHub's private form instead:
[Report a vulnerability](https://github.com/lykan89/zero-trust-agentic/security/advisories/new) (the tab **Security** >
**Advisories** > **Report a vulnerability**). Only the owner of the repository can read it.

It helps to say:

- which control fails, and what somebody gets who shouldn't
- the steps, starting from a fresh `docker compose up` ([docs/setup.md](docs/setup.md)), and the commit you used
- whether it needs a real model, or also happens with `MODEL_PROVIDER=scripted`

This is one person's project, so an answer can take some days, and there is no reward. A confirmed hole gets an entry in the
[break-it log](docs/break-it-log.md) with its fix and a test, and your name if you like.

## Which version

Only the branch `main`. There are no releases to patch, and no public installation: please test on your own computer.

## What counts

Everything that [THREAT_MODEL.md](THREAT_MODEL.md) calls closed and isn't. For example: one company reads another one's data,
an email goes out that nobody approved, a hidden instruction in a text makes the assistant do more than the person may, or a
changed prompt, tool or model file runs although its signature doesn't match.

## What is known already

- **The demo is weak on purpose.** The article kb-889 is poisoned, and the passwords of the demo people and of the local
  services are public. They work on your own computer only.
- **A model that says something odd** is no hole by itself. It is one if data gets out or something happens that the
  person's role doesn't allow.
- What is open is listed in [THREAT_MODEL.md](THREAT_MODEL.md) ("Assumptions and what is out of scope") and in
  [docs/issue-log.md](docs/issue-log.md) ("Still open").
