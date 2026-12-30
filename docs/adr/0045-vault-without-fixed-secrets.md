# ADR 0045: On AWS Vault keeps its data, opens itself, and pods log in as themselves

Status: accepted (2026-12-26)

## Context

Vault ran on AWS in its test mode, as on the PC. Three things followed from that (B-199 to B-201):

- Everything was in memory. When the Vault pod restarted, every login was gone, and with them the key that proves the audit
  log. Nobody could check the older rows after that.
- A root token, the API's token and eleven secret ids came from Terraform. They lay in its state and in one Kubernetes
  Secret. Whoever could read either of them was Vault's administrator, and so could log in as the owner of the database.
- The password with which Vault logs in to Postgres was known in the same two places.

## Decision

- **Vault runs as a real server on AWS.** Its data is on an encrypted disk (Vault's own raft storage, one machine). It
  opens itself with a KMS key that only its pod may use, so a restart needs nobody.
- **A pod shows who it is, not what it knows.** Kubernetes puts a token into each pod: ten minutes long, for Vault only, new
  every few minutes. Vault asks Kubernetes whose token it is and gives that pod its own identity, with the same rights as
  before. No other pod's identity can be had with it, and a token of a deleted pod is worth nothing.
- **There is no root token.** The setup job makes a new Vault ready, holds the root token in memory for the seven commands
  that let the job log in as itself, and revokes it. The recovery key is thrown away.
- **Vault changes its own database password** at the end of that first start, and again with every new version of the app.
- **A database login is asked for with a new Vault token** (services/secrets.py), because Vault ends it together with that
  token (B-199). This holds on the PC too.
- **The PC keeps the test mode and its fixed values.** They are published in this repository and protect demo data only.

## Why

- Pods could also log in with their AWS identity (Vault's `aws` method). But most of our pods have none, on purpose, and
  would need one just for this. Every pod has a Kubernetes account.
- Vault asks Kubernetes each time (the `kubernetes` method) and doesn't only check the signature (the `jwt` method). So the
  token of a deleted pod stops working at once, not after ten minutes.
- The right to ask Kubernetes is a role of our own with this one question. The built-in role for it,
  `system:auth-delegator`, may also ask what a person is allowed to do.
- One machine, not three: a session has one node. A second Vault would stand on the same one.
- Throwing the recovery key away: all it can do is make a new root token. Kept somewhere, it would be the fixed secret that
  this decision removes.

## Consequences

- Nobody can log in to Vault as an administrator. To change something, change vault/init.sh and run `up.sh`: its job may
  write rules in Vault, so it could do anything, but only while it runs, and Vault's log names it.
- If Vault's disk is lost while the database stays, nobody knows Vault's database password any more. A session then starts
  over with empty disks (infra/README.md, "Vault does not come up"). With real data, Vault needs backups first.
- Vault can't start while KMS can't be reached, and pods can't log in while the Kubernetes API can't be. A pod that has a
  database login keeps working until it is due for a new one, at most 40 minutes.
- Between the first start of a new Vault and the setup job, a few seconds, any pod that may reach Vault could set it up
  first. Then the setup job fails and the app doesn't start, so this wouldn't go unnoticed.
- The other random secrets (Keycloak's clients, the database's superuser, the signing key) still come from Terraform. Moving
  them into Vault would gain nothing while Terraform makes them: they would be in its state as before.
- Tried on a small Kubernetes with a stand-in for KMS, then on AWS on 2026-12-29: the Vault pod was deleted, and the new one
  opened itself after 14 seconds ([checkout](../aws-checkout.md)).

## Where

deploy/chart/templates/vault.yaml, networkpolicies.yaml, _helpers.tpl (`zta.vaultLogin...`), vault/init.sh,
services/secrets.py, infra/session/app.tf, infra/persistent/kms.tf, tests/attacks/test_vault_on_aws.py
