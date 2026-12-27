# ADR 0022: Only the API signs, every Vault identity has its own secret, migrations run apart

Status: accepted (2026-12-21, security review findings 1-3). Since 2026-12-26 the key is the token service's, no longer
the API's: [ADR 0037](0037-token-service.md).

## Context

A security review of the deployment found three ways one compromised pod reached more than its own job:

1. Every app pod in the Helm chart mounted the Ed25519 private key, and the tool servers derived the public key
   from it. A compromised tool server could mint a tool token for any tool, user or tenant (send_email included).
2. All AppRole secret ids were `zta-<name>-` plus one shared suffix (one Terraform value). One pod's secret id
   gave the pattern for every other identity.
3. The API's Vault policy could read `database/creds/zta-migrate`, a 15-minute member of the owner role `app`:
   a compromised API process could log in as the schema owner, change policies and turn off row-level security.

The review also showed a deployment bug: the gateway pod checks the kill switch and writes the audit log, but in
the chart it had no database login and no network flow to Postgres.

## Decision

- **Verify-only processes.** `JWT_PUBLIC_KEY_PATH` gives a process the public key alone; `tokens._private_key()`
  then raises `VerifyOnly` and nothing is read or created. The chart mounts the private key (Secret `zta-jwt`)
  only in the API pod; the gateway and the MCP servers mount `zta-jwt-public`. Terraform writes both from one
  `tls_private_key`.
- **One random secret id per identity.** `vault/init.sh` takes `SECRET_ID_<NAME>` per identity and revokes older
  secret ids; Terraform makes one `random_password` per identity; each pod's env reads only its own key of the
  Secret. Local dev keeps fixed per-identity values in `.env.example`.
- **Migrations are a job.** A `zta-migrate` AppRole (policy: `database/creds/zta-migrate` only) runs
  `python -m services.migrate` as a Helm Job per release. The API's policy lost that path. With Vault on, the API
  waits for `schema_migrations` to hold exactly the SHA-256 of each seed file this code ships
  (`MIGRATION_WAIT_SECONDS`), then fails naming what is missing. Without Vault (fault F10 mode) the API still
  migrates at startup.
- **The gateway gets its own identity.** `VAULT_IDENTITY=gateway`: AppRole `zta-gateway`, database role
  `zta_gateway` (read kill switches, add audit rows), transit HMAC for the audit key, and network flows to
  Postgres and Vault.

## Why

Each pod should hold only what its own work needs: then compromising one pod yields that pod's job, not the
signing key, another pod's login or the schema owner.

## Consequences

- The researcher agent runs beside the API in the same pod and exchanges tokens for its own tool calls, so it
  still holds the private key. Moving it out means giving it its own token exchange, a later step. (Done 2026-12-22,
  ADR 0026.)
- The API pod still reads `VAULT_SECRET_ID_INGEST` because uploads run the ingest pipeline in-process.
- A local start with Vault needs `python -m services.migrate` before the API (docs/setup.md, "Run it").

## Where

services/auth/tokens.py, services/secrets.py, services/db.py, services/migrate.py, vault/init.sh,
seed/016_least_privilege_roles.sql, deploy/chart/templates/{app,secrets,vault,migrate,networkpolicies}.yaml,
infra/session/app.tf, tests/attacks/test_security_review.py
