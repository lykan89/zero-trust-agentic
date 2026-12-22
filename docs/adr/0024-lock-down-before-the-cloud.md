# ADR 0024: Lock down the policy engine, the Lambda sandbox and the CI roles before the first cloud session

Status: accepted (2026-12-22, architecture review topics 1-5)

## Context

The architecture review of 2026-12-22 found five gaps that matter once the system runs in AWS:

1. OPA's API accepts writes. On the PC it listens on localhost; in the cluster any pod with a network path to it
   could change who may do what, and the chart kept no decision log.
2. Lambda reuses an environment for later calls. A process left behind by one program could read the next
   person's files.
3. The AWS roles trusted GitHub's old subject format, which names the repository but not its id.
4. The role a pull request's workflow may take had AWS's ReadOnlyAccess, which includes reading the state file with
   the Vault root token, the token signing key and every password.
5. The Keycloak client accepted any path of the site as the return address.

## Decision

- **OPA:** `--authorization=basic` with `policy/authz.rego`, an allow list: `POST /v1/data/zta/...` and
  `/v1/data/tables/...` (questions), `GET /v1/policies`, `GET /health`. Everything else is refused. The chart turns
  the console decision log on; `policy/logs.rego` (ADR 0025) erases tool arguments, the recipient and the reason.
- **Sandbox:** the function is created with Lambda's tenant isolation, and `services/sandbox.py` sends a SHA-256 of
  tenant and user from the verified tool token. After each run the function kills everything below it, empties
  /tmp, and exits if a process survives. Its own `/proc` entries are closed to the program.
- **GitHub trust:** the subject carries the owner's and the repository's numeric ids
  (`repo:OWNER@ID/REPO@ID:...`).
- **Plan role:** an explicit deny on the session state object, `kms:Decrypt`, Secrets Manager values and SSM
  parameters. A deny wins over ReadOnlyAccess.
- **Return address:** one exact address, locally and in the cloud.

## Why

Network rules alone would leave OPA one mistake away from being rewritten. An allow list keeps working when OPA adds
new endpoints. Tenant isolation is AWS's own boundary; the clean-up is a second one, for two runs of the same person.
Rejected: a new Lambda function per person (slow to create, needs wide IAM rights) and a token between the app and
OPA (one more secret, and reading a decision is not sensitive).

## Consequences

- Policies change by changing the files, never over the API.
- Tenant isolation is set when the function is created. Turning it on later means replacing the function.
- Each person's first run starts a new Lambda environment: slower, and AWS charges a little for each one.
- The session stack can only be planned on the PC, not in CI.
- A repository that is moved or made again has new ids: change `github_owner_id` and `github_repository_id`.
- Not solved: the session state still holds the secrets (encrypted). OPA has no TLS inside the cluster.
- Not checked on AWS: tenant isolation together with the function's VPC, and the subject GitHub really sends.

## Update, 2026-12-22: an account without tenant isolation

The first apply was refused: "Tenancy configuration is not supported for this account" (B-57). The Lambda guide names no
such account limit. Tenant isolation stays the default. With `sandbox_tenant_isolation = false` Terraform makes one
function per organisation, and the app calls `zta-sandbox-<organisation>`, taken from the verified tool token.
AWS never shares an environment between two functions, so organisations stay apart. An organisation without a function
gets no sandbox. Weaker than before: two people of the same organisation can meet in one environment, and only the
clean-up keeps their runs apart. A function per person was rejected again: every new user would need a Terraform apply.

## Where

policy/authz.rego, policy/logs.rego, docker-compose.yml, deploy/chart/templates/platform.yaml,
infra/session/app.tf, services/sandbox.py, services/sandbox_lambda/handler.py, services/mcp_servers/code_runner.py,
infra/persistent/sandbox.tf, infra/persistent/github_oidc.tf, infra/persistent/variables.tf, keycloak/realm-zta.json,
tests/attacks/test_architecture_review.py
