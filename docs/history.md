# How it got here

The iterations in order, each with the faults it closed. How the controls work today: [how-it-works.md](how-it-works.md).
Every single issue: [issue-log.md](issue-log.md).

Iteration 0: a minimal LangGraph agent (START -> agent <-> tools -> END) with no security.
Faults are left in on purpose and logged in docs/faults.md, each with an attack test and its id in the
OWASP Top 10 for Agentic Applications (ASI01-ASI10).

Iteration 1 (identity and tenant isolation, done): F1 to F4 are closed. You sign in on Keycloak's page
(since 2026-12-18; until then on the Streamlit page); Keycloak issues a JWT signed with Ed25519 that carries
your user, tenant and role, and the API checks it and takes your tenant from it on every request. Queries run as a non-superuser database role under
Postgres row-level security, so even a query that forgets its tenant filter sees only your tenant.

Iteration 2 (policy and approvals, done): F15 and F5 are closed. Each role sees its own knowledge base
articles and tickets, enforced by Postgres row-level security. Every tool call is decided by Open Policy
Agent (OPA, `policy/zta.rego`). Only managers and developers can send email, only inside their own
organisation, and only after they approve the exact email; a developer's email also needs a team lead.
The retrieval panel is admin-only.

Iteration 3 (taint labels and safe output, done): F6 and F7 are closed. Everything the assistant reads
is labelled untrusted, with the confidential items it brought in; OPA refuses an email to anyone the
person did not ask for in their own words (a passing mention or pasted text does not count,
[ADR 0027](adr/0027-who-the-person-asked-to-email.md)), or to anyone who could not read what the run read. Answers are made safe before
anyone sees them (no images, no raw HTML, links only to the organisation's own hosts). A second agent
mode, plan-then-execute (CaMeL-style), writes the whole plan before reading anything;
`python -m services.eval.compare` scores both modes on the same tasks and attacks.

Iteration 4 (run supervisor, audit and durable state, done): F8, F9 and F12 are closed. Every turn
has a budget from OPA (model calls, tool calls, tokens, cost, seconds, and a cap per tool) and stops
cleanly when it runs out. A kill switch stops a conversation, a person or a whole organisation at the
next step and revokes the tokens they acted with. Every step is written to a hash-chained audit log
that nobody can edit. Conversations live in Postgres, under row-level security. Traces use the
OpenTelemetry GenAI names and leave prompts, results and email bodies out unless you turn content on.
The graph now has the 11 nodes of the target design.

Iteration 5 (tool gateway and secrets, done): F10 is closed when Vault is on. Tools run in an MCP
server (FastMCP, MCP spec 2026-07-28, stateless) that is reachable only through a tool gateway. For
each tool call the agent swaps your access token for a tool token that works for one tool, for one
minute (OAuth 2.0 Token Exchange, RFC 8693); the gateway checks it, the kill switch and OPA before
anything runs. Database logins and mail settings come from Vault: a new Postgres login per hour
instead of a password in a file.

Plan gaps closed (2026-12-17): F14 is closed. Sign-in had a rate limit and lockout in Redis (Keycloak's lockout
since 2026-12-18); Redis also holds a semantic cache for general first answers. Each tool has its own MCP server, token audience,
database group and Vault login. Uploaded documents (PDF, Word, Markdown) go through an ingest pipeline that
removes hidden text, masks personal data and holds instruction-like chunks for a manager to review.

Iteration 6 (verified prompt, tools and models, done): F11 and F13 are closed. One signed release manifest
pins the prompts, every tool definition the model sees, every tool server's tool list and the embedding
model's files. A changed prompt stops the run, a changed tool is withheld and refused, a changed model
file is never loaded.

Iteration 7 (code sandbox, done): F17 is closed. `run_python` runs each program in a throw-away container
with no network, no files, no secrets, a read-only system, no root and hard limits.

Iteration 8 (A2A, done): F18 is closed. The support assistant hands web research to a second agent,
web-researcher, over A2A 1.0. Agent Cards are signed and pinned; the second agent gets its own narrow,
short token and may not hand work on. The support assistant is an A2A server too (`POST /a2a`).

Web research (2026-12-22, [ADR 0026](adr/0026-web-researcher.md), off by default): web-researcher answers one
question from the public web through Firecrawl and holds no company data. OPA decides which question may leave,
every page is cleaned and checked before a model reads it, and the answer lists its sources as "not verified".

Reviews (2026-12-21 to 23, ADRs 0022 to 0025, 0027 and 0029): F20 to F32 and F34 to F36 are closed. An
approval names its approvers, fits exactly one email and works once, a tool server's database login reads only
for the person it serves, the audit chain is keyed, OPA refuses writes, and secrets and personal data stay out of every
log.

The outside audit (since 2026-12-24, ADRs 0032 to 0040): 28 findings on the source code, each one checked and most of them
fixed ([security-audit-2026-12-24.md](security-audit-2026-12-24.md)). Confidential text no longer reaches an outside model
provider, the database needs no superuser, only the token service signs tokens, whoever approves an email signs it with a
passkey, an upload that cannot be checked is not stored, and on the cluster each program has a pod of its own that may ask
only for the names it needs.

Cloud (since 2026-12-20): CI runs on every pull request, and a push to `main` builds, scans and signs the image. The AWS
deployment is written in Terraform ([infra/](../infra/README.md)). The full app first ran on AWS on 2026-12-22, for about two
hours, and was then shut down. Sign-in, ticket answers, the code sandbox, the separation between the organisations and
email approval worked there. That start took three runs of `up.sh`. The second session, on 2026-12-23, started in one.
In it the Bedrock model took over while DeepSeek was cut off, the AWS filter held an uploaded attack that our own rules
missed, and web research answered one question and was refused after a ticket had been read.
CHECKLIST.md lists what is left.

Identity provider (2026-12-18, [ADR 0017](adr/0017-keycloak-identity-provider.md)): Keycloak issues the
tokens. People sign in on Keycloak's page (authorization code + PKCE); the API never sees a password, checks
Keycloak's tokens on every request, and keeps its own record of each sign-in, so refresh-token reuse, sign-out,
account changes and the kill switch still end a sign-in at once. Keycloak locks an account after 5 wrong passwords.
