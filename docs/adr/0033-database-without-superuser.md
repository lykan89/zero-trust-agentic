# ADR 0033: The database runs without a superuser

Status: accepted (2026-12-26). Tested with Postgres 17 and Vault in local containers, also with an administrator that has
only the rights Amazon RDS gives. Not yet run on AWS in this form, and never on a real RDS database.

## Context

The owner of the tables, `app`, was the superuser of the Postgres container. Migrations, the indexer and Vault (which
makes the short-lived logins) all used it. That had two sides (B-145):

- **It kept us off Amazon RDS**, which gives nobody a superuser. RDS is where a database with real data belongs: backups,
  patches and encryption are done for you.
- **It was more power than anybody needed.** A superuser can read files on the database server and run programs there.
  Vault held its password, and so did whoever could read a migration's login.

A test with an ordinary owner showed what was in the way. The extension `vector` may be added by an administrator only.
And row-level security was forced on the owner too (`FORCE ROW LEVEL SECURITY`). That never had an effect while the
owner was a superuser. An ordinary owner would not have been able to load the articles, and on a filled database it
would have seen none: the indexer would embed nothing and report success.

## Decision

| Login | What it is | Used by |
| --- | --- | --- |
| `postgres` | the superuser; on RDS the master user, which is none | the very first start; in the cloud also an operator's command inside the pod (docs/kill-switch.md) |
| `app` | owns the database and the tables; may make the group roles | migrations, the indexer, operator commands on the PC |
| `zta_vault` | owns nothing, reads nothing; may make logins and put them into the group roles | Vault |
| `zta_app` and the other group roles | as before | requests, through one-hour logins |

- **The administrator does one thing once**: `postgres/roles.sql` makes `app` and `zta_vault`, adds the two extensions
  and hands the database to `app`. `postgres/first-start.sh` then loads the seed files as `app`.
- **In the cloud `app` has no password.** It acts only through the 15-minute logins that Vault makes for a migration. The
  superuser's password is known to the database's own pod only.
- **On the PC nobody knows the superuser's password either.** docker-compose.yml makes it up at the start (B-213). Inside
  the container no password is asked for: `docker compose exec postgres psql -U postgres -d zta`.
- **Row-level security no longer binds the owner** (`NO FORCE`). What keeps the companies apart is that no request runs as
  the owner. That is now checked twice: a migration stops if a group role owns a table, can become the owner or may bypass
  the rules (seed/022), and the API does not start with such a login (`check_runtime_logins`).
- **Vault cleans up as the login it drops** (`SET ROLE`), not with rights of its own.

## Why

- **Keeping `FORCE` with extra policies for the owner** does not work: the role rules are restrictive policies, which
  hold for the owner as well, so every one of them would need an exception.
- **`BYPASSRLS` for the owner** works in a container. Only a role that has it can give it away, and the RDS documentation
  does not list it among the master user's rights.
- **Vault logging in as `app`** needs one login less, but since Postgres 16 a role can't put others into itself, so
  Vault could not make the migration's login. And Vault would hold the owner's password.
- **Letting Vault's login inherit from the logins it makes** (`createrole_self_grant = 'inherit'`) is the easy way to let
  it clean up. A test caught it: through those logins it could read every table.

## Consequences

- **A data volume from before this change keeps its superuser and goes on working.** `python -m services.migrate` says so.
  The first superuser of a Postgres database can't be turned into an ordinary role, so the way over is a new volume:

  ```
  docker compose down -v        # deletes the local database: uploads, comments, conversations, the audit log
  docker compose up -d
  python -m services.migrate
  ```

- `zta_vault` can hand out every group role, `app` included. Its password is worth as much as the owner's was, minus
  everything a superuser can do outside the tables. In production Vault should change it at once to one that nobody knows
  (`vault write -f database/rotate-root/zta`).
- The owner may still drop the audit trigger or change a policy, as before. The keyed audit chain shows a changed row
  (ADR 0023).
- **What is left for a move to RDS**: run `postgres/roles.sql` as the master user, put the address into the chart, and
  switch on TLS in the connection strings, which RDS asks for by default since Postgres 15. Keycloak needs a database of
  its own there.
