-- The two logins that need the platform's administrator, once, before anything else (ADR 0033, B-145).
--
-- The administrator is the superuser "postgres" of the container's first start (first-start.sh), or on Amazon RDS the
-- master user, which is no superuser: it may make roles and databases and add extensions, and more is not needed here.
-- After this file nothing uses the administrator again.
--
--   app        owns the database and its tables: migrations (python -m services.migrate), the indexer. May make the
--              group roles of seed/*.sql (CREATEROLE), which since Postgres 16 reaches only roles it made itself.
--              Row-level security does not hold for the owner, so no login that serves requests may become "app"
--              (seed/022, services/db.py: check_runtime_logins).
--   zta_vault  Vault's own login: makes and drops the short-lived logins (vault/init.sh). Owns nothing and may read
--              nothing itself. It can hand out every group role, "app" included, so its password is as good as the
--              owner's: Vault can change it to one that nobody knows (vault write -f database/rotate-root/zta).
--
-- Run it in the database "zta":
--   OWNER_PASSWORD=... VAULT_DB_PASSWORD=... psql "host=... dbname=zta user=<administrator>" -f postgres/roles.sql
-- Without OWNER_PASSWORD "app" cannot log in at all; it only acts through the 15-minute logins that Vault makes.

\set ON_ERROR_STOP on
\set owner_password ''
\getenv owner_password OWNER_PASSWORD
\getenv vault_password VAULT_DB_PASSWORD

BEGIN;
CREATE ROLE app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOREPLICATION CREATEROLE;
SELECT :'owner_password' <> '' AS owner_may_log_in \gset
\if :owner_may_log_in
    ALTER ROLE app LOGIN PASSWORD :'owner_password';
\endif

CREATE ROLE zta_vault LOGIN PASSWORD :'vault_password' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOREPLICATION CREATEROLE;
-- Vault cleans up as the login it drops (SET ROLE, vault/init.sh). Never 'inherit' here: through the logins it makes it
-- would have the rights of every group role, and of the owner while a migration's login lives.
ALTER ROLE zta_vault SET createrole_self_grant = 'set';
GRANT app TO zta_vault WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;

-- An administrator who is no superuser has to be a member of "app" to hand the database over to it.
GRANT app TO CURRENT_USER WITH INHERIT TRUE, SET TRUE;
ALTER DATABASE zta OWNER TO app;

-- "vector" is not a trusted extension: the owner cannot add it. 003 and 020 find both already there.
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
COMMIT;
