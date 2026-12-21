#!/bin/sh
# Configures the dev Vault for the app (iteration 5, closes fault F10). Run by the vault-init service in
# docker-compose.yml after Vault and Postgres are up; safe to run again (every step overwrites).
#
#   database/creds/zta-runtime    a new Postgres login per request for creds, member of zta_app, 1 hour
#   database/creds/zta-migrate    a new Postgres login, member of the owner role "app", 15 minutes
#   database/creds/zta-kb-search  member of zta_kb_reader (SELECT kb_articles), 1 hour
#   database/creds/zta-tickets    member of zta_ticket_reader (SELECT tickets, comments)
#   database/creds/zta-ingest     member of zta_ingest (add and delete chunks only)
#   secret/zta/smtp               SMTP host, port, username, password (key-value v2); host is as the API
#                                 sees it (localhost, the API runs on your machine, not in compose)
#   policy zta-api                runtime and migrate logins only (no longer the SMTP secret)
#   token  zta-api-dev-token      the API's Vault token (dev only: a fixed id so .env can name it)
#   AppRole zta-kb-search, zta-tickets, zta-email, zta-ingest, zta-sandbox: one Vault identity per tool server,
#                                 each with a policy for its own path only (zta-sandbox: none at all). Dev fixes
#                                 role ids (zta-<name>) and secret ids (zta-<name>-dev-secret) so .env can name them.
#
# Dev mode keeps everything in memory: after `docker compose restart vault` run
# `docker compose up vault-init` again (the API then gets new logins on its next lease).
set -eu
export VAULT_ADDR="${VAULT_ADDR:-http://vault:8200}"
# The cloud deployment (deploy/chart) passes its own values; locally the dev defaults below apply.
PG_HOST="${PG_HOST:-postgres}"
PG_SUPERUSER_PASSWORD="${PG_SUPERUSER_PASSWORD:-app}"
API_TOKEN_ID="${API_TOKEN_ID:-zta-api-dev-token}"
SECRET_ID_SUFFIX="${SECRET_ID_SUFFIX:-dev-secret}"

until vault status >/dev/null 2>&1; do sleep 1; done

vault secrets enable -path=database database 2>/dev/null || true
# Vault connects as the superuser to create and drop logins. In production rotate this password at once
# (vault write -f database/rotate-root/zta) so that only Vault knows it; dev mode would lose it on restart.
vault write database/config/zta \
  plugin_name=postgresql-database-plugin \
  connection_url="postgresql://{{username}}:{{password}}@${PG_HOST}:5432/zta?sslmode=disable" \
  allowed_roles='zta-runtime,zta-migrate,zta-kb-search,zta-tickets,zta-ingest' \
  username=app password="$PG_SUPERUSER_PASSWORD" \
  password_authentication=scram-sha-256

vault write database/roles/zta-runtime db_name=zta default_ttl=1h max_ttl=4h \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE zta_app;" \
  revocation_statements="REASSIGN OWNED BY \"{{name}}\" TO app; DROP OWNED BY \"{{name}}\"; DROP ROLE IF EXISTS \"{{name}}\";"

vault write database/roles/zta-migrate db_name=zta default_ttl=15m max_ttl=1h \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE app;" \
  revocation_statements="REASSIGN OWNED BY \"{{name}}\" TO app; DROP OWNED BY \"{{name}}\"; DROP ROLE IF EXISTS \"{{name}}\";"

# One login role per tool server. Same lifetime and clean-up as zta-runtime, different group.
for pair in zta-kb-search:zta_kb_reader zta-tickets:zta_ticket_reader zta-ingest:zta_ingest; do
  name="${pair%%:*}"; group="${pair##*:}"
  vault write "database/roles/$name" db_name=zta default_ttl=1h max_ttl=4h \
    creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE $group;" \
    revocation_statements="REASSIGN OWNED BY \"{{name}}\" TO app; DROP OWNED BY \"{{name}}\"; DROP ROLE IF EXISTS \"{{name}}\";"
done

vault secrets enable -version=2 -path=secret kv 2>/dev/null || true
SMTP_PASSWORD="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
vault kv put secret/zta/smtp host="${SMTP_HOST_FOR_APP:-localhost}" port=1025 username=zta-assistant password="$SMTP_PASSWORD" >/dev/null

vault policy write zta-api - <<'POLICY'
path "database/creds/zta-runtime" { capabilities = ["read"] }
path "database/creds/zta-migrate" { capabilities = ["read"] }
POLICY

# One identity per tool server: AppRole login, a policy that reads its own path and nothing else.
vault auth enable approle 2>/dev/null || true
vault policy write zta-kb-search - <<'POLICY'
path "database/creds/zta-kb-search" { capabilities = ["read"] }
POLICY
vault policy write zta-tickets - <<'POLICY'
path "database/creds/zta-tickets" { capabilities = ["read"] }
POLICY
vault policy write zta-email - <<'POLICY'
path "secret/data/zta/smtp" { capabilities = ["read"] }
POLICY
vault policy write zta-ingest - <<'POLICY'
path "database/creds/zta-ingest" { capabilities = ["read"] }
POLICY
vault policy write zta-sandbox - <<'POLICY'
# The code sandbox (iteration 7) needs no secret. Its identity exists so a request from it can be told apart.
POLICY
for name in kb-search tickets email ingest sandbox; do
  vault write "auth/approle/role/zta-$name" token_policies="zta-$name" token_ttl=1h token_max_ttl=4h \
    secret_id_ttl=0 token_no_default_policy=true >/dev/null
  vault write "auth/approle/role/zta-$name/role-id" role_id="zta-$name" >/dev/null
  vault write "auth/approle/role/zta-$name/secret-id/destroy" secret_id="zta-$name-$SECRET_ID_SUFFIX" >/dev/null 2>&1 || true
  vault write "auth/approle/role/zta-$name/custom-secret-id" secret_id="zta-$name-$SECRET_ID_SUFFIX" >/dev/null
done

vault token revoke "$API_TOKEN_ID" >/dev/null 2>&1 || true
vault token create -id="$API_TOKEN_ID" -policy=zta-api -period=24h -orphan >/dev/null
echo "vault-init: done (database roles zta-runtime, zta-migrate, zta-kb-search, zta-tickets, zta-ingest; secret/zta/smtp; token zta-api-dev-token; AppRoles zta-kb-search, zta-tickets, zta-email, zta-ingest, zta-sandbox)"
