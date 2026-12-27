#!/bin/sh
# Configures the dev Vault for the app (iteration 5, closes fault F10). Run by the vault-init service in
# docker-compose.yml after Vault and Postgres are up; safe to run again (every step overwrites).
#
#   database/creds/zta-runtime    a new Postgres login per request for creds, member of zta_app, 1 hour
#   database/creds/zta-migrate    a new Postgres login, member of the owner role "app", 15 minutes; only the
#                                 migrate identity (AppRole zta-migrate) may read it, never the API
#   database/creds/zta-kb-search  member of zta_kb_reader (SELECT kb_articles), 1 hour
#   database/creds/zta-tickets    member of zta_ticket_reader (SELECT tickets, comments)
#   database/creds/zta-ingest     member of zta_ingest (add and delete chunks only)
#   database/creds/zta-email      member of zta_approval_consumer (spend one approval, nothing else)
#   database/creds/zta-gateway    member of zta_gateway (read kill switches, append audit rows)
#   database/creds/zta-web        member of zta_web_search (count one web search, nothing else)
#   database/creds/zta-researcher member of zta_researcher (read kill switches, append audit rows)
#   database/creds/zta-tokens     member of zta_tokens (vouch for people, add approvals)
#   database/creds/zta-approval-page  member of zta_approval_page (passkeys, emails to sign, signatures)
#   secret/zta/smtp               SMTP host, port, username, password (key-value v2); host is as the API
#                                 sees it (localhost, the API runs on your machine, not in compose)
#   secret/zta/firecrawl          the Firecrawl API key (FIRECRAWL_API_KEY; empty: web research is not set up)
#   transit key zta-audit         keys the audit chain (AUDIT_KEY=vault); callers get HMACs, never the key
#   policy zta-api                its runtime login and the audit key's HMAC only (no owner login, no SMTP)
#   token  zta-api-dev-token      the API's Vault token (dev only: a fixed id so .env can name it)
#   AppRole zta-<name> for kb-search, tickets, email, ingest, sandbox, gateway, migrate, web, researcher, tokens and
#                                 approval-page: one Vault identity each, with a policy for its own paths only
#                                 (zta-sandbox: none at all). Role ids are zta-<name>. Secret ids: SECRET_ID_<NAME>
#                                 (KB_SEARCH, TICKETS, EMAIL, INGEST, SANDBOX, GATEWAY, MIGRATE, WEB, RESEARCHER,
#                                 TOKENS, APPROVAL_PAGE), each its own random value in the cloud; locally the fixed dev
#                                 value zta-<name>-dev-secret, so .env can name it. Not TOKENS and APPROVAL_PAGE:
#                                 their values are made up in .env (python -m services.env_file).
#
# Dev mode keeps everything in memory: after `docker compose restart vault` run
# `docker compose up vault-init` again (the API then gets new logins on its next lease).
set -eu
export VAULT_ADDR="${VAULT_ADDR:-http://vault:8200}"
# The cloud deployment (deploy/chart) passes its own values; locally the dev defaults below apply.
PG_HOST="${PG_HOST:-postgres}"
PG_VAULT_PASSWORD="${PG_VAULT_PASSWORD:-zta_vault}"
API_TOKEN_ID="${API_TOKEN_ID:-zta-api-dev-token}"

until vault status >/dev/null 2>&1; do sleep 1; done

# Who read which secret, on Vault's stdout. Vault writes tokens and secret values as keyed hashes, never as they are.
vault audit list 2>/dev/null | grep -q '^file/' || vault audit enable file file_path=stdout

vault secrets enable -path=database database 2>/dev/null || true
# Vault connects as zta_vault to create and drop logins: no superuser, owns nothing, reads nothing (postgres/roles.sql).
# In production rotate this password at once (vault write -f database/rotate-root/zta) so that only Vault knows it; dev
# mode would lose it on restart.
connect_as() {
  vault write database/config/zta \
    plugin_name=postgresql-database-plugin \
    connection_url="postgresql://{{username}}:{{password}}@${PG_HOST}:5432/zta?sslmode=disable" \
    allowed_roles='zta-runtime,zta-migrate,zta-kb-search,zta-tickets,zta-ingest,zta-email,zta-gateway,zta-web,zta-researcher,zta-tokens,zta-approval-page' \
    username="$1" password="$2" \
    password_authentication=scram-sha-256
}
if ! answer="$(connect_as zta_vault "$PG_VAULT_PASSWORD" 2>&1)"; then
  echo "$answer" >&2
  # Only docker-compose.yml sets this one: a data volume from before 2026-12-26 has no zta_vault, its superuser is "app".
  # Not when Postgres is still starting (B-160): a new volume lets "app" in too, a moment later, and then Vault could
  # make no login. Only when Postgres says that it does not know this login (28P01); else this container starts again.
  case "$answer" in *28P01*) ;; *) exit 1 ;; esac
  [ -n "${PG_OLD_SUPERUSER_PASSWORD:-}" ] || exit 1
  connect_as app "$PG_OLD_SUPERUSER_PASSWORD"
  echo "WARNING: this database still works with the superuser \"app\" (docs/adr/0033): make its data volume again"
fi

vault write database/roles/zta-runtime db_name=zta default_ttl=1h max_ttl=4h \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE zta_app;" \
  revocation_statements="SET LOCAL ROLE \"{{name}}\"; DROP OWNED BY \"{{name}}\"; RESET ROLE; DROP ROLE IF EXISTS \"{{name}}\";"

# A migration acts as "app" (SET ROLE), so what it makes belongs to "app". Anything it made without that goes to "app"
# before the login is dropped. Every clean-up runs as the login itself (SET LOCAL ROLE): zta_vault has none of its rights.
vault write database/roles/zta-migrate db_name=zta default_ttl=15m max_ttl=1h \
  creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE app;" \
  revocation_statements="SET LOCAL ROLE \"{{name}}\"; REASSIGN OWNED BY \"{{name}}\" TO app; DROP OWNED BY \"{{name}}\"; RESET ROLE; DROP ROLE IF EXISTS \"{{name}}\";"

# One login role per tool server. Same lifetime and clean-up as zta-runtime, different group.
for pair in zta-kb-search:zta_kb_reader zta-tickets:zta_ticket_reader zta-ingest:zta_ingest \
            zta-email:zta_approval_consumer zta-gateway:zta_gateway \
            zta-web:zta_web_search zta-researcher:zta_researcher zta-tokens:zta_tokens \
            zta-approval-page:zta_approval_page; do
  name="${pair%%:*}"; group="${pair##*:}"
  vault write "database/roles/$name" db_name=zta default_ttl=1h max_ttl=4h \
    creation_statements="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE $group;" \
    revocation_statements="SET LOCAL ROLE \"{{name}}\"; DROP OWNED BY \"{{name}}\"; RESET ROLE; DROP ROLE IF EXISTS \"{{name}}\";"
done

vault secrets enable -version=2 -path=secret kv 2>/dev/null || true
SMTP_PASSWORD="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
vault kv put secret/zta/smtp host="${SMTP_HOST_FOR_APP:-localhost}" port=1025 username=zta-assistant password="$SMTP_PASSWORD" >/dev/null
# From FIRECRAWL_API_KEY (.env, via docker-compose). In the cloud the web tool server fetches it itself.
vault kv put secret/zta/firecrawl api_key="${FIRECRAWL_API_KEY:-}" >/dev/null

# The audit chain's key (services/audit.py, AUDIT_KEY=vault). Callers send data and get an HMAC back; nobody can
# read or export the key, so the database owner alone cannot recompute the chain after editing a row.
vault secrets enable transit 2>/dev/null || true
vault read transit/keys/zta-audit >/dev/null 2>&1 || vault write -f transit/keys/zta-audit type=hmac key_size=32 >/dev/null

# The API: its runtime login and the audit HMAC. NOT database/creds/zta-migrate: the owner login belongs to the
# migrate identity only (python -m services.migrate), so a compromised API cannot switch off row-level security.
vault policy write zta-api - <<'POLICY'
path "database/creds/zta-runtime" { capabilities = ["read"] }
path "transit/hmac/zta-audit/sha2-256" { capabilities = ["update"] }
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
path "database/creds/zta-email" { capabilities = ["read"] }
POLICY
vault policy write zta-gateway - <<'POLICY'
path "database/creds/zta-gateway" { capabilities = ["read"] }
path "transit/hmac/zta-audit/sha2-256" { capabilities = ["update"] }
POLICY
vault policy write zta-migrate - <<'POLICY'
path "database/creds/zta-migrate" { capabilities = ["read"] }
POLICY
vault policy write zta-ingest - <<'POLICY'
path "database/creds/zta-ingest" { capabilities = ["read"] }
POLICY
# The web tool server: the only identity that may read the Firecrawl key.
vault policy write zta-web - <<'POLICY'
path "secret/data/zta/firecrawl" { capabilities = ["read"] }
path "database/creds/zta-web" { capabilities = ["read"] }
POLICY
vault policy write zta-researcher - <<'POLICY'
path "database/creds/zta-researcher" { capabilities = ["read"] }
path "transit/hmac/zta-audit/sha2-256" { capabilities = ["update"] }
POLICY
vault policy write zta-tokens - <<'POLICY'
path "database/creds/zta-tokens" { capabilities = ["read"] }
POLICY
vault policy write zta-approval-page - <<'POLICY'
path "database/creds/zta-approval-page" { capabilities = ["read"] }
POLICY
vault policy write zta-sandbox - <<'POLICY'
# The code sandbox (iteration 7) needs no secret. Its identity exists so a request from it can be told apart.
POLICY
for name in kb-search tickets email ingest sandbox gateway migrate web researcher tokens approval-page; do
  # SECRET_ID_KB_SEARCH, SECRET_ID_TICKETS, ...: one independent value per identity (none can be worked out
  # from another); the dev default is fixed so that .env can name it, but for the later ones (B-236): without a value
  # from .env those get one that nobody knows.
  var="SECRET_ID_$(echo "$name" | tr 'a-z-' 'A-Z_')"
  eval "secret_id=\${$var:-}"
  case "$name:$secret_id" in
    tokens: | approval-page:)
      echo "vault-init: VAULT_$var is empty in .env, so nobody can log in as zta-$name: run python -m services.env_file" >&2
      secret_id="$(cat /proc/sys/kernel/random/uuid)" ;;
    *:) secret_id="zta-$name-dev-secret" ;;
  esac
  vault write "auth/approle/role/zta-$name" token_policies="zta-$name" token_ttl=1h token_max_ttl=4h \
    secret_id_ttl=0 token_no_default_policy=true >/dev/null
  vault write "auth/approle/role/zta-$name/role-id" role_id="zta-$name" >/dev/null
  # Every older secret id of this role stops working: only the one below logs in.
  for accessor in $(vault list -format=json "auth/approle/role/zta-$name/secret-id" 2>/dev/null | tr -d '[]", ' ); do
    vault write "auth/approle/role/zta-$name/secret-id-accessor/destroy" secret_id_accessor="$accessor" >/dev/null 2>&1 || true
  done
  vault write "auth/approle/role/zta-$name/custom-secret-id" secret_id="$secret_id" >/dev/null
done

# Keep a token that is already right: revoking it also drops every database login it has handed out, and a running API
# would go on using one of those (B-69).
policies="$(vault token lookup -format=json "$API_TOKEN_ID" 2>/dev/null | tr -d ' \n' | sed -n 's/.*"policies":\[\([^]]*\)\].*/\1/p')"
if [ "$policies" = '"default","zta-api"' ]; then
  vault token renew "$API_TOKEN_ID" >/dev/null
else
  vault token revoke "$API_TOKEN_ID" >/dev/null 2>&1 || true
  vault token create -id="$API_TOKEN_ID" -policy=zta-api -period=24h -orphan >/dev/null
fi
echo "vault-init: done (database roles zta-runtime, zta-migrate, zta-kb-search, zta-tickets, zta-ingest, zta-email, zta-gateway, zta-web, zta-researcher, zta-tokens, zta-approval-page; secret/zta/smtp, secret/zta/firecrawl; transit key zta-audit; token $( [ "$API_TOKEN_ID" = zta-api-dev-token ] && echo zta-api-dev-token || echo '(from the secret)'); AppRoles zta-kb-search, zta-tickets, zta-email, zta-ingest, zta-sandbox, zta-gateway, zta-migrate, zta-web, zta-researcher, zta-tokens, zta-approval-page)"
