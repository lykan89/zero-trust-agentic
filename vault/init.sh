#!/bin/sh
# Configures Vault for the app (iteration 5, closes fault F10). Run after Vault and Postgres are up by the vault-init
# service in docker-compose.yml and, on AWS, by the job of that name (deploy/chart/templates/vault.yaml); safe to run
# again (every step overwrites).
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
#   policy zta-<name> for kb-search, tickets, email, ingest, sandbox, gateway, migrate, web, researcher, tokens and
#                                 approval-page: one Vault identity each, for its own paths only (zta-sandbox: none at all)
#
# How a program logs in as one of these:
#   on the PC   the API with the token zta-api-dev-token, the others with the AppRole zta-<name> and the secret id
#               zta-<name>-dev-secret: fixed values, so that .env can name them. Those of tokens and approval-page are
#               made up in .env (python -m services.env_file). Dev mode keeps everything in memory: after
#               `docker compose restart vault` run `docker compose up vault-init` again (the API then gets new logins on
#               its next lease).
#   on AWS      with the token that Kubernetes gives its pod (POD_NAMESPACE is set; docs/adr/0045). No fixed value at all.
set -eu
export VAULT_ADDR="${VAULT_ADDR:-http://vault:8200}"
# The cloud deployment (deploy/chart) passes its own values; locally the dev defaults below apply.
PG_HOST="${PG_HOST:-postgres}"
PG_VAULT_PASSWORD="${PG_VAULT_PASSWORD:-zta_vault}"
API_TOKEN_ID=zta-api-dev-token

# Lets the pods of one service account, and nobody else, log in as zta-<identity>. "audience": a token that Kubernetes
# made for somebody else does not count. No default policy: the identity's own paths are all it gets.
pod_role() {   # identity, service account, lifetime of its Vault token
  vault write "auth/kubernetes/role/zta-$1" bound_service_account_names="$2" \
    bound_service_account_namespaces="$POD_NAMESPACE" audience=vault token_policies="zta-$1" \
    token_ttl="$3" token_max_ttl=4h token_no_default_policy=true >/dev/null
}

# This job's own login. Who may write policies may do anything, so this is an administrator, but one that exists only
# while the job's pod does, and Vault's log names it.
own_login() {
  vault policy write zta-vault-init - <<'POLICY'
path "sys/audit" { capabilities = ["read", "sudo"] }
path "sys/audit/file" { capabilities = ["create", "update", "sudo"] }
path "sys/mounts/+" { capabilities = ["create", "update"] }
path "sys/policies/acl/zta-*" { capabilities = ["create", "update"] }
path "auth/kubernetes/role/zta-*" { capabilities = ["create", "update"] }
path "auth/token/revoke-self" { capabilities = ["update"] }
path "database/config/zta" { capabilities = ["create", "read", "update"] }
path "database/rotate-root/zta" { capabilities = ["create", "update"] }
path "database/roles/zta-*" { capabilities = ["create", "update"] }
path "secret/data/zta/*" { capabilities = ["create", "update"] }
path "transit/keys/zta-audit" { capabilities = ["create", "read", "update"] }
POLICY
  pod_role vault-init zta-vault-init 15m
}

if [ -n "${POD_NAMESPACE:-}" ]; then
  # Not `vault operator init -status`: that also says "not set up" about a Vault that it cannot reach.
  until state="$(vault status -format=json 2>/dev/null)"; [ -n "$state" ]; do sleep 1; done
  if echo "$state" | grep -q '"initialized": false'; then
    # The only moment with a root token, and it stays in this process: just enough to let this job log in as itself.
    # The recovery key is not kept either: all it could do is make a new root token, and everything in this Vault can be
    # made again (infra/README.md, "Vault does not come up").
    VAULT_TOKEN="$(vault operator init -recovery-shares=1 -recovery-threshold=1 -format=json \
      | sed -n 's/^ *"root_token": "\(.*\)".*/\1/p')"
    [ -n "$VAULT_TOKEN" ] || { echo "vault-init: Vault gave no root token" >&2; exit 1; }
    export VAULT_TOKEN
    until vault token lookup >/dev/null 2>&1; do sleep 1; done
    vault audit enable file file_path=stdout
    vault auth enable kubernetes
    vault write auth/kubernetes/config \
      kubernetes_host="https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT}" >/dev/null
    own_login
    vault token revoke -self >/dev/null
    unset VAULT_TOKEN
  fi
  until vault status >/dev/null 2>&1; do sleep 1; done
  VAULT_TOKEN="$(vault write -field=token auth/kubernetes/login role=zta-vault-init jwt=@"$VAULT_POD_TOKEN_FILE")"
  export VAULT_TOKEN
  own_login   # a newer version of this script may need more
fi

until vault status >/dev/null 2>&1; do sleep 1; done

# Who read which secret, on Vault's stdout. Vault writes tokens and secret values as keyed hashes, never as they are.
vault audit list 2>/dev/null | grep -q '^file/' || vault audit enable file file_path=stdout

vault secrets enable -path=database database 2>/dev/null || true
# Vault connects as zta_vault to create and drop logins: no superuser, owns nothing, reads nothing (postgres/roles.sql).
connect_as() {   # login, password ("" keeps the one that Vault has)
  vault write database/config/zta \
    plugin_name=postgresql-database-plugin \
    connection_url="postgresql://{{username}}:{{password}}@${PG_HOST}:5432/zta?sslmode=disable" \
    allowed_roles='zta-runtime,zta-migrate,zta-kb-search,zta-tickets,zta-ingest,zta-email,zta-gateway,zta-web,zta-researcher,zta-tokens,zta-approval-page' \
    username="$1" ${2:+password="$2"} \
    password_authentication=scram-sha-256
}
password="$PG_VAULT_PASSWORD"
if [ -n "${POD_NAMESPACE:-}" ] && vault read database/config/zta >/dev/null 2>&1; then password=""; fi
if ! answer="$(connect_as zta_vault "$password" 2>&1)"; then
  echo "$answer" >&2
  # Not when Postgres is still starting (B-160): only when it says that it does not know this login (28P01). Else this
  # container starts again.
  case "$answer" in *28P01*) ;; *) exit 1 ;; esac
  if [ -z "$password" ]; then   # on AWS: a new database next to a Vault that is older
    connect_as zta_vault "$PG_VAULT_PASSWORD"
  else
    # Only docker-compose.yml sets this one: a data volume from before 2026-12-26 has no zta_vault, its superuser is
    # "app". On a new volume that is still starting "app" gets in too, a moment later, and Vault could make no login.
    [ -n "${PG_OLD_SUPERUSER_PASSWORD:-}" ] || exit 1
    connect_as app "$PG_OLD_SUPERUSER_PASSWORD"
    echo "WARNING: this database still works with the superuser \"app\" (docs/adr/0033): make its data volume again"
  fi
fi
# From here on only Vault knows this password; the one in Kubernetes and in Terraform's state opens nothing any more. Not
# on the PC: a dev Vault would lose it at the next restart.
[ -z "${POD_NAMESPACE:-}" ] || vault write -f database/rotate-root/zta >/dev/null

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

# One identity per tool server: a policy that reads its own path and nothing else.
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

# --- On AWS: which pod is which identity. The API also runs the upload pipeline, so its pod is "ingest" too.
if [ -n "${POD_NAMESPACE:-}" ]; then
  for pair in api:zta-api ingest:zta-api gateway:zta-gateway kb-search:zta-mcp-kb-search tickets:zta-mcp-tickets \
              email:zta-mcp-email sandbox:zta-mcp-code-runner web:zta-mcp-web researcher:zta-researcher \
              tokens:zta-token-service approval-page:zta-approval-page migrate:zta-migrate; do
    pod_role "${pair%%:*}" "${pair##*:}" 1h
  done
  vault token revoke -self >/dev/null
  echo "vault-init: done (every pod logs in as itself; only Vault knows its database password)"
  exit 0
fi

# --- On the PC: fixed values, so that .env can name them, but for the two that .env makes up.
vault auth enable approle 2>/dev/null || true
for name in kb-search tickets email ingest sandbox gateway migrate web researcher tokens approval-page; do
  secret_id="zta-$name-dev-secret"
  case "$name" in tokens | approval-page)   # made up in .env (B-236); without a value there, one that nobody knows
    var="SECRET_ID_$(echo "$name" | tr 'a-z-' 'A-Z_')"
    eval "secret_id=\${$var:-}"
    if [ -z "$secret_id" ]; then
      echo "vault-init: VAULT_$var is empty in .env, so nobody can log in as zta-$name: run python -m services.env_file" >&2
      secret_id="$(cat /proc/sys/kernel/random/uuid)"
    fi ;;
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
echo "vault-init: done (database roles zta-runtime, zta-migrate, zta-kb-search, zta-tickets, zta-ingest, zta-email, zta-gateway, zta-web, zta-researcher, zta-tokens, zta-approval-page; secret/zta/smtp, secret/zta/firecrawl; transit key zta-audit; token zta-api-dev-token; AppRoles zta-kb-search, zta-tickets, zta-email, zta-ingest, zta-sandbox, zta-gateway, zta-migrate, zta-web, zta-researcher, zta-tokens, zta-approval-page)"
