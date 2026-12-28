"""Where the app's credentials come from (iteration 5, closes F10 when Vault is on).

Without Vault (VAULT_ADDR empty): the static settings from .env, as before. DATABASE_URL (the owner
"app", migrations and the indexer), APP_DATABASE_URL (the runtime role zta_app, a fixed password) and
SMTP_HOST/SMTP_PORT. That is fault F10: one shared password per role, valid forever, in a file.

With Vault (VAULT_ADDR set; `docker compose up -d` starts a dev Vault and vault-init configures it, see
vault/init.sh; on AWS the chart does both, docs/adr/0045):
- Runtime queries use DYNAMIC Postgres credentials from Vault's database secrets engine
  (database/creds/zta-runtime): a new login role per API process, a member of zta_app (so the same grants
  and row-level security apply), valid for one hour (VALID UNTIL), dropped by Vault when its lease ends.
  The static zta_app password is not used, and zta_app itself cannot log in (NOLOGIN) once Vault is set up.
- Migrations and the indexer use dynamic credentials too (database/creds/zta-migrate, 15 minutes), a
  member of the owner role "app"; services/db.py runs SET ROLE app so that what they create stays owned
  by "app", not by a login that will be dropped. Only the migrate identity (used by
  `python -m services.migrate`, a Kubernetes Job in the cloud) may read that path: the API's own Vault
  token cannot, so a compromised API cannot become the database owner and switch off row-level security
  or the audit trigger.
- SMTP host, port, username and password come from Vault's key-value store (secret/zta/smtp).
- The API holds a Vault token with the zta-api policy only (its runtime login and the audit key, nothing else).

Leases are cached per process and replaced when a third of their time is left; new database connections
pick up the new login, and pooled connections are retired before their login expires. Vault drops a login when the
Vault token that asked for it runs out, so each one is asked for with a new token (B-199).

One Vault identity per tool server (the plan's "Vault database roles per tool"), each with a policy of its own:

    identity       what its Vault policy may read
    api            database/creds/zta-runtime, the audit key (HMAC only)
    gateway        database/creds/zta-gateway (member of zta_gateway: read kill switches, append audit rows), the audit
                   key
    migrate        database/creds/zta-migrate (member of the owner "app")
    kb-search      database/creds/zta-kb-search (member of zta_kb_reader)
    tickets        database/creds/zta-tickets (member of zta_ticket_reader)
    email          secret/data/zta/smtp, database/creds/zta-email (member of zta_approval_consumer: spend an approval,
                   nothing else)
    ingest         database/creds/zta-ingest (member of zta_ingest)
    sandbox        nothing (the code runner needs no secret; iteration 7)
    web            secret/data/zta/firecrawl, database/creds/zta-web (member of zta_web_search: count one search,
                   nothing else)
    researcher     database/creds/zta-researcher (member of zta_researcher: read kill switches, append audit rows), the
                   audit key
    tokens         database/creds/zta-tokens (member of zta_tokens: read accounts, sign-ins and kill switches, add
                   approvals, make the signed notes)
    approval-page  database/creds/zta-approval-page (member of zta_approval_page: passkeys, the emails that wait for a
                   signature and the signatures)

Every database login here but the API's, the token service's, the approval page's (which signs people in itself), the
email server's and the migration's works only for the person in the token service's signed note, which comes with the
request (seed/020, 023, 025, 026).

How an identity logs in, which gives a Vault token for that identity only (one hour; then it logs in again):

- On AWS with the token that Kubernetes makes for its pod (VAULT_POD_TOKEN_FILE): ten minutes long, for Vault only, and
  Vault asks Kubernetes whose it is. There is no secret to keep, copy or lose (docs/adr/0045).
- On the PC with fixed values from vault/init.sh, all in one .env that every local process reads anyway: the API with
  VAULT_TOKEN, the others with their AppRole's secret id (VAULT_SECRET_ID_<IDENTITY>). The dev Vault's root token and
  the password of "zta_vault", with which Vault itself logs in to make logins (no superuser, owns nothing:
  postgres/roles.sql), are fixed there too: a dev Vault keeps everything in memory and would lose a changed one. On AWS
  the root token is revoked at the first start and Vault changes that password, so nobody else knows it.

A kb-search login cannot read a ticket (Postgres says permission denied) and its Vault token cannot read the SMTP secret
(403).
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path

import httpx
import logfire
from psycopg.conninfo import make_conninfo

from services import config
from services.log_privacy import key_file


class SecretsUnavailable(RuntimeError):
    """Vault could not be reached or refused: nothing falls back to a static password."""


def vault_enabled() -> bool:
    return bool(config.VAULT_ADDR)


@dataclass
class _Lease:
    value: dict
    lease_id: str
    ttl: float
    fetched: float

    def fresh(self) -> bool:
        return time.monotonic() < self.fetched + self.ttl * 2 / 3


_leases: dict[tuple[str, str], _Lease] = {}
_tokens: dict[str, _Lease] = {}
_lock = threading.Lock()

# login -> the database secrets role it reads (None: no database login). "runtime" is the process's own login:
# the API's (zta-runtime) or, in a process of its own, the gateway's, the researcher's, the token service's or the
# approval page's (VAULT_IDENTITY).
DB_ROLES = {"api": None, "kb-search": "zta-kb-search", "tickets": "zta-tickets", "email": "zta-email",
            "ingest": "zta-ingest", "sandbox": None, "gateway": "zta-gateway", "migrate": "zta-migrate",
            "web": "zta-web", "researcher": "zta-researcher", "tokens": "zta-tokens",
            "approval-page": "zta-approval-page"}
IDENTITIES = tuple(DB_ROLES)
# The logins that have a password of their own without Vault. The others are then the runtime login (fault F10). For the
# second kind nobody chooses one: made_password() makes it up, and services/db.py gives it to the role.
STATIC_URLS = {"ingest": "INGEST_DATABASE_URL"}
MADE_UP = {"tokens": "zta_tokens", "approval-page": "zta_approval_page"}


def _secret_id(identity: str) -> str:
    return config.env(f"VAULT_SECRET_ID_{identity.upper().replace('-', '_')}")


def _proof(identity: str) -> tuple[str, dict]:
    """What one identity shows Vault to log in: (login method, body)."""
    if config.VAULT_POD_TOKEN_FILE:
        try:   # read again at every login: Kubernetes puts a new token there every few minutes
            pod_token = Path(config.VAULT_POD_TOKEN_FILE).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SecretsUnavailable(f"No pod token for Vault ({type(exc).__name__})") from exc
        return "kubernetes", {"role": f"zta-{identity}", "jwt": pod_token}
    secret_id = _secret_id(identity)
    if not secret_id:
        raise SecretsUnavailable(f"No AppRole secret id for {identity} (VAULT_SECRET_ID_"
                                 f"{identity.upper().replace('-', '_')} in .env)")
    return "approle", {"role_id": f"zta-{identity}", "secret_id": secret_id}


def _login(identity: str) -> _Lease:
    """A new Vault token for one identity."""
    if identity not in IDENTITIES:
        raise SecretsUnavailable(f"Unknown Vault identity {identity!r}")
    method, proof = _proof(identity)
    asked = time.monotonic()
    try:
        r = httpx.post(f"{config.VAULT_ADDR.rstrip('/')}/v1/auth/{method}/login", json=proof, timeout=5,
                       trust_env=False)
    except httpx.HTTPError as exc:
        raise SecretsUnavailable(f"Vault is unreachable at {config.VAULT_ADDR} ({type(exc).__name__})") from exc
    if r.status_code != 200:
        raise SecretsUnavailable(f"Vault refused the {identity} login: HTTP {r.status_code}")
    auth = r.json()["auth"]
    lease = _Lease({"token": auth["client_token"]}, "", float(auth.get("lease_duration") or 3600), asked)
    with _lock:
        _tokens[identity] = lease
    logfire.info("vault: {identity} logged in ({method}), token for {ttl} s", identity=identity, method=method,
                 ttl=lease.ttl, policies=auth.get("policies"))
    return lease


def _fixed_token(identity: str) -> bool:
    return identity == "api" and not config.VAULT_POD_TOKEN_FILE


def _token(identity: str) -> str:
    """The Vault token of one identity: on the PC the API's fixed one, else that of its last login while it is fresh."""
    if _fixed_token(identity):
        return config.VAULT_TOKEN
    with _lock:
        cached = _tokens.get(identity)
    return (cached if cached is not None and cached.fresh() else _login(identity)).value["token"]


def _vault_get(path: str, identity: str = "api") -> dict:
    token = _token(identity)
    try:
        r = httpx.get(f"{config.VAULT_ADDR.rstrip('/')}/v1/{path}", headers={"X-Vault-Token": token},
                      timeout=5, trust_env=False)
    except httpx.HTTPError as exc:
        raise SecretsUnavailable(f"Vault is unreachable at {config.VAULT_ADDR} ({type(exc).__name__})") from exc
    if r.status_code != 200:
        raise SecretsUnavailable(f"Vault refused {path} for {identity}: HTTP {r.status_code}")
    return r.json()


def _lease(path: str, identity: str = "api") -> dict:
    with _lock:
        lease = _leases.get((identity, path))
    if lease is None or not lease.fresh():
        # Vault drops this login when the token that asks for it runs out, whatever it says about the login itself. So
        # ask with a new token, and count on no more time than that one has.
        longest = None if _fixed_token(identity) else _login(identity).ttl
        body = _vault_get(path, identity)
        ttl = float(body.get("lease_duration") or 300)
        ttl = ttl if longest is None else min(ttl, longest)
        lease = _Lease(body["data"], body.get("lease_id", ""), ttl, time.monotonic())
        with _lock:
            _leases[(identity, path)] = lease
        logfire.info("vault: new lease for {path} ({identity}), {ttl} s", path=path, identity=identity, ttl=ttl,
                     username=lease.value.get("username"))
    return lease.value


def _with_login(url: str, creds: dict) -> str:
    return make_conninfo(url, user=creds["username"], password=creds["password"])


def made_password(role: str) -> str:
    """The password of a role in MADE_UP: random, made at its first use and kept on this machine only (.keys/)."""
    return key_file(config.REPO_ROOT / ".keys" / f"{role}.key").hex()


def database_url(login: str) -> str:
    """The connection string of one database login: "runtime" (the API), "kb-search", "tickets", "ingest", "tokens",
    "approval-page". Without Vault the tool servers share the runtime role (F10 mode); the last three use their own
    roles."""
    if login == "runtime":
        return app_database_url()
    if login not in DB_ROLES or DB_ROLES[login] is None:
        raise SecretsUnavailable(f"{login} has no database login")
    if not vault_enabled():
        if role := MADE_UP.get(login):
            return _with_login(config.APP_DATABASE_URL, {"username": role, "password": made_password(role)})
        return getattr(config, STATIC_URLS.get(login, "APP_DATABASE_URL"))
    return _with_login(config.APP_DATABASE_URL, _lease(f"database/creds/{DB_ROLES[login]}", login))


def app_database_url() -> str:
    """The runtime role's connection string (every request's queries): the API's login, or in a process of its own
    the gateway's, the researcher's, the token service's or the approval page's."""
    if not vault_enabled():
        return config.APP_DATABASE_URL
    if config.VAULT_IDENTITY != "api":
        return _with_login(config.APP_DATABASE_URL,
                           _lease(f"database/creds/{DB_ROLES[config.VAULT_IDENTITY]}", config.VAULT_IDENTITY))
    return _with_login(config.APP_DATABASE_URL, _lease(f"database/creds/{config.VAULT_DB_RUNTIME_ROLE}"))


def admin_database_url() -> str:
    """The owner's connection string, for migrations, the indexer and local operator tools only. With Vault it
    needs the migrate identity (VAULT_SECRET_ID_MIGRATE): the API's token is refused (403)."""
    if not vault_enabled():
        return config.DATABASE_URL
    return _with_login(config.DATABASE_URL, _lease(f"database/creds/{config.VAULT_DB_MIGRATE_ROLE}", "migrate"))


def runtime_identity() -> str:
    """The Vault identity of this process's own work (its runtime login and the audit key)."""
    return config.VAULT_IDENTITY


def transit_hmac(key: str, messages: list[bytes]) -> list[str]:
    """HMAC-SHA256 of each message with Vault's transit key `key`, in one call. The key never leaves Vault."""
    import base64

    path = f"transit/hmac/{key}/sha2-256"
    token = _token(runtime_identity())
    try:
        r = httpx.post(f"{config.VAULT_ADDR.rstrip('/')}/v1/{path}", headers={"X-Vault-Token": token},
                       json={"batch_input": [{"input": base64.b64encode(m).decode()} for m in messages]},
                       timeout=10, trust_env=False)
    except httpx.HTTPError as exc:
        raise SecretsUnavailable(f"Vault is unreachable at {config.VAULT_ADDR} ({type(exc).__name__})") from exc
    if r.status_code != 200:
        raise SecretsUnavailable(f"Vault refused {path} for {runtime_identity()}: HTTP {r.status_code}")
    results = r.json()["data"]["batch_results"]
    if len(results) != len(messages) or any("error" in x and x["error"] for x in results):
        raise SecretsUnavailable(f"Vault could not compute every HMAC with {key}")
    return [x["hmac"] for x in results]


def assume_owner_role(conn) -> None:
    """With Vault, migrations log in as a short-lived member of "app": act as "app" so that what they create
    is owned by it, not by a login Vault will drop."""
    if vault_enabled():
        conn.execute(f'SET ROLE "{config.DB_OWNER_ROLE}"')


def connection_lifetime_seconds() -> float:
    """How long a pooled connection may live: well inside a dynamic login's lifetime (one hour)."""
    if not vault_enabled():
        return 3600.0
    with _lock:
        ttls = [lease.ttl for (_, path), lease in _leases.items() if path.startswith("database/creds/")]
    return max(60.0, (min(ttls) if ttls else 3600.0) / 3)


@dataclass(frozen=True)
class Smtp:
    host: str
    port: int
    username: str | None = None
    password: str | None = None


def smtp() -> Smtp:
    """The SMTP settings, read with the email server's own Vault identity (the API's token cannot read them)."""
    if not vault_enabled():
        return Smtp(config.SMTP_HOST, config.SMTP_PORT)
    data = _vault_get(config.VAULT_SMTP_PATH, "email")["data"]
    data = data.get("data", data)  # kv version 2 wraps the secret once more
    return Smtp(str(data["host"]), int(data["port"]), data.get("username") or None, data.get("password") or None)


def firecrawl_key() -> str:
    """The Firecrawl API key, for the web tool server only: from Vault with that server's own identity, else (nothing
    stored there, or no Vault) FIRECRAWL_API_KEY. "" when there is none: web research is then not set up."""
    if vault_enabled():
        data = _vault_get(config.VAULT_FIRECRAWL_PATH, "web")["data"]
        if key := str(data.get("data", data).get("api_key") or ""):
            return key
    return config.FIRECRAWL_API_KEY


def status() -> dict:
    """For GET /health: where credentials come from, without any of them."""
    if not vault_enabled():
        return {"source": "env (static, fault F10)"}
    try:
        _vault_get("sys/health")
        return {"source": "vault", "vault": "ok"}
    except SecretsUnavailable as exc:
        return {"source": "vault", "vault": str(exc)}


def forget_login(username: str) -> None:
    """Drops the cached lease of one database login, so that the next connection asks Vault for a new one."""
    with _lock:
        for key in [k for k, lease in _leases.items() if lease.value.get("username") == username]:
            del _leases[key]


def forget() -> None:
    """Drops cached leases (tests, and after Vault restarts)."""
    with _lock:
        _leases.clear()
        _tokens.clear()
