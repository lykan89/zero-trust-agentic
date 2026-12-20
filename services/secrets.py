"""Where the app's credentials come from (iteration 5, closes F10 when Vault is on).

Without Vault (VAULT_ADDR empty): the static settings from .env, as before. DATABASE_URL (the superuser
"app", migrations and the indexer), APP_DATABASE_URL (the runtime role zta_app, a fixed password) and
SMTP_HOST/SMTP_PORT. That is fault F10: one shared password per role, valid forever, in a file.

With Vault (VAULT_ADDR and VAULT_TOKEN set; `docker compose up -d` starts a dev Vault and vault-init
configures it, see vault/init.sh):
- Runtime queries use DYNAMIC Postgres credentials from Vault's database secrets engine
  (database/creds/zta-runtime): a new login role per API process, a member of zta_app (so the same grants
  and row-level security apply), valid for one hour (VALID UNTIL), dropped by Vault when its lease ends.
  The static zta_app password is not used, and zta_app itself cannot log in (NOLOGIN) once Vault is set up.
- Migrations and the indexer use dynamic credentials too (database/creds/zta-migrate, 15 minutes), a
  member of the owner role "app"; services/db.py runs SET ROLE app so that what they create stays owned
  by "app", not by a login that will be dropped.
- SMTP host, port, username and password come from Vault's key-value store (secret/zta/smtp).
- The API holds a Vault token with the zta-api policy only (read those three paths, nothing else).

Leases are cached per process and replaced when a third of their time is left; new database connections
pick up the new login, and pooled connections are retired before their login expires.

Still static in dev on purpose, and written down here so it is not forgotten: Vault's own token in .env
(the "secret zero"; in the cloud the API authenticates to Vault with its workload identity instead), the
dev Vault's root token, and the "app" superuser password that Vault itself uses to create logins (in
production Vault rotates it with database/rotate-root/zta, after which no person knows it; a dev Vault
keeps everything in memory and would lose it on restart, so vault/init.sh does not rotate it).

One Vault identity per tool server (the plan's "Vault database roles per tool"):

    identity    how it logs in to Vault                      what its Vault policy may read
    api         VAULT_TOKEN (zta-api-dev-token)              database/creds/zta-runtime, database/creds/zta-migrate
    kb-search   AppRole zta-kb-search                        database/creds/zta-kb-search (member of zta_kb_reader)
    tickets     AppRole zta-tickets                          database/creds/zta-tickets (member of zta_ticket_reader)
    email       AppRole zta-email                            secret/data/zta/smtp, and no database at all
    ingest      AppRole zta-ingest                           database/creds/zta-ingest (member of zta_ingest)
    sandbox     AppRole zta-sandbox                          nothing (the code runner needs no secret; iteration 7)

Each AppRole login returns a token for that identity only (one hour, renewed by logging in again). The
AppRole secret ids are the per-server "secret zero" in dev (VAULT_SECRET_ID_<IDENTITY> in .env); in the cloud
each server logs in with its own Kubernetes service account instead. A kb-search login cannot read a ticket
(Postgres says permission denied) and its Vault token cannot read the SMTP secret (Vault says 403).
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass

import httpx
import logfire
from psycopg.conninfo import make_conninfo

from services import config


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

# identity -> the database secrets role it reads (None: this identity has no database login)
DB_ROLES = {"api": None, "kb-search": "zta-kb-search", "tickets": "zta-tickets", "email": None, "ingest": "zta-ingest",
            "sandbox": None}
APPROLE_IDENTITIES = ("kb-search", "tickets", "email", "ingest", "sandbox")


def _secret_id(identity: str) -> str:
    return config.env(f"VAULT_SECRET_ID_{identity.upper().replace('-', '_')}")


def _token(identity: str) -> str:
    """The Vault token of one identity: the API's configured token, or a fresh AppRole login."""
    if identity == "api":
        return config.VAULT_TOKEN
    if identity not in APPROLE_IDENTITIES:
        raise SecretsUnavailable(f"Unknown Vault identity {identity!r}")
    with _lock:
        cached = _tokens.get(identity)
        if cached is not None and cached.fresh():
            return cached.value["token"]
    secret_id = _secret_id(identity)
    if not secret_id:
        raise SecretsUnavailable(f"No AppRole secret id for {identity} (VAULT_SECRET_ID_"
                                 f"{identity.upper().replace('-', '_')} in .env)")
    try:
        r = httpx.post(f"{config.VAULT_ADDR.rstrip('/')}/v1/auth/approle/login",
                       json={"role_id": f"zta-{identity}", "secret_id": secret_id}, timeout=5, trust_env=False)
    except httpx.HTTPError as exc:
        raise SecretsUnavailable(f"Vault is unreachable at {config.VAULT_ADDR} ({type(exc).__name__})") from exc
    if r.status_code != 200:
        raise SecretsUnavailable(f"Vault refused the {identity} login: HTTP {r.status_code}")
    auth = r.json()["auth"]
    lease = _Lease({"token": auth["client_token"]}, "", float(auth.get("lease_duration") or 3600), time.monotonic())
    with _lock:
        _tokens[identity] = lease
    logfire.info("vault: {identity} logged in (AppRole), token for {ttl} s", identity=identity, ttl=lease.ttl,
                 policies=auth.get("policies"))
    return lease.value["token"]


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
        body = _vault_get(path, identity)
        ttl = float(body.get("lease_duration") or 300)
        lease = _Lease(body["data"], body.get("lease_id", ""), ttl, time.monotonic())
        with _lock:
            _leases[(identity, path)] = lease
        logfire.info("vault: new lease for {path} ({identity}), {ttl} s", path=path, identity=identity, ttl=ttl,
                     username=lease.value.get("username"))
    return lease.value


def _with_login(url: str, creds: dict) -> str:
    return make_conninfo(url, user=creds["username"], password=creds["password"])


def database_url(login: str) -> str:
    """The connection string of one database login: "runtime" (the API), "kb-search", "tickets", "ingest".
    Without Vault the tool servers share the runtime role (F10 mode) and ingest uses its static role."""
    if login == "runtime":
        return app_database_url()
    if login not in DB_ROLES or DB_ROLES[login] is None:
        raise SecretsUnavailable(f"{login} has no database login")
    if not vault_enabled():
        return config.INGEST_DATABASE_URL if login == "ingest" else config.APP_DATABASE_URL
    return _with_login(config.APP_DATABASE_URL, _lease(f"database/creds/{DB_ROLES[login]}", login))


def app_database_url() -> str:
    """The runtime role's connection string (every request's queries)."""
    if not vault_enabled():
        return config.APP_DATABASE_URL
    return _with_login(config.APP_DATABASE_URL, _lease(f"database/creds/{config.VAULT_DB_RUNTIME_ROLE}"))


def admin_database_url() -> str:
    """The owner's connection string, for migrations and the indexer only."""
    if not vault_enabled():
        return config.DATABASE_URL
    return _with_login(config.DATABASE_URL, _lease(f"database/creds/{config.VAULT_DB_MIGRATE_ROLE}"))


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


def status() -> dict:
    """For GET /health: where credentials come from, without any of them."""
    if not vault_enabled():
        return {"source": "env (static, fault F10)"}
    try:
        _vault_get("sys/health")
        return {"source": "vault", "vault": "ok"}
    except SecretsUnavailable as exc:
        return {"source": "vault", "vault": str(exc)}


def forget() -> None:
    """Drops cached leases (tests, and after Vault restarts)."""
    with _lock:
        _leases.clear()
        _tokens.clear()
