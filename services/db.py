"""Database connections: row-level security by tenant (iteration 1) and by role (iteration 2).

Two roles, two URLs:
- DATABASE_URL, the owner "app": migrations (seed/*.sql) and the knowledge base indexer only. No superuser
  (postgres/roles.sql, ADR 0033), but row-level security does not hold for the owner of a table. With Vault on,
  only the migrate identity gets an owner login (`python -m services.migrate`); the API checks that the schema is
  current (schema_ready) and never migrates itself.
- APP_DATABASE_URL, the runtime role "zta_app": every query a request makes. Not a superuser, no
  BYPASSRLS, read-only except for adding ticket comments (iteration 3) and the iteration 4 tables (kill
  switches, the append-only audit log, the approval queue, checkpoints). scoped_rows() sets app.tenant_id, app.role and app.user_id for one
  transaction, from the verified token, and Postgres's row-level security policies
  (seed/005_row_level_security.sql, 006_role_rules.sql, 007_knowledge_base.sql and 008_ticket_comments.sql) hide every row of another tenant
  and every row the user's role may not see, even if a query forgets its WHERE clause.

Iteration 5: with Vault on, both are short-lived logins from Vault instead of these two static
passwords (services/secrets.py, closes F10). Runtime connections come from a small pool: the settings
above are per transaction (set_config(..., true)), so a connection handed back to the pool keeps none of
them, and a pooled connection is retired before its Vault login expires.
"""
from __future__ import annotations

import atexit
import hashlib
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

import logfire
import psycopg
from psycopg_pool import ConnectionPool

from services import secrets

SEED = Path(__file__).resolve().parents[1] / "seed"
MIGRATIONS = ["004_users.sql", "005_row_level_security.sql", "006_role_rules.sql", "007_knowledge_base.sql",
              "008_ticket_comments.sql", "009_run_supervisor.sql", "011_ingest.sql", "012_tool_roles.sql",
              "013_refresh_tokens.sql", "014_keycloak_sessions.sql", "015_kb_chunks.sql",
              "016_least_privilege_roles.sql", "017_approval_grants.sql", "018_audit_key.sql",
              "019_web_research.sql", "020_scope_proof.sql", "021_upload_again.sql",
              "022_owner_without_superuser.sql", "023_every_login_one_company.sql",
              "024_one_approval_per_call.sql", "025_token_service.sql",
              "026_approver_passkeys.sql", "027_daily_model_use.sql"]
# Roles that log in themselves without Vault. With Vault on they may not log in at all: only Vault's short-lived members
# of them can (closes the gap where the static zta_app password still worked with Vault on; break-it log B-09).
STATIC_LOGINS = ("zta_app", "zta_ingest", "zta_tokens", "zta_approval_page")   # 003 runs with the indexer


def _digest(name: str) -> str:
    return hashlib.sha256((SEED / name).read_bytes()).hexdigest()


def migrate() -> None:
    """Brings an existing database up to date, then the checkpoint tables (iteration 4). Everything in the first part is
    one transaction. When Postgres ends it because of a deadlock (its own clean-up may work on the same table), nothing
    of it stays, so it simply starts again (B-279)."""
    for last_try in (False, False, True):
        try:
            _run_migrations()
            break
        except psycopg.errors.DeadlockDetected:
            if last_try:
                raise
            logfire.warn("the migration met a deadlock and starts again")
    from services.agent import checkpoint
    checkpoint.setup()


def _run_migrations() -> None:
    """As the owner: the static login of "app", or with Vault a 15-minute login of the migrate identity that acts as the
    owner (services/secrets.py). Records each file's SHA-256 in schema_migrations."""
    with psycopg.connect(secrets.admin_database_url()) as conn:
        secrets.assume_owner_role(conn)
        for name in MIGRATIONS:
            conn.execute((SEED / name).read_text(encoding="utf-8"))
        login = "NOLOGIN" if secrets.vault_enabled() else "LOGIN"
        for role in STATIC_LOGINS:
            conn.execute(f"ALTER ROLE {role} {login}")   # nosemgrep: sql-from-text (names can't be %s; both are ours)
        if not secrets.vault_enabled():
            for role in secrets.MADE_UP.values():
                # nosemgrep: sql-from-text (psycopg quotes both, and %s doesn't work here)
                conn.execute(psycopg.sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                    psycopg.sql.Identifier(role), secrets.made_password(role)))
        limit_the_apis_login(conn)
        for name in MIGRATIONS:
            conn.execute("INSERT INTO schema_migrations (name, sha256) VALUES (%s, %s) ON CONFLICT (name) DO UPDATE "
                         "SET sha256 = EXCLUDED.sha256, applied_at = now()", (name, _digest(name)))


def limit_the_apis_login(conn: psycopg.Connection) -> None:
    """The API names its company itself, so what its login may read, a taken-over API reads of every company (B-312).
    With Vault on, the tool servers read articles and tickets with logins of their own, and the API's login keeps what
    the API does itself: list tickets and add a comment. Without Vault they share zta_app, which then needs the rights
    that the migrations gave it. (In Python and not in seed/, because only we know whether Vault is on.)"""
    if not secrets.vault_enabled():
        return
    conn.execute("REVOKE SELECT ON kb_articles, kb_article_chunks, tickets, ticket_comments FROM zta_app")
    conn.execute("GRANT SELECT (id, tenant, title, status) ON tickets TO zta_app")
    conn.execute("GRANT SELECT (id, created_at) ON ticket_comments TO zta_app")   # what adding one gives back


def check_runtime_logins(*logins: str) -> None:
    """Row-level security keeps the companies apart, and it does not hold for a superuser, for BYPASSRLS, or for whoever
    owns the tables. So neither the API nor the token service and the approval page (which name their login) start with
    such a login (APP_DATABASE_URL set to the owner's, say). The logins that Vault makes are members of group roles,
    which every migration checks in the same way (seed/022, 025, 026)."""
    for login in logins or ("runtime", *(() if secrets.vault_enabled() else (*secrets.STATIC_URLS, *secrets.MADE_UP))):
        role = secrets.MADE_UP.get(login)
        check = (f"Check the rights of {role} in the database" if role else
                 f"Check {secrets.STATIC_URLS.get(login, 'APP_DATABASE_URL')} (.env.example)")
        with runtime_connection(login) as conn:
            name, bypasses, owns = conn.execute(
                "SELECT current_user, EXISTS (SELECT FROM pg_roles WHERE (rolsuper OR rolbypassrls) "
                "AND pg_has_role(oid, 'MEMBER')), EXISTS (SELECT FROM pg_class c WHERE (c.relrowsecurity "
                "OR c.relnamespace = 'public'::regnamespace) AND pg_has_role(c.relowner, 'MEMBER'))").fetchone()
        if bypasses or owns:
            why = ("is or can become a superuser or a role with BYPASSRLS" if bypasses else
                   "owns the tables, or can become their owner")
            raise RuntimeError(f"The database login {name} {why}, so row-level security would not hold for it. "
                               f"{check}.")


def owner_is_superuser() -> bool:
    """True for a database that was made before the owner became an ordinary role (ADR 0033). Asked as the owner: the
    migration job has no other login."""
    with psycopg.connect(secrets.admin_database_url()) as conn:
        secrets.assume_owner_role(conn)
        return conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]


def schema_problems() -> list[str]:
    """What the database lacks compared with this code's migrations, as the runtime role sees it (empty: ready)."""
    try:
        rows = dict(app_rows("SELECT name, sha256 FROM schema_migrations"))
    except psycopg.errors.UndefinedTable:
        return ["schema_migrations is missing: no migration has run"]
    return [f"{name} {'is not applied' if name not in rows else 'changed since it was applied'}"
            for name in MIGRATIONS if rows.get(name) != _digest(name)]


def wait_for_schema(timeout: float) -> None:
    """For a process that may not migrate (the API with Vault on): waits until `python -m services.migrate` has
    applied exactly these migrations, or raises RuntimeError naming what is missing."""
    deadline = time.monotonic() + timeout
    warned = False
    while True:
        try:
            problems = schema_problems()
        except psycopg.OperationalError as exc:
            problems = [f"the database cannot be reached ({type(exc).__name__})"]
        if not problems:
            return
        if not warned:
            logfire.warn("waiting for the database schema: run `python -m services.migrate` ({problem})",
                         problem=problems[0])
            warned = True
        if time.monotonic() >= deadline:
            raise RuntimeError("The database schema is not current; run `python -m services.migrate`. "
                               + "; ".join(problems[:5]))
        time.sleep(2)


class Scope(Protocol):
    """Who is asking: a SecurityContext (services/auth/models.py) has these fields. Outside the API's own login it also
    has scope_proof, Postgres's signed word for these three (Proven below, ToolCaller in the tool servers)."""
    tenant: str
    role: str
    user: str


@dataclass(frozen=True)
class Proven:
    """A Scope with its proof."""
    tenant: str
    role: str
    user: str
    scope_proof: str = field(repr=False)


class _Connection(psycopg.Connection):
    """A login from Vault can be gone before its hour is over: Vault drops it when the token that asked for it is
    revoked, or when Vault itself starts again. Postgres then refuses the password, and the cached login is thrown away:
    the pool's next attempt gets a new one, not the dead one for the rest of its lease (B-69)."""

    @classmethod
    def connect(cls, conninfo: str = "", **kwargs):
        try:
            return super().connect(conninfo, **kwargs)
        except psycopg.OperationalError as exc:
            if "password authentication failed" in str(exc):   # a failed connect carries no SQLSTATE
                secrets.forget_login(psycopg.conninfo.conninfo_to_dict(conninfo).get("user", ""))
            raise


_pools: dict[str, ConnectionPool] = {}
_pool_lock = threading.Lock()


def _pool(login: str) -> ConnectionPool:
    """One pool per database login ("runtime" for the API; "kb-search", "tickets", "ingest" for the tool servers
    and the ingest pipeline; "tokens" for the token service; "approval-page"). conninfo is asked for each new
    connection, so a new Vault login is used once the old lease is near its end; max_lifetime retires connections before
    their login expires."""
    with _pool_lock:
        if login not in _pools:
            pool = ConnectionPool(conninfo=lambda: secrets.database_url(login), connection_class=_Connection,
                                  min_size=0, max_size=10, max_lifetime=secrets.connection_lifetime_seconds(), name=login, open=True)
            atexit.register(pool.close, timeout=1)
            _pools[login] = pool
        return _pools[login]


def close_pools() -> None:
    """Closes every pool (tests, after Vault restarts, or when logins change)."""
    with _pool_lock:
        pools = list(_pools.values())
        _pools.clear()
    for pool in pools:
        pool.close(timeout=1)


@contextmanager
def runtime_connection(login: str = "runtime") -> Iterator[psycopg.Connection]:
    """One transaction on a pooled connection: committed on exit, rolled back on error."""
    with _pool(login).connection() as conn:
        yield conn


@contextmanager
def scoped_connection(scope: Scope, login: str = "runtime") -> Iterator[psycopg.Connection]:
    """A connection of `login` whose one transaction sees only what `scope` may see."""
    if not (scope.tenant and scope.role and scope.user):
        raise ValueError("scoped_connection needs a tenant, a role and a user")
    with runtime_connection(login) as conn:  # commits (and so forgets the scope) on exit
        # The third argument, true, keeps each setting to this transaction only.
        conn.execute("SELECT set_config('app.tenant_id', %s, true), set_config('app.role', %s, true), "
                     "set_config('app.user_id', %s, true), set_config('app.scope_proof', %s, true)",
                     (scope.tenant, scope.role, scope.user, getattr(scope, "scope_proof", "")))
        yield conn


def scope_proof(scope: Scope, server: str, seconds: int) -> str:
    """Postgres's signed note that `scope` is who `server` works for, for this many seconds: a tool server, "gateway",
    "ingest" or an agent, "web-researcher" (seed/020_scope_proof.sql, 023). Only the token service's login may ask for
    one (seed/025), for a person whose run ticket it has checked."""
    with runtime_connection("tokens") as conn:
        return conn.execute("SELECT scope_proof(%s, %s, %s, %s, %s)",
                            (scope.tenant, scope.role, scope.user, server, seconds)).fetchone()[0]


def scoped_rows(scope: Scope, sql: str, params: tuple | dict = (), login: str = "runtime") -> list[tuple]:
    with scoped_connection(scope, login) as conn:
        return conn.execute(sql, params).fetchall()


def app_rows(sql: str, params: tuple | dict = ()) -> list[tuple]:
    """Runtime role, no tenant: for app_users (sign-in), which has no tenant policy."""
    with runtime_connection() as conn:
        return conn.execute(sql, params).fetchall()
