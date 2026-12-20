"""Conversations saved in Postgres, with row-level security (iteration 4).

Until iteration 3 conversations lived in the API's memory (InMemorySaver): gone on every restart, and with
them any run paused for an approval. Now LangGraph's PostgresSaver (langgraph-checkpoint-postgres) keeps
them in the same database, as the runtime role zta_app, under row-level security
(seed/010_checkpoints.sql): a checkpoint row is visible and writable only when its thread id starts with
"<app.tenant_id>:<app.user_id>:".

The saver keeps its own connection pool and knows nothing about tenants, so TenantScopedSaver sets
app.tenant_id, app.role and app.user_id before each of its statements, from the run's config: the API
puts "tenant", "user" and "role" there from the verified token (services/api/main.py, _config), next to
the thread id it builds from the same token. If a bug ever built another person's thread id, the database
would return nothing and refuse the write: the thread id alone is not trusted. Settings are per
connection session (the saver runs in autocommit mode) and are cleared when a connection goes back to the
pool.

Not done yet: encrypting checkpoints (EncryptedSerializer with a key from Vault). Checkpoints hold the
conversation, so they are as sensitive as the documents the run read.

CHECKPOINTER=memory keeps the old in-memory saver (nothing survives a restart).
"""
from __future__ import annotations

import atexit
import contextvars
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import psycopg
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.postgres import PostgresSaver
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from services import config

RLS_SQL = Path(__file__).resolve().parents[2] / "seed" / "010_checkpoints.sql"

_scope: contextvars.ContextVar[tuple[str, str, str] | None] = contextvars.ContextVar("checkpoint_scope", default=None)

_CLEAR = ("SELECT set_config('app.tenant_id', '', false), set_config('app.role', '', false), "
          "set_config('app.user_id', '', false)")


def scope_of(cfg) -> tuple[str, str, str] | None:
    c = (cfg or {}).get("configurable", {})
    if c.get("tenant") and c.get("user"):
        return str(c["tenant"]), str(c.get("role") or ""), str(c["user"])
    return None


class TenantScopedSaver(PostgresSaver):
    """PostgresSaver that runs every statement as the run's own tenant and user (row-level security)."""

    @contextmanager
    def _cursor(self, *, pipeline: bool = False):
        with super()._cursor(pipeline=pipeline) as cur:
            tenant, role, user = _scope.get() or ("", "", "")  # no scope: the policies match nothing
            cur.execute("SELECT set_config('app.tenant_id', %s, false), set_config('app.role', %s, false), "
                        "set_config('app.user_id', %s, false)", (tenant, role, user))
            yield cur

    @contextmanager
    def _scoped(self, cfg) -> Iterator[None]:
        token = _scope.set(scope_of(cfg))
        try:
            yield
        finally:
            _scope.reset(token)

    def get_tuple(self, config):
        with self._scoped(config):
            return super().get_tuple(config)

    def list(self, config, *, filter=None, before=None, limit=None):
        with self._scoped(config):
            return iter(list(super().list(config, filter=filter, before=before, limit=limit)))

    def put(self, config, checkpoint, metadata, new_versions):
        with self._scoped(config):
            return super().put(config, checkpoint, metadata, new_versions)

    def put_writes(self, config, writes, task_id, task_path=""):
        with self._scoped(config):
            return super().put_writes(config, writes, task_id, task_path)

    def delete_thread(self, thread_id: str) -> None:
        tenant, user, _ = (thread_id.split(":", 2) + ["", ""])[:3]
        with self._scoped({"configurable": {"tenant": tenant, "user": user}}):
            return super().delete_thread(thread_id)


def setup() -> None:
    """Creates the saver's tables (as the superuser, like every migration), then the row-level security."""
    from services import secrets

    with psycopg.connect(secrets.admin_database_url(), autocommit=True, prepare_threshold=0,
                         row_factory=dict_row) as conn:
        secrets.assume_owner_role(conn)
        PostgresSaver(conn).setup()
        conn.execute(RLS_SQL.read_text(encoding="utf-8"))


_pool: ConnectionPool | None = None
_lock = threading.Lock()


def _pool_once() -> ConnectionPool:
    global _pool
    with _lock:
        if _pool is None:
            from services import secrets

            def clear(conn: psycopg.Connection) -> None:
                conn.execute(_CLEAR)

            # conninfo is read for every new connection, so short-lived credentials from Vault (iteration 5)
            # are picked up as they rotate; max_lifetime retires connections well before they expire.
            _pool = ConnectionPool(
                kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row},
                min_size=1, max_size=8, max_lifetime=secrets.connection_lifetime_seconds(), reset=clear,
                open=True, name="checkpoints", conninfo=secrets.app_database_url)
            atexit.register(_pool.close, timeout=1)
        return _pool


def saver():
    """The checkpointer the API's graphs use: Postgres (default) or memory (CHECKPOINTER=memory)."""
    if config.CHECKPOINTER == "memory":
        return InMemorySaver()
    return TenantScopedSaver(_pool_once())
