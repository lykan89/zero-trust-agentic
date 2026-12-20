"""The kill switch (iteration 4, closes the stop half of F9; ASI10, rogue agents).

A kill switch row (table kill_switches, seed/009_run_supervisor.sql) has a scope:
- conversation: that conversation's agent run stops at its next step and cannot run again until lifted.
  The access token the run acted with is revoked.
- user: every run of that person stops; every access token issued to them before the kill is revoked;
  new runs are refused (HTTP 423) until an admin lifts it. They can still sign in.
- tenant: the same for everyone in the organisation (the big red button).

Where it is checked, so a run stops within one step wherever it is:
- the API edge, on every request: a revoked token gets 401 (token_revoked), a chat while a user or tenant
  switch is on gets 423 (blocking);
- the graph, at every pass of the agent loop (open_run, supervisor_gate) and right before each tool runs
  (run_stop);
- the tool gateway (iteration 5), before every tool call: an exchanged tool token whose parent token was
  revoked is refused, so a call already on its way loses its credentials.

Revocation is by issue time: a token issued at or before the second a kill was pressed stays revoked even
after the switch is lifted. Who may press or lift it is policy (OPA rules may_kill and may_lift).
Postgres is the flag store here; the target design's Redis pub/sub listener (for a stop in the middle of
a step) can come with the cloud deploy.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

import logfire

from services import db

_COLUMNS = "id, tenant, scope, username, thread_id, token_id, reason, created_by, created_at, lifted_by, lifted_at"


@dataclass(frozen=True)
class Scope:
    """Enough identity to query under row-level security (tenant, role, user)."""
    tenant: str
    role: str
    user: str


def _row(r) -> dict:
    return {"id": r[0], "tenant": r[1], "scope": r[2], "user": r[3], "thread_id": r[4],
            "token_id": str(r[5]) if r[5] else None, "reason": r[6], "created_by": r[7],
            "created_at": r[8].isoformat(), "lifted_by": r[9], "lifted_at": r[10].isoformat() if r[10] else None,
            "active": r[10] is None}


def token_revoked(scope, *, token_id: UUID | str | None, issued_at: int | float | datetime | None) -> dict | None:
    """The kill that revoked this access token, if any: a user or tenant switch pressed at or after the
    second the token was issued (lifted or not), or a conversation switch that named this token."""
    if isinstance(issued_at, datetime):
        issued_at = issued_at.timestamp()
    rows = db.scoped_rows(scope, f"""
        SELECT {_COLUMNS} FROM kill_switches
        WHERE tenant = %(tenant)s AND (
              (%(token_id)s::uuid IS NOT NULL AND token_id = %(token_id)s::uuid)
           OR (%(iat)s::double precision IS NOT NULL
               AND floor(extract(epoch FROM created_at)) >= %(iat)s::double precision
               AND (scope = 'tenant' OR (scope = 'user' AND username = %(user)s))))
        ORDER BY created_at LIMIT 1""",
        {"tenant": scope.tenant, "user": scope.user, "token_id": str(token_id) if token_id else None,
         "iat": float(issued_at) if issued_at is not None else None})
    return _row(rows[0]) if rows else None


def blocking(scope, thread_id: str | None = None) -> dict | None:
    """An active (not lifted) switch that stops this user's runs, or this conversation's."""
    rows = db.scoped_rows(scope, f"""
        SELECT {_COLUMNS} FROM kill_switches
        WHERE tenant = %(tenant)s AND lifted_at IS NULL AND (
              scope = 'tenant' OR (scope = 'user' AND username = %(user)s)
           OR (scope = 'conversation' AND thread_id = %(thread)s))
        ORDER BY created_at LIMIT 1""", {"tenant": scope.tenant, "user": scope.user, "thread": thread_id})
    return _row(rows[0]) if rows else None


def run_stop(ctx, thread_id: str | None) -> dict | None:
    """Why this run must stop now, or None: an active switch for its tenant, user or conversation, or a
    revoked token (the run acts with the token that started or resumed it)."""
    hit = blocking(ctx, thread_id)
    if hit is None:
        hit = token_revoked(ctx, token_id=ctx.token_id, issued_at=getattr(ctx, "issued_at", None))
    return hit


def press(actor, *, scope: str, reason: str, user: str | None = None, thread_id: str | None = None,
          token_id: UUID | str | None = None) -> dict:
    """Records a kill switch, pressed by `actor` (a SecurityContext) in their own tenant."""
    rows = db.scoped_rows(actor, f"""
        INSERT INTO kill_switches (tenant, scope, username, thread_id, token_id, reason, created_by)
        VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING {_COLUMNS}""",
        (actor.tenant, scope, user, thread_id, str(token_id) if token_id else None, reason[:500], actor.user))
    kill = _row(rows[0])
    logfire.warn("kill switch pressed: {scope} by {by}", scope=scope, by=actor.user, tenant=actor.tenant,
                 target_user=user, kill_id=kill["id"])
    return kill


def lift(actor, kill_id: int) -> dict | None:
    rows = db.scoped_rows(actor, f"""
        UPDATE kill_switches SET lifted_by = %s, lifted_at = clock_timestamp()
        WHERE id = %s AND tenant = %s AND lifted_at IS NULL RETURNING {_COLUMNS}""",
        (actor.user, kill_id, actor.tenant))
    return _row(rows[0]) if rows else None


def listing(scope, limit: int = 100) -> list[dict]:
    rows = db.scoped_rows(scope, f"SELECT {_COLUMNS} FROM kill_switches WHERE tenant = %s "
                                 "ORDER BY created_at DESC LIMIT %s", (scope.tenant, limit))
    return [_row(r) for r in rows]
