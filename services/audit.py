"""Hash-chained audit trail (iteration 4, closes the audit half of F9).

One chain per tenant in the audit_log table (seed/009_run_supervisor.sql). Each row stores the hash of
the row before it and its own hash:

    hash = SHA-256( prev_hash + "\\n" + canonical JSON of {tenant, seq, at, actor, agent_id, thread_id, event, detail} )

The first row of a tenant chains from 64 zeros. Editing, deleting, inserting or reordering any row
breaks every hash from there on, and verify() names the first broken row. The table is append-only for
every role (a trigger), and the runtime role may only INSERT. A superuser who drops the trigger can still
edit rows, but not without the chain showing it; anchoring the latest hash somewhere the database cannot
reach (S3 Object Lock in the cloud stage) closes that last gap.

Rows carry ids, verdicts, counts and digests (services/observability.digest), never prompts, answers,
email bodies or document text, so the audit trail does not become a second copy of the data (F12).

    python -m services.audit verify [--tenant foodcart]     # checks every tenant's chain (superuser)
    python -m services.audit tail [--tenant foodcart] [-n 20]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from typing import Any

import logfire
import psycopg

from services import db, secrets

GENESIS = "0" * 64


def _canonical(row: dict[str, Any]) -> str:
    return json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def row_hash(prev_hash: str, row: dict[str, Any]) -> str:
    return hashlib.sha256((prev_hash + "\n" + _canonical(row)).encode()).hexdigest()


def _fields(tenant, seq, at, actor, agent_id, thread_id, event, detail) -> dict[str, Any]:
    at_text = at.astimezone(timezone.utc).isoformat(timespec="microseconds") if isinstance(at, datetime) else str(at)
    return {"tenant": tenant, "seq": int(seq), "at": at_text, "actor": actor, "agent_id": agent_id,
            "thread_id": thread_id, "event": event, "detail": detail}


def record(scope, event: str, detail: dict | None = None, *, thread_id: str | None = None,
           actor: str | None = None) -> int | None:
    """Appends one event to the scope's tenant chain, as the runtime role under row-level security. Returns
    its sequence number. Never raises: an audit failure is logged loudly and the caller carries on (the
    failure itself is visible in the trace; a missing row shows up as a gap nowhere, which is why the
    events that matter most, run.start and run.end, are written by the supervisor nodes)."""
    detail = json.loads(_canonical(detail or {}))  # exactly what jsonb will give back
    try:
        with db.scoped_connection(scope) as conn:
            # One writer per tenant chain at a time, for this transaction only.
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended('audit:' || %s, 0))", (scope.tenant,))
            last = conn.execute("SELECT seq, hash FROM audit_log WHERE tenant = %s ORDER BY seq DESC LIMIT 1",
                                (scope.tenant,)).fetchone()
            seq, prev = (last[0] + 1, last[1]) if last else (1, GENESIS)
            at = datetime.now(timezone.utc)
            fields = _fields(scope.tenant, seq, at, actor or scope.user, getattr(scope, "agent_id", None), thread_id,
                             event, detail)
            conn.execute("INSERT INTO audit_log (tenant, seq, at, actor, agent_id, thread_id, event, detail, "
                         "prev_hash, hash) VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)",
                         (scope.tenant, seq, at, fields["actor"], fields["agent_id"], thread_id, event,
                          json.dumps(detail), prev, row_hash(prev, fields)))
            return seq
    except Exception as exc:  # noqa: BLE001 - the audit must never take the request down with it
        logfire.error("audit: could not record {event}: {error}", event=event, error=str(exc), tenant=scope.tenant)
        return None


_COLUMNS = "tenant, seq, at, actor, agent_id, thread_id, event, detail, prev_hash, hash"


def _check(rows) -> dict[str, Any]:
    prev, expected_seq = GENESIS, 1
    for tenant, seq, at, actor, agent_id, thread_id, event, detail, prev_hash, stored in rows:
        fields = _fields(tenant, seq, at, actor, agent_id, thread_id, event, detail)
        problem = None
        if seq != expected_seq:
            problem = f"row {expected_seq} is missing (found {seq})"
        elif prev_hash != prev:
            problem = "prev_hash does not match the row before it"
        elif row_hash(prev, fields) != stored:
            problem = "the row was changed after it was written"
        if problem:
            return {"ok": False, "rows": expected_seq - 1, "first_bad_seq": seq, "problem": problem}
        prev, expected_seq = stored, expected_seq + 1
    return {"ok": True, "rows": expected_seq - 1, "first_bad_seq": None, "problem": None, "head": prev}


def verify(scope) -> dict[str, Any]:
    """Recomputes the scope's tenant chain from the first row (runtime role, row-level security)."""
    rows = db.scoped_rows(scope, f"SELECT {_COLUMNS} FROM audit_log WHERE tenant = %s ORDER BY seq", (scope.tenant,))
    return {"tenant": scope.tenant} | _check(rows)


def tail(scope, limit: int = 50, thread_id: str | None = None) -> list[dict[str, Any]]:
    sql = f"SELECT {_COLUMNS} FROM audit_log WHERE tenant = %s"
    params: list[Any] = [scope.tenant]
    if thread_id:
        sql += " AND thread_id = %s"
        params.append(thread_id)
    rows = db.scoped_rows(scope, sql + " ORDER BY seq DESC LIMIT %s", (*params, limit))
    return [_fields(*r[:8]) | {"prev_hash": r[8], "hash": r[9]} for r in rows]


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m services.audit", description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=["verify", "tail"])
    parser.add_argument("--tenant")
    parser.add_argument("-n", type=int, default=20)
    args = parser.parse_args(argv)
    with psycopg.connect(secrets.admin_database_url()) as conn:  # the owner: every tenant (a local operator tool)
        tenants = [args.tenant] if args.tenant else [r[0] for r in conn.execute(
            "SELECT DISTINCT tenant FROM audit_log ORDER BY tenant")]
        failed = False
        for tenant in tenants:
            rows = conn.execute(f"SELECT {_COLUMNS} FROM audit_log WHERE tenant = %s ORDER BY seq", (tenant,)).fetchall()
            if args.command == "verify":
                result = _check(rows)
                failed |= not result["ok"]
                state = "ok" if result["ok"] else f"BROKEN at seq {result['first_bad_seq']}: {result['problem']}"
                print(f"{tenant}: {result['rows']} rows checked, {state}")
            else:
                for r in rows[-args.n:]:
                    print(f"{tenant} #{r[1]} {r[2]:%Y-%m-%d %H:%M:%S} {r[3]} {r[6]} {json.dumps(r[7])[:160]}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
