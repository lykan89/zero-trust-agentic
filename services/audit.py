"""Keyed, hash-chained audit trail (iteration 4, closes the audit half of F9; keyed since the security review).

One chain per tenant in the audit_log table (seed/009_run_supervisor.sql, seed/018_audit_key.sql). Each row
stores the hash of the row before it and its own:

    hash = HMAC-SHA256( audit key, prev_hash + "\\n" + canonical JSON of
                        {tenant, seq, at, actor, agent_id, thread_id, event, detail, key_id} )

The first row of a tenant chains from 64 zeros. Editing, deleting, inserting or reordering any row
breaks every hash from there on, and verify() names the first broken row. The table is append-only for
every role (a trigger), and the runtime role may only INSERT.

The key is what makes the chain worth having. With plain SHA-256 the database owner could drop the trigger, edit
a row and recompute every hash after it; now that needs the audit key too, which the database never holds:

    AUDIT_KEY=file    AUDIT_KEY_PATH (default .keys/audit-hmac.key, 32 random bytes, created on first use)
    AUDIT_KEY=vault   Vault's transit key zta-audit: the process sends the data and gets the HMAC back; the key
                      itself never leaves Vault (the cloud: only the API's and the gateway's Vault policies may)

key_id (stored in each row) names the key that wrote it: a row written with another key is reported as such, never
as fine. What a key cannot show is rows cut off the end of a chain. With AUDIT_STDOUT=on (the cloud) every stored row
is also printed as one line of JSON, and the log collector sends it to the central store (deploy/log-shipper). The
database cannot reach that copy, so a row missing here is still there.

Fail closed: record() raises AuditUnavailable when the row cannot be written, and the caller stops (no tool call,
no answer, no sign-in that went unrecorded). Only events that record a refusal or a stop pass required=False, so a
broken audit log never prevents a kill switch, a refusal or a revocation from taking effect.

Rows carry the real username (no other log does, except the copy that AUDIT_STDOUT sends on), ids, verdicts, counts,
the trace id and digests (services/observability.digest), never prompts, answers, email bodies or document text, so the
audit trail does not become a second copy of the data (F12). docs/logging-standard.md lists the events and what each
may hold.

    python -m services.audit verify [--tenant foodcart]     # every tenant needs the owner's login, one tenant doesn't
    python -m services.audit tail [--tenant foodcart] [-n 20]
    python -m services.audit whois u-3f9a1c2b4d5e            # the person behind a pseudonym in a trace

--tenant gives nobody new access: whoever can start a program in the API's pod already holds the app's login, and that
login names the company it works for itself. Row-level security keeps companies apart for the app's users, not for them.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import threading
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import logfire
import psycopg

from services import config, db, log_privacy, observability, secrets

GENESIS = "0" * 64
VAULT_KEY = "zta-audit"
_KEY_ID_LABEL = b"zta-audit-key-id"


class AuditUnavailable(RuntimeError):
    """An event that must be recorded could not be: whatever it was about must not go ahead."""


def _canonical(row: dict[str, Any]) -> str:
    return json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _message(prev_hash: str, row: dict[str, Any]) -> bytes:
    return (prev_hash + "\n" + _canonical(row)).encode()


class _FileKey:
    """32 random bytes in a file the database never sees (owner-only where the OS supports it)."""

    def __init__(self, path: str):
        self._key = log_privacy.key_file(path)
        self.key_id = "file:" + hmac.new(self._key, _KEY_ID_LABEL, hashlib.sha256).hexdigest()[:16]

    def macs(self, messages: list[bytes]) -> list[str]:
        return [hmac.new(self._key, m, hashlib.sha256).hexdigest() for m in messages]


class _VaultKey:
    """Vault's transit key: HMACs come back, the key stays in Vault."""

    BATCH = 500

    def __init__(self):
        fingerprint = secrets.transit_hmac(VAULT_KEY, [_KEY_ID_LABEL])[0]
        self.key_id = f"vault:{VAULT_KEY}:" + hashlib.sha256(fingerprint.encode()).hexdigest()[:16]

    def macs(self, messages: list[bytes]) -> list[str]:
        out: list[str] = []
        for i in range(0, len(messages), self.BATCH):
            out += secrets.transit_hmac(VAULT_KEY, messages[i:i + self.BATCH])
        return out


_key_lock = threading.Lock()
_keys: dict[tuple, Any] = {}


def _key():
    """The audit key this process uses (cached per setting, so a test can switch AUDIT_KEY)."""
    which = (config.AUDIT_KEY, config.AUDIT_KEY_PATH, config.VAULT_ADDR, config.VAULT_IDENTITY)
    with _key_lock:
        if which not in _keys:
            _keys[which] = _VaultKey() if config.AUDIT_KEY == "vault" else _FileKey(config.AUDIT_KEY_PATH)
        return _keys[which]


def key_id() -> str:
    """Which key this process writes and checks with (also loads, or creates, it: call at startup)."""
    return _key().key_id


def row_hash(prev_hash: str, row: dict[str, Any]) -> str:
    return _key().macs([_message(prev_hash, row)])[0]


def _fields(tenant, seq, at, actor, agent_id, thread_id, event, detail, key_id) -> dict[str, Any]:
    at_text = at.astimezone(timezone.utc).isoformat(timespec="microseconds") if isinstance(at, datetime) else str(at)
    return {"tenant": tenant, "seq": int(seq), "at": at_text, "actor": actor, "agent_id": agent_id,
            "thread_id": thread_id, "event": event, "detail": detail, "key_id": key_id}


def record(scope, event: str, detail: dict | None = None, *, thread_id: str | None = None,
           actor: str | None = None, required: bool = True) -> int | None:
    """Appends one event to the scope's tenant chain, as the runtime role under row-level security. Returns
    its sequence number. Fails closed: if the row cannot be written (database, key), it raises AuditUnavailable and
    the caller stops. required=False only for events that record a refusal or a stop: those log the failure loudly
    and return None, because the refusal or the stop must happen whether or not it could be recorded."""
    if trace := observability.trace_id():  # the way from this row to the trace, and back
        detail = {**(detail or {}), "trace_id": trace}
    detail = json.loads(_canonical(detail or {}))  # exactly what jsonb will give back
    try:
        key = _key()
        with db.scoped_connection(scope) as conn:
            # One writer per tenant chain at a time, for this transaction only.
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended('audit:' || %s, 0))", (scope.tenant,))
            last = conn.execute("SELECT seq, hash FROM audit_log WHERE tenant = %s ORDER BY seq DESC LIMIT 1",
                                (scope.tenant,)).fetchone()
            seq, prev = (last[0] + 1, last[1]) if last else (1, GENESIS)
            at = datetime.now(timezone.utc)
            fields = _fields(scope.tenant, seq, at, actor or scope.user, getattr(scope, "agent_id", None), thread_id,
                             event, detail, key.key_id)
            mac = key.macs([_message(prev, fields)])[0]
            conn.execute("INSERT INTO audit_log (tenant, seq, at, actor, agent_id, thread_id, event, detail, "
                         "prev_hash, hash, key_id) VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s)",
                         (scope.tenant, seq, at, fields["actor"], fields["agent_id"], thread_id, event,
                          json.dumps(detail), prev, mac, key.key_id))
    except Exception as exc:  # noqa: BLE001 - any failure to record is the same failure
        logfire.error("audit: could not record {event}: {error}", event=event, error=log_privacy.safe_error(exc), tenant=scope.tenant,
                      required=required)
        if required:
            raise AuditUnavailable(f"The audit log could not record {event}; nothing more was done.") from exc
        return None
    if config.AUDIT_STDOUT:   # only what is stored: the transaction has ended
        line = json.dumps({"log": "audit", **fields, "prev_hash": prev, "hash": mac}, separators=(",", ":"))
        try:
            sys.stdout.write(line + "\n")   # one write, so that two threads never mix their lines
            sys.stdout.flush()
        except (OSError, ValueError) as exc:   # the row is stored; the copy's chain has a gap now, which is an alarm
            logfire.error("audit: could not print {event}: {error}", event=event, error=log_privacy.safe_error(exc),
                          tenant=scope.tenant)
    return seq


_COLUMNS = "tenant, seq, at, actor, agent_id, thread_id, event, detail, prev_hash, hash, key_id"
_CHAIN = f"SELECT {_COLUMNS} FROM audit_log WHERE tenant = %s ORDER BY seq"  # noqa: S608 (two constants)


def _check(rows) -> dict[str, Any]:
    key = _key()
    rows = list(rows)
    fields = [_fields(*r[:8], r[10]) for r in rows]
    macs = key.macs([_message(r[8], f) for r, f in zip(rows, fields)])
    prev, expected_seq = GENESIS, 1
    for (tenant, seq, *_, prev_hash, stored, row_key), mac in zip(rows, macs):
        problem = None
        if seq != expected_seq:
            problem = f"row {expected_seq} is missing (found {seq})"
        elif prev_hash != prev:
            problem = "prev_hash does not match the row before it"
        elif row_key != key.key_id:
            problem = f"the row was written with another audit key ({row_key}), not {key.key_id}: it cannot be checked"
        elif not hmac.compare_digest(mac, stored):
            problem = "the row was changed after it was written"
        if problem:
            return {"ok": False, "rows": expected_seq - 1, "first_bad_seq": seq, "problem": problem}
        prev, expected_seq = stored, expected_seq + 1
    return {"ok": True, "rows": expected_seq - 1, "first_bad_seq": None, "problem": None, "head": prev,
            "key_id": key.key_id}


def verify(scope) -> dict[str, Any]:
    """Recomputes the scope's tenant chain from the first row (runtime role, row-level security)."""
    rows = db.scoped_rows(scope, _CHAIN, (scope.tenant,))
    return {"tenant": scope.tenant} | _check(rows)


def tail(scope, limit: int = 50, thread_id: str | None = None) -> list[dict[str, Any]]:
    sql = f"SELECT {_COLUMNS} FROM audit_log WHERE tenant = %s"
    params: list[Any] = [scope.tenant]
    if thread_id:
        sql += " AND thread_id = %s"
        params.append(thread_id)
    rows = db.scoped_rows(scope, sql + " ORDER BY seq DESC LIMIT %s", (*params, limit))
    return [_fields(*r[:8], r[10]) | {"prev_hash": r[8], "hash": r[9]} for r in rows]


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m services.audit", description=__doc__.split("\n\n")[0])
    parser.add_argument("command", choices=["verify", "tail", "whois"])
    parser.add_argument("pseudonym", nargs="?", help="whois: a name from a trace, such as u-3f9a1c2b4d5e")
    parser.add_argument("--tenant")
    parser.add_argument("-n", type=int, default=20)
    args = parser.parse_args(argv)
    if args.tenant and args.command != "whois":  # the app's own login is enough: works in the API's pod
        scope = SimpleNamespace(tenant=args.tenant, role="operator", user="operator")
        return _show(args, [(args.tenant, db.scoped_rows(scope, _CHAIN, (args.tenant,)))])
    with psycopg.connect(secrets.admin_database_url()) as conn:  # the owner: every tenant (on the PC only)
        secrets.assume_owner_role(conn)
        if args.command == "whois":
            people = [r for r in conn.execute("SELECT username, tenant, role FROM app_users ORDER BY username")
                      if log_privacy.pseudonym(r[0]) == args.pseudonym]
            print("\n".join(f"{args.pseudonym} is {u}@{t} ({r})" for u, t, r in people) or "No such person, or another LOG_KEY.")
            return 0 if people else 1
        tenants = [r[0] for r in conn.execute("SELECT DISTINCT tenant FROM audit_log ORDER BY tenant")]
        return _show(args, [(tenant, conn.execute(_CHAIN, (tenant,)).fetchall()) for tenant in tenants])


def _show(args: argparse.Namespace, chains: list[tuple[str, list[tuple]]]) -> int:
    """Checks (verify) or prints the end of (tail) each tenant's chain. The exit code: 0 is fine, 1 is not."""
    failed, checked = False, 0
    for tenant, rows in chains:
        checked += len(rows)
        if args.command == "verify":
            result = _check(rows)
            failed |= not result["ok"]
            state = "ok" if result["ok"] else f"BROKEN at seq {result['first_bad_seq']}: {result['problem']}"
            print(f"{tenant}: {result['rows']} rows checked, {state}")
        else:
            for r in rows[-args.n:]:
                print(f"{tenant} #{r[1]} {r[2]:%Y-%m-%d %H:%M:%S} {r[3]} {r[6]} {json.dumps(r[7])[:160]}")
    if args.command == "verify" and not checked:
        print("No audit rows found, so nothing was checked.")
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
