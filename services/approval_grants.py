"""Approval grants: an approval is bound to exactly what was approved, and can be spent once (security review).

Before, the email server sent an email whenever its tool token carried any approval id. It never looked the
approval up, never compared the email with what the approvers saw, and a token (or the id) could be used again
within its minute: a compromised gateway, or anyone holding a send_email token, could change the body or the
recipient, or send it twice. Now (seed/017_approval_grants.sql):

1. When the last approver says yes, the agent has a grant written (create): a random id, the run's tenant, user, thread
   and tool call, and the SHA-256 of the call's canonical arguments (args_digest: validated by the tool's argument
   schema, then canonical JSON), valid for APPROVAL_GRANT_TTL_SECONDS.
2. Right before the call, the agent finds that grant (find) and puts its id and the arguments digest into the tool
   token (claims "approval" and "args"). No grant for these exact arguments: no token, no call.
3. The email server checks the digest of the arguments it actually received against the token's, then spends the
   grant (consume, the SECURITY DEFINER function consume_approval with its own database login): the grant must
   exist, be for the same tenant, user, tool and arguments, be unused and unexpired. It is marked used in the same
   transaction, so the same approval can never send a second email, even with a fresh token. The other tools' servers
   have no such login: the gateway spends their approvals (spend) right before it forwards the call (B-155).
4. Both when it is saved and when it is spent, the database checks who approved (F35): the person who asked, and for a
   developer's email a team lead of the same company as well, each with an open account.
5. One call of a run has one approval (B-156, seed/024). When the API stops in the middle and the same request is
   answered again, the new grant replaces one that nobody used; after one that was used there is no second one.
6. Only the token service can write a grant (record, ADR 0037), and only while the last approver is there: it wants that
   person's own run ticket. The API's login can read grants and nothing else.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

from services import config, db, tool_args

REFUSALS = {
    "unknown": "no such approval",
    "other_request": "the approval was given for another person's request or another tool",
    "changed": "the arguments are not the ones that were approved",
    "used": "this approval was already used",
    "expired": "the approval has expired",
    "no_approver": "nobody who may approve it is recorded as its approver",
}


def args_digest(tool: str, args: dict[str, Any]) -> str:
    """SHA-256 of the arguments as the tool gets them (the schema strips and fills defaults), in canonical JSON."""
    try:
        clean = tool_args.validate(tool, args)
    except tool_args.BadArguments:
        clean = dict(args or {})
    text = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def create(ctx, *, thread_id: str, run_id: str, call_id: str, tool: str, args: dict[str, Any],
           approved_by: list[dict]) -> str | None:
    """Has one approved call written down in the requester's name. Returns the grant's id, or None when this call of
    this run had an approval already and used it. Raises if it cannot be written: an approval that is not recorded
    cannot be spent. ctx: the person who asked, with the ticket of whoever said the last yes."""
    from services.token_service import client
    return client.record_approval(ctx, thread_id=thread_id, run_id=run_id, call_id=call_id, tool=tool,
                                  args_sha256=args_digest(tool, args), approved_by=approved_by)


def record(person, *, thread_id: str, run_id: str, call_id: str, tool: str, args_sha256: str,
           approved_by: list[dict]) -> str | None:
    """Writes the grant (the token service's login). Postgres checks the approvers and that the call has no other.
    person: who asked, as in create. Who said the last yes stands in approved_by."""
    sql = ("INSERT INTO approval_grants (approval_id, tenant, username, thread_id, run_id, call_id, tool, args_sha256, "
           "approved_by, expires_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, "
           "clock_timestamp() + make_interval(secs => %s)) ON CONFLICT DO NOTHING RETURNING approval_id")
    rows = db.scoped_rows(person, sql, (str(uuid.uuid4()), person.tenant, person.user, thread_id, run_id, call_id, tool,
                                        args_sha256, json.dumps(approved_by), config.APPROVAL_GRANT_TTL_SECONDS),
                          login="tokens")
    return str(rows[0][0]) if rows else None


def approved_for(person, *, by: str, approval_id: str | None, tool: str, args_sha256: str | None) -> bool:
    """Is this a live grant for exactly this action of `person`, with `by` among its approvers? (The token service.)"""
    try:
        wanted = str(uuid.UUID(str(approval_id)))
    except ValueError:
        return False
    sql = ("SELECT FROM approval_grants WHERE approval_id = %s AND tenant = %s AND username = %s AND tool = %s AND "
           "args_sha256 = %s AND used_at IS NULL AND expires_at > clock_timestamp() AND approved_by @> %s::jsonb")
    return bool(db.scoped_rows(person, sql, (wanted, person.tenant, person.user, tool, args_sha256,
                                             json.dumps([{"by": by}])), login="tokens"))


def find(ctx, *, thread_id: str | None, call_id: str, tool: str, args: dict[str, Any]) -> str | None:
    """The newest unused, unexpired grant for this call with exactly these arguments, or None."""
    if not thread_id:
        return None
    rows = db.scoped_rows(ctx, "SELECT approval_id FROM approval_grants WHERE tenant = %s AND username = %s AND "
                               "thread_id = %s AND call_id = %s AND tool = %s AND args_sha256 = %s AND used_at IS NULL "
                               "AND expires_at > clock_timestamp() ORDER BY created_at DESC LIMIT 1",
                          (ctx.tenant, ctx.user, thread_id, call_id, tool, args_digest(tool, args)))
    return str(rows[0][0]) if rows else None


def consume(scope, *, approval_id: str, tool: str, args: dict[str, Any], login: str = "runtime") -> str:
    """Spends the grant for this exact request: "ok", or the reason it was refused (a key of REFUSALS)."""
    return spend(scope, approval_id=approval_id, tool=tool, args_sha256=args_digest(tool, args), login=login)


def spend(scope, *, approval_id: str, tool: str, args_sha256: str, login: str = "runtime") -> str:
    """The same for the gateway, which knows the arguments only by the digest in the token: the tool's own server
    compares that with what it received."""
    try:
        uuid.UUID(str(approval_id))
    except ValueError:
        return "unknown"
    with db.scoped_connection(scope, login) as conn:
        row = conn.execute("SELECT consume_approval(%s::uuid, %s, %s, %s, %s)",
                           (approval_id, scope.tenant, scope.user, tool, args_sha256)).fetchone()
    return str(row[0])
