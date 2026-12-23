"""Approval grants: an approval is bound to exactly what was approved, and can be spent once (security review).

Before, the email server sent an email whenever its tool token carried any approval id. It never looked the
approval up, never compared the email with what the approvers saw, and a token (or the id) could be used again
within its minute: a compromised gateway, or anyone holding a send_email token, could change the body or the
recipient, or send it twice. Now (seed/017_approval_grants.sql):

1. When the last approver says yes, the agent writes a grant (create): a random id, the run's tenant, user, thread
   and tool call, and the SHA-256 of the call's canonical arguments (args_digest: validated by the tool's argument
   schema, then canonical JSON), valid for APPROVAL_GRANT_TTL_SECONDS.
2. Right before the call, the agent finds that grant (find) and puts its id and the arguments digest into the tool
   token (claims "approval" and "args"). No grant for these exact arguments: no token, no call.
3. The email server checks the digest of the arguments it actually received against the token's, then spends the
   grant (consume, the SECURITY DEFINER function consume_approval with its own database login): the grant must
   exist, be for the same tenant, user, tool and arguments, be unused and unexpired. It is marked used in the same
   transaction, so the same approval can never send a second email, even with a fresh token.
4. Both when it is saved and when it is spent, the database checks who approved (F35): the person who asked, and for a
   developer's email a team lead of the same company as well, each with an open account.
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


def create(ctx, *, thread_id: str, call_id: str, tool: str, args: dict[str, Any], approved_by: list[dict]) -> str:
    """Records one approved call in the requester's name. Returns the grant's id. Raises if it cannot be written:
    an approval that is not recorded cannot be spent."""
    grant_id = str(uuid.uuid4())
    db.scoped_rows(ctx, "INSERT INTO approval_grants (approval_id, tenant, username, thread_id, call_id, tool, "
                        "args_sha256, approved_by, expires_at) VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, "
                        "clock_timestamp() + make_interval(secs => %s)) RETURNING approval_id",
                   (grant_id, ctx.tenant, ctx.user, thread_id, call_id, tool, args_digest(tool, args),
                    json.dumps(approved_by), config.APPROVAL_GRANT_TTL_SECONDS))
    return grant_id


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
    try:
        uuid.UUID(str(approval_id))
    except ValueError:
        return "unknown"
    with db.scoped_connection(scope, login) as conn:
        row = conn.execute("SELECT consume_approval(%s::uuid, %s, %s, %s, %s)",
                           (approval_id, scope.tenant, scope.user, tool, args_digest(tool, args))).fetchone()
    return str(row[0])
