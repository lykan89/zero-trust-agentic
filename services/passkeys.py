"""Whoever approves an email signs it with their passkey (ADR 0038, seed/026_approver_passkeys.sql).

1. When a run pauses with an email to approve, the API writes the email down for the approval page (ask_for).
2. The approver opens that page (services/approval_page/), which neither the API nor the chat page draws. It shows the
   email from that row and asks the person's passkey to sign challenge(): a SHA-256 over this email, this call of this
   run, who asked, who signs and as what. The device wants a fingerprint, a face or a PIN each time.
3. The chat goes on once the signature is there (unsigned). That is only for the person's sake: an answer without a
   signature would end in a refusal.
4. Right before it spends the approval, the email server checks a signature of every approver itself (problem), against
   the email that it is about to send. So nothing between the approver's device and the email server is believed: not
   the API, not the gateway, not the token service.

One signature is good for one email: it names the run and the call, and Postgres lets one approval of a call be used
once (seed/024). EMAIL_PASSKEYS=off switches all of this off, on your own machine only (services/config.py).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlparse

import logfire
from webauthn import base64url_to_bytes, verify_authentication_response
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException

from services import approval_grants, config, db

TOOL = "send_email"

UNSIGNED = "an approver has not signed this email with their passkey"
BAD_SIGNATURE = "an approver's signature is not for this email, or not from the approval page"

# What broken bytes from a browser, or a stored key that is none, can end in: the library lets more out than its own.
BROKEN = (WebAuthnException, ValueError, TypeError, LookupError, AttributeError, RecursionError)


class SignatureRefused(Exception):
    """This is no signature of this person for this email. The text may be shown."""


@dataclass(frozen=True)
class Email:
    """One email that waits for approval: who asked for it, in which call of which run, and the digest of its text."""
    tenant: str
    requester: str
    thread_id: str
    run_id: str
    call_id: str
    args_sha256: str


def origin() -> str:
    """The approval page's origin, as the browser writes it into every signature."""
    return config.APPROVAL_PAGE_URL


def rp_id() -> str:
    """What a passkey belongs to: the page's host name. Browsers leave the port out, so origin() is checked too."""
    return urlparse(config.APPROVAL_PAGE_URL).hostname or ""


def challenge(email: Email, *, signer: str, stage: str) -> bytes:
    """What the passkey signs."""
    words = {"what": "zta: approve this email", "version": 1, "signer": signer, "stage": stage, **asdict(email)}
    return hashlib.sha256(json.dumps(words, sort_keys=True, separators=(",", ":")).encode()).digest()


def from_the_page(client_data: bytes) -> None:
    """The page itself asked, and not from inside a frame of another page. The library leaves this to its caller."""
    try:
        said = json.loads(client_data)
        framed = said.get("crossOrigin", False) is not False or "topOrigin" in said
    except BROKEN as exc:
        raise SignatureRefused(BAD_SIGNATURE) from exc
    if framed:
        raise SignatureRefused(BAD_SIGNATURE)


def as_bytes(value: Any) -> bytes:
    """One field of what the browser sent."""
    try:
        return base64url_to_bytes(value)
    except BROKEN as exc:
        raise SignatureRefused(BAD_SIGNATURE) from exc


def counts_for_hours() -> int:
    """How old a signature may be when the email goes out. A person answers in the chat at most APPROVAL_WAIT_HOURS
    after signing (unsigned), and a team lead has as long again from there. One hour for the run itself."""
    return 2 * config.APPROVAL_WAIT_HOURS + 1


def check(expected_challenge: bytes, *, credential_id: bytes, public_key: bytes, authenticator_data: bytes,
          client_data: bytes, signature: bytes) -> None:
    """Did the owner of this passkey sign exactly this, on the approval page? Raises SignatureRefused.

    The counter that some devices keep is not looked at: passkeys that are kept in sync always send 0, and a signature
    counts once anyway."""
    from_the_page(client_data)
    me = bytes_to_base64url(credential_id)
    try:
        verify_authentication_response(
            credential={"id": me, "rawId": me, "type": "public-key", "response": {
                "authenticatorData": bytes_to_base64url(authenticator_data),
                "clientDataJSON": bytes_to_base64url(client_data), "signature": bytes_to_base64url(signature)}},
            expected_challenge=expected_challenge, expected_rp_id=rp_id(), expected_origin=origin(),
            credential_public_key=public_key, credential_current_sign_count=0, require_user_verification=True)
    except BROKEN as exc:
        raise SignatureRefused(BAD_SIGNATURE) from exc


# ------------------------------------------------------------------ the email server

def problem(caller, *, approval_id: str, args: dict[str, Any]) -> str | None:
    """Why this email may not go out although there is an approval, or None: every approver in it has signed it. Who has
    to be among them, and that the approval is this person's and unused, is what consume_approval() checks next."""
    rows = db.scoped_rows(caller, "SELECT * FROM approval_signatures(%s::uuid, %s)",
                          (approval_id, counts_for_hours()), login="email")
    if not rows:
        return UNSIGNED
    for thread_id, run_id, call_id, signer, stage, credential_id, public_key, *signed in rows:
        if credential_id is None:
            return UNSIGNED
        email = Email(caller.tenant, caller.user, thread_id, run_id, call_id, approval_grants.args_digest(TOOL, args))
        authenticator_data, client_data, signature = (bytes(x) for x in signed)
        try:
            check(challenge(email, signer=signer, stage=stage), credential_id=bytes(credential_id),
                  public_key=bytes(public_key), authenticator_data=authenticator_data, client_data=client_data,
                  signature=signature)
        except SignatureRefused as exc:
            logfire.warn("email refused: the signature of {user} does not count", user=signer)
            return str(exc)
    return None


# ------------------------------------------------------------------ the API

def needed(actions: list[dict]) -> list[dict]:
    """The actions of an approval that somebody has to sign."""
    return [a for a in actions if a["tool"] == TOOL] if config.EMAIL_PASSKEYS else []


def ask_for(ctx, thread_id: str, approval: dict | None) -> None:
    """The emails of this conversation that wait for a signature are the ones in `approval`, and no others (None: none).
    They wait APPROVAL_WAIT_HOURS from now, also when they did before. ctx: the person who asked. Emails of theirs whose
    time is over go as well."""
    waiting = needed(approval["actions"]) if approval else []
    run_id = str((approval or {}).get("run_id", ""))
    with db.scoped_connection(ctx) as conn:
        conn.execute("DELETE FROM emails_to_sign WHERE (thread_id = %s AND NOT (run_id = %s AND call_id = ANY(%s))) "
                     "OR created_at < now() - make_interval(hours => %s)",
                     (thread_id, run_id, [a["call_id"] for a in waiting], config.APPROVAL_WAIT_HOURS))
        for a in waiting:
            conn.execute("INSERT INTO emails_to_sign (tenant, username, thread_id, run_id, call_id, args) "
                         "VALUES (%s, %s, %s, %s, %s, %s::jsonb) "
                         "ON CONFLICT (tenant, username, thread_id, run_id, call_id) DO UPDATE "
                         "SET created_at = clock_timestamp()",
                         (ctx.tenant, ctx.user, thread_id, run_id, a["call_id"], json.dumps(a["args"])))


def unsigned(ctx, thread_id: str, approval: dict, decisions: dict[str, str]) -> list[str]:
    """The calls that ctx, the person who answers, says yes to and has not signed, or too long ago."""
    asked = [a for a in needed(approval["actions"]) if decisions.get(a["call_id"]) == "approve"]
    if not asked:
        return []
    rows = db.scoped_rows(ctx, "SELECT call_id, args_sha256 FROM email_signatures WHERE tenant = %s AND username = %s "
                               "AND thread_id = %s AND run_id = %s AND signer = %s AND stage = %s "
                               "AND signed_at > now() - make_interval(hours => %s)",
                          (ctx.tenant, approval["requested_by"], thread_id, str(approval.get("run_id", "")), ctx.user,
                           approval["stage"], config.APPROVAL_WAIT_HOURS))
    signed = {tuple(r) for r in rows}
    return [a["call_id"] for a in asked if (a["call_id"], approval_grants.args_digest(TOOL, a["args"])) not in signed]
