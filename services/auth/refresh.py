"""Sign-ins and refresh tokens: the API's own record, on top of Keycloak's.

Keycloak issues the tokens (services/auth/keycloak.py, ADR 0017): a 5-minute access token and a refresh token that
Keycloak rotates on every use. The API still keeps its own record of every sign-in and every refresh token it
handed out, because the guarantees below must not depend on one product's settings, and because Keycloak cannot
take back an access token it already signed:

- A sign-in is a refresh session (a "family", table refresh_sessions, seed/013 and seed/014), keyed by Keycloak's
  session id, the sid claim in every access token. The edge (caller() in services/api/main.py) refuses an access
  token whose sign-in ended here, or that has no sign-in here at all (a token got from Keycloak some other way).
- Each refresh token the API handed out is stored as its SHA-256 hash only, so a copy of the table signs nobody in.
  POST /auth/refresh accepts only a token whose hash is recorded and unused (rotation, RFC 9700 section 4.14),
  marks it used, and only then asks Keycloak for the next pair.

A refresh is refused, and the family revoked (here AND at Keycloak, which then ends its session too), when:
- the token was already used (reuse: two parties hold copies of it, and we cannot tell which is the thief),
  reason "reuse";
- the account was disabled here, or its tenant or role changed since sign-in, reason "account_changed";
- a kill switch (services/killswitch.py) revoked tokens issued to this person at or after this token's issue
  time, reason "kill_switch": the same rule that revokes their access tokens;
- Keycloak refused it (its session was ended by an admin, the user was disabled or locked there, its own reuse
  check fired), reason "idp_refused";
and simply refused when the token is unknown, expired (Keycloak's idle limit), or its session is past its absolute
end (REFRESH_SESSION_MAX_HOURS) or already revoked. Every refusal gets the same answer, 401 "Sign in again".
Keycloak unreachable: 503 and nothing changes (the token stays unused, so trying again later works).

POST /auth/logout revokes the family the presented refresh token belongs to (reason "sign_out") and ends the
Keycloak session, so the browser's single sign-on there ends too.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

import logfire

from services import audit, config, db, killswitch
from services.log_privacy import safe_error

from . import keycloak, users
from .models import TokenClaims


class RefreshRefused(Exception):
    """The refresh token cannot be used. `reason` is for logs and the audit trail, never for the client."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class SignInRefused(Exception):
    """Keycloak signed someone in, but the API will not open a sign-in for them. `reason` is for logs only."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Issued:
    """What sign-in and refresh hand back."""
    access_token: str
    claims: TokenClaims            # of the access token, verified
    refresh_token: str
    refresh_expires_in: int
    session_id: str                # Keycloak's session id (sid)
    session_expires_in: int


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _owner(token_hash: str) -> tuple[str, str] | None:
    """Tenant and user of the token whose hash we hold (SECURITY DEFINER function: RLS hides the table)."""
    rows = db.app_rows("SELECT tenant, username FROM refresh_token_owner(%s)", (token_hash,))
    return (rows[0][0], rows[0][1]) if rows else None


def _record(conn, tokens: keycloak.TokenSet, session_end: datetime) -> Issued:
    """Records the refresh token Keycloak just issued (its hash), on `conn`, in the same transaction."""
    claims = tokens.claims
    now = _now()
    expires = min(now + timedelta(seconds=max(0, tokens.refresh_expires_in)), session_end)
    conn.execute("INSERT INTO refresh_tokens (token_hash, session_id, tenant, username, issued_at, expires_at, "
                 "access_token_id) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                 (_hash(tokens.refresh_token), claims.sid, claims.tenant, claims.sub, now, expires, claims.jti))
    return Issued(access_token=tokens.access_token, claims=claims, refresh_token=tokens.refresh_token,
                  refresh_expires_in=max(0, int((expires - now).total_seconds())), session_id=claims.sid,
                  session_expires_in=max(0, int((session_end - now).total_seconds())))


def start(tokens: keycloak.TokenSet) -> Issued:
    """After Keycloak signed someone in (code exchange): open the sign-in here, or SignInRefused. The app's
    directory must agree with the token (account enabled, same tenant and role) and no kill switch may cover it.
    Keycloak keeps one session per browser, so signing in again in a second tab arrives with the same sid: that
    joins the open sign-in. A sign-in that already ended here is never reopened. Any refusal also ends the
    Keycloak session, so the next attempt asks for the password again."""
    claims = tokens.claims
    if not claims.sid:
        raise SignInRefused("no_session")
    user = users.get_user(claims.sub)
    scope = killswitch.Scope(claims.tenant, claims.role, claims.sub)
    refused: str | None = None
    issued: Issued | None = None
    if not users.allowed(user, claims.tenant, claims.role):
        refused = "account_changed"
    elif killswitch.token_revoked(scope, token_id=claims.jti, issued_at=claims.iat) is not None:
        refused = "kill_switch"
    else:
        with db.scoped_connection(scope) as conn:
            row = conn.execute("SELECT revoked_at, expires_at, role FROM refresh_sessions WHERE id = %s FOR UPDATE",
                               (claims.sid,)).fetchone()
            if row is None:
                end = _now() + timedelta(hours=config.REFRESH_SESSION_MAX_HOURS)
                conn.execute("INSERT INTO refresh_sessions (id, tenant, username, role, expires_at) "
                             "VALUES (%s, %s, %s, %s, %s)", (claims.sid, claims.tenant, claims.sub, claims.role, end))
            elif row[0] is not None:
                refused = "session_revoked"
            elif _now() >= row[1] or row[2] != claims.role:
                refused = "session_expired" if _now() >= row[1] else "account_changed"
            else:
                end = row[1]
            if refused is None:
                issued = _record(conn, tokens, end)
    if refused is not None:
        keycloak.logout(tokens.refresh_token)
        logfire.warn("sign-in refused after Keycloak: {reason}", reason=refused, user=claims.sub, tenant=claims.tenant)
        audit.record(scope, "auth.sign_in_refused", {"reason": refused, "family": claims.sid}, required=False)
        raise SignInRefused(refused)
    return issued


def _revoke(conn, session_id: str, reason: str) -> None:
    conn.execute("UPDATE refresh_sessions SET revoked_at = clock_timestamp(), revoked_reason = %s "
                 "WHERE id = %s AND revoked_at IS NULL", (reason, session_id))


class _Token(NamedTuple):
    """A refresh token the API handed out, and the sign-in it belongs to."""
    session_id: str
    issued_at: datetime
    expires_at: datetime
    used_at: datetime | None
    session_role: str
    session_end: datetime
    revoked_at: datetime | None


# Refusals that also end the sign-in: someone else may have the token, or the person may not go on.
ENDS_THE_SIGN_IN = frozenset({"reuse", "account_changed", "kill_switch", "idp_refused"})


def _why_refused(token: _Token, user: users.UserRecord | None, scope: killswitch.Scope) -> str | None:
    """What our own record says against this token, or None: then Keycloak is asked."""
    now = _now()
    if token.revoked_at is not None:
        return "session_revoked"
    if token.used_at is not None:
        return "reuse"
    if not users.allowed(user, scope.tenant, token.session_role):
        return "account_changed"
    if killswitch.token_revoked(scope, token_id=None, issued_at=int(token.issued_at.timestamp())) is not None:
        return "kill_switch"
    if now >= token.session_end:
        return "session_expired"
    return "expired" if now >= token.expires_at else None


def _exchange(conn, refresh_token: str, token: _Token,
              scope: killswitch.Scope) -> tuple[Issued | None, str | None]:
    """Marks the token used and gets the next pair from Keycloak. Returns (the pair, None) or (None, why not)."""
    conn.execute("UPDATE refresh_tokens SET used_at = clock_timestamp() WHERE token_hash = %s",
                 (_hash(refresh_token),))
    try:
        tokens = keycloak.refresh(refresh_token)  # IdpUnavailable: rolled back, the token stays unused
    except (keycloak.IdpRefused, keycloak.InvalidToken) as exc:
        logfire.warn("Keycloak refused a refresh: {error}", error=safe_error(exc), user=scope.user, tenant=scope.tenant)
        return None, "idp_refused"
    c = tokens.claims
    if (c.sid, c.sub, c.tenant, c.role) != (token.session_id, scope.user, scope.tenant, token.session_role):
        return None, "account_changed"  # Keycloak now says another tenant or role
    return _record(conn, tokens, token.session_end), None


def _report_refusal(reason: str, token: _Token, scope: killswitch.Scope) -> None:
    detail = {"session_id": token.session_id, "reason": reason}
    if reason == "reuse":
        # "family", because Logfire hides whatever is named "session"
        logfire.warn("refresh token reused: sign-in {family} of {user}@{tenant} revoked", family=token.session_id,
                     user=scope.user, tenant=scope.tenant)
        audit.record(scope, "auth.refresh_reuse", detail | {"used_at": token.used_at.isoformat()}, required=False)
    else:
        logfire.info("refresh refused: {reason}", reason=reason, user=scope.user, tenant=scope.tenant)
        audit.record(scope, "auth.refresh_refused", detail, required=False)


def rotate(refresh_token: str) -> Issued:
    """Uses a refresh token once: marks it used, asks Keycloak for the next pair and records it; or raises
    RefreshRefused (and revokes the family when the token was reused, the account changed, a kill switch covers
    it, or Keycloak refused it). keycloak.IdpUnavailable passes through with nothing changed."""
    token_hash = _hash(refresh_token)
    owner = _owner(token_hash)
    if owner is None:
        raise RefreshRefused("unknown")  # not one the API handed out: Keycloak is not even asked
    tenant, username = owner
    user = users.get_user(username)
    # RLS needs a role; take the account's current one (the session's role is compared below).
    scope = killswitch.Scope(tenant, user.role if user else "customer", username)
    with db.scoped_connection(scope) as conn:
        # FOR UPDATE: two refreshes with the same token queue here; the second one sees used_at and is a reuse.
        row = conn.execute("""
            SELECT t.session_id, t.issued_at, t.expires_at, t.used_at, s.role, s.expires_at, s.revoked_at
            FROM refresh_tokens t JOIN refresh_sessions s ON s.id = t.session_id
            WHERE t.token_hash = %s FOR UPDATE OF t, s""", (token_hash,)).fetchone()
        if row is None:
            raise RefreshRefused("unknown")
        token = _Token(*row)
        issued, refused = None, _why_refused(token, user, scope)
        if refused is None:
            issued, refused = _exchange(conn, refresh_token, token, scope)
        if refused in ENDS_THE_SIGN_IN:
            _revoke(conn, token.session_id, refused)
    # The transaction above is committed (a revocation sticks) before anything is raised.
    if refused is not None:
        if refused in ENDS_THE_SIGN_IN and refused != "idp_refused":
            keycloak.logout(refresh_token)  # end the Keycloak session too; the token is genuine (its hash matched)
        _report_refusal(refused, token, scope)
        raise RefreshRefused(refused)
    audit.record(scope, "auth.refresh", {"session_id": token.session_id, "token_id": str(issued.claims.jti),
                                         "expires": issued.claims.exp})
    return issued


def sign_out(refresh_token: str) -> bool:
    """Revokes the family of this refresh token here and ends its Keycloak session. False when the token is
    unknown (the API answers the same)."""
    token_hash = _hash(refresh_token)
    owner = _owner(token_hash)
    if owner is None:
        return False
    tenant, username = owner
    user = users.get_user(username)
    scope = killswitch.Scope(tenant, user.role if user else "customer", username)
    rows = db.scoped_rows(scope, """
        UPDATE refresh_sessions SET revoked_at = clock_timestamp(), revoked_reason = 'sign_out'
        WHERE id = (SELECT session_id FROM refresh_tokens WHERE token_hash = %s) AND revoked_at IS NULL
        RETURNING id""", (token_hash,))
    keycloak.logout(refresh_token)
    if rows:
        audit.record(scope, "auth.sign_out", {"session_id": rows[0][0]}, required=False)
    return True


def session_revoked(scope, session_id: str | None) -> str | None:
    """Why the access token's sign-in no longer counts here (its revoked_reason, or "unknown" when the API never
    opened it), else None. Every Keycloak access token has a sid (keycloak.verify_access_token requires it)."""
    if not session_id:
        return "unknown"
    rows = db.scoped_rows(scope, "SELECT revoked_reason FROM refresh_sessions WHERE id = %s", (session_id,))
    if not rows:
        return "unknown"
    return rows[0][0]


def may_not_act(ctx) -> str | None:
    """Why the app may do nothing more in this person's name, else None. Asked before each tool token and when a team
    lead answers, which can be hours after the person's own token was checked. Signing out, or a sign-in that ran out,
    is no reason: a request that waits for a team lead outlives both. A run without a sign-in is one that somebody
    started on the server itself (services/eval, services/ingest): the API's tokens all name theirs."""
    if not users.allowed(users.get_user(ctx.user), ctx.tenant, ctx.role):
        return "the account is closed or has changed"
    if ctx.session_id and session_revoked(ctx, ctx.session_id) in ("reuse", "account_changed", "kill_switch",
                                                                      "unknown"):
        return "the sign-in was ended because someone else may have it, or the account changed"
    return None
