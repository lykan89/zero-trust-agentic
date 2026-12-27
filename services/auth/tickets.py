"""Run tickets: whoever wants a token has to show that a person is there (ADR 0037).

The API's word for who asks is not enough. It has to show a ticket: a short JWT that the token service
(services/token_service/) gives for a person's own access token from Keycloak, which it has checked itself. The API gets
one at the start of every run and shows it for each token, note and approval.

    aud          zta-token-service: no tool server, no agent and no API accepts a ticket
    sub, tenant, role, act   the person in the access token, and the agent that works for them
    parent_jti, parent_iat, sid   that access token and its sign-in, for the kill switch
    exp          10 minutes. An access token lasts 5, and a run may take 3 (policy/data.json, budgets)

A ticket says who was there, not what may be done: the account, the sign-in and the kill switch are looked at again
each time it is shown (holder). It lives in memory only (SecurityContext.ticket): in no checkpoint, queue, log or trace.
Signed with the same Ed25519 key as the tokens it is good for, so only the token service can make one.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any

import jwt
from pydantic import SecretStr

from services import config, killswitch

from . import refresh, tokens
from .models import AGENT_ID

AUDIENCE = "zta-token-service"
TTL_SECONDS = 600
NO_TICKET = "No run ticket: nobody who is signed in asked for this."


class ExchangeRefused(Exception):
    """No token: RFC 6749 error code and description. The description may be shown."""

    def __init__(self, error: str, description: str):
        super().__init__(description)
        self.error, self.description = error, description


@dataclass(frozen=True)
class Person:
    """Who something is done for: what row-level security, the kill switch and refresh.may_not_act() want to know."""
    tenant: str
    role: str
    user: str
    token_id: str
    issued_at: float | None = None
    session_id: str | None = None
    agent_id: str = AGENT_ID


def issue(ctx, seconds: int = TTL_SECONDS) -> SecretStr:
    """A ticket for ctx, whose sign-in the caller has checked. Needs the signing key: outside the token service only the
    tools that somebody starts on the server itself have it (services/eval, services/ingest, the tests)."""
    now = int(time.time())
    issued = getattr(ctx, "issued_at", None)
    claims = {"iss": config.JWT_ISSUER, "aud": AUDIENCE, "sub": ctx.user, "tenant": ctx.tenant, "role": ctx.role,
              "act": {"sub": ctx.agent_id}, "parent_jti": str(ctx.token_id), "sid": ctx.session_id,
              "parent_iat": issued.timestamp() if issued else None,
              "iat": now, "nbf": now, "exp": now + seconds, "jti": str(uuid.uuid4())}
    return SecretStr(jwt.encode({k: v for k, v in claims.items() if v is not None}, tokens._private_key(),
                                algorithm=tokens.ALGORITHM, headers={"kid": tokens.key_id(), "typ": "ticket+jwt"}))


def with_ticket(ctx):
    """ctx with a ticket made on this machine (see issue)."""
    return ctx.model_copy(update={"ticket": issue(ctx)})


def _read(ticket: str) -> dict[str, Any]:
    try:
        claims = jwt.decode(ticket, tokens.public_key(), algorithms=[tokens.ALGORITHM], audience=AUDIENCE,
                            issuer=config.JWT_ISSUER, leeway=tokens.LEEWAY_SECONDS,
                            options={"require": ["iss", "aud", "sub", "exp", "iat", "jti", "tenant", "role", "act",
                                                 "parent_jti"]})
    except jwt.ExpiredSignatureError as exc:
        raise ExchangeRefused("invalid_grant", "The run ticket is too old. Send a new message.") from exc
    except jwt.InvalidTokenError as exc:
        raise ExchangeRefused("invalid_grant", f"Not a run ticket ({type(exc).__name__}).") from exc
    return claims


def check(person: Person) -> Person:
    """The person, if the app may still do something in their name; else ExchangeRefused."""
    if reason := refresh.may_not_act(person):
        raise ExchangeRefused("invalid_grant", f"No token: {reason}.")
    revoked = killswitch.token_revoked(person, token_id=person.token_id, issued_at=person.issued_at)
    if revoked or killswitch.blocking(person):
        raise ExchangeRefused("invalid_grant", "The subject token was revoked by the kill switch.")
    return person


def holder(asked) -> Person:
    """Who is there: the person of asked.ticket, whatever else `asked` says. Checked now, not when it was made."""
    if asked.ticket is None:
        raise ExchangeRefused("invalid_grant", NO_TICKET)
    claims = _read(asked.ticket.get_secret_value())
    return check(Person(tenant=claims["tenant"], role=claims["role"], user=claims["sub"],
                        token_id=claims["parent_jti"], issued_at=claims.get("parent_iat"),
                        session_id=claims.get("sid"), agent_id=claims["act"]["sub"]))


def owner(asked) -> Person:
    """The same, and it must be the person `asked` names: somebody else's ticket is refused. A name belongs to one
    person in all companies together (app_users), and the company is always the ticket's."""
    person = holder(asked)
    if person.user != asked.user:
        raise ExchangeRefused("invalid_grant", "This run's own person is not there. They can go on with a new message.")
    return person


def absent(asked, there: Person) -> Person:
    """The person `asked` names, in whose name a run goes on after `there`, a colleague, has approved something. The
    name, the role and the token the run began with are the API's word; the directory and the kill switch are asked
    again. The company is the ticket's, so the directory refuses the name of somebody in another one."""
    return check(Person(tenant=there.tenant, role=asked.role, user=asked.user, token_id=str(asked.token_id),
                        issued_at=asked.issued_at.timestamp() if asked.issued_at else None,
                        session_id=asked.session_id, agent_id=there.agent_id))
