"""Delegation tokens for agent-to-agent calls (iteration 8, OWASP ASI07; A2A protocol 1.0).

When the support assistant hands a task to another agent it never passes on the person's access token. It
exchanges it (the same idea as RFC 8693, done in-process) for a token that only that agent accepts:

    aud         zta-agents/<agent>        a token for web-researcher is refused by every other agent, the API
                                          and the tool gateway, and an access token is refused by web-researcher
    scope       skill:<skill>             one skill of that agent's (pinned) Agent Card
    act         {"sub": "support-assistant"}   who delegated (RFC 8693 actor)
    sub, tenant, role                     the person, unchanged: the other agent can never do more than they can
    args        SHA-256 of the question   the task the person's run was allowed to hand over: another question is
                                          refused by the agent and by the web tool server (ADR 0026)
    approval    the approval grant's id, if the person had to say yes; else empty
    parent_jti, parent_iat                the person's access token: the kill switch on it stops the other agent
    scope_proof  Postgres's signed note of the person, for the agent's own database login (seed/023, ADR 0034)
    exp         120 seconds

Who may delegate to whom is a table in OPA data (delegations): the support assistant to web-researcher, and
web-researcher to nobody, so a chain cannot grow. Made by the token service for the person of a run ticket (ADR 0037)
and signed with its Ed25519 key, like tool tokens; the API asks through services/token_service/client.py. The one thing
web-researcher can do with it is swap it for a web_search tool token (tool_tokens.exchange_http).
"""
from __future__ import annotations

import time
import uuid
from typing import Any

import jwt

from services import config, db, policy
from services.auth import tickets, tokens

AUDIENCE_PREFIX = "zta-agents"
TTL_SECONDS = 120
PROOF_SECONDS = 300   # longer than the token: the agent's last audit row comes after a search and its model's answer


class DelegationRefused(tickets.ExchangeRefused):
    """No token: this agent may not hand anything to that agent."""


class InvalidAgentToken(Exception):
    pass


def audience(agent: str) -> str:
    return f"{AUDIENCE_PREFIX}/{agent}"


def mint(asked, agent: str, skill: str, *, args_sha256: str, approval: str = "") -> tuple[str, dict[str, Any]]:
    """A delegation token for `agent` to do `skill` for the person of asked.ticket, with exactly these arguments."""
    person = tickets.owner(asked)
    if agent not in policy.delegations(person.agent_id):
        raise DelegationRefused("access_denied", f"{person.agent_id} may not delegate to {agent}")
    now = int(time.time())
    claims = {"iss": config.JWT_ISSUER, "aud": audience(agent), "sub": person.user, "tenant": person.tenant,
              "role": person.role, "scope": f"skill:{skill}", "act": {"sub": person.agent_id},
              "args": args_sha256, "approval": approval, "scope_proof": db.scope_proof(person, agent, PROOF_SECONDS),
              "parent_jti": person.token_id, "parent_iat": int(person.issued_at) if person.issued_at else now,
              "iat": now, "nbf": now, "exp": now + TTL_SECONDS, "jti": str(uuid.uuid4())}
    token = jwt.encode(claims, tokens._private_key(), algorithm=tokens.ALGORITHM,
                       headers={"kid": tokens.key_id(), "typ": "at+jwt"})
    return token, claims


def verify(token: str, agent: str) -> dict[str, Any]:
    """The claims of a delegation token for exactly this agent, or InvalidAgentToken."""
    try:
        claims = jwt.decode(token, tokens.public_key(), algorithms=[tokens.ALGORITHM], audience=audience(agent),
                            issuer=config.JWT_ISSUER, leeway=tokens.LEEWAY_SECONDS,
                            options={"require": ["iss", "aud", "sub", "exp", "iat", "jti", "scope", "parent_jti"]})
    except jwt.ExpiredSignatureError as exc:
        raise InvalidAgentToken("delegation token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise InvalidAgentToken(f"invalid delegation token: {type(exc).__name__}") from exc
    if claims["exp"] - claims["iat"] > TTL_SECONDS + 1:
        raise InvalidAgentToken("delegation token lives too long")
    for key in ("tenant", "role"):
        if not isinstance(claims.get(key), str) or not claims[key]:
            raise InvalidAgentToken(f"delegation token has no {key}")
    return claims
