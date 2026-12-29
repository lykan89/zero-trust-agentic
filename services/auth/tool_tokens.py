"""Downscoped tool tokens: OAuth 2.0 Token Exchange (RFC 8693) for the tool gateway (iteration 5).

The user's access token (issued by Keycloak; audience zta-api, 5 minutes, every tool their role has) never
reaches a tool.
For each tool call the agent exchanges it for a tool token that is good for one thing:

    aud    zta-tools/<server>: the one MCP server that serves the tool (kb-search, tickets, email,
           code-runner; services/mcp_servers/), never the API and never another tool server
    scope  "tool:<name>": exactly one tool, and only one the user's role may use (OPA tools_for)
    exp    60 seconds (TOOL_TOKEN_TTL_SECONDS)
    act    {"sub": "support-assistant"}: the agent acts for sub (the user), RFC 8693 delegation
    client_id   the agent's Client ID Metadata Document URL (CIMD, MCP 2026-07-28 prefers it to dynamic
                client registration)
    parent_jti, parent_iat  the access token it came from and when that was issued, so a kill switch that revokes that
                token also stops every tool token made from it (the gateway checks)
    approval    for an approved call: the id of its approval grant (services/approval_grants.py), else empty
    args        the SHA-256 of the call's canonical arguments. Every tool server refuses any others. The email server or
                the gateway uses the grant up, so an approval works once.
                Empty in a token from POST /oauth/token for a person's own program. Such a token is only good for
                kb_search and ticket_read, and the other three servers refuse it
    scope_proof  for the kb-search, tickets and web servers: Postgres's own signed note of tenant, role, user and
                server. Their database logins do nothing without it, so they can't name another company (seed/020, 023,
                ADR 0029)
    gateway_proof  the same note for the gateway's login, which reads the kill switches and adds the audit row
                (seed/023, ADR 0034)

A stolen tool token reaches one tool for a minute; a stolen access token reaches no tool directly, because
the gateway accepts only aud=zta-tools; a tool token is refused by the API for the same reason.

This is the token service's side (services/token_service/, ADR 0037); everybody else asks through its client.py.
Two ways in, one function (mint):
- exchange_for(asked, tool), for the agent's own calls. asked shows a run ticket (services/auth/tickets.py): the person
  who is there, checked by the token service itself. The account, the sign-in and the kill switch are looked at again
  for every token. The one case where the ticket is somebody else's: a team lead approved an email, and the run goes on
  in the name of the person who asked. Then that very email is all there is a token for.
- POST /oauth/token, the RFC 8693 endpoint for other clients: grant_type
  urn:ietf:params:oauth:grant-type:token-exchange, subject_token (an access token), audience zta-tools,
  scope tool:<name>, client_id (a trusted CIMD URL). It never issues an approval: a tool that needs
  approval only gets a token from inside an approved run.
  Two clients are known. The support assistant's presents a person's access token. web-researcher's
  (.../oauth-client/web-researcher.json) presents the delegation token it was handed (services/auth/agent_tokens.py)
  and gets a web_search token for the same person and the same question, nothing else. So the researcher needs no
  signing key, and it never sees an access token.
Tool tokens are signed with the token service's Ed25519 key (GET /.well-known/jwks.json); access tokens are Keycloak's.
"""
from __future__ import annotations

import time
import uuid
from typing import Any

import jwt
from pydantic import SecretStr

from services import approval_grants, config, db, killswitch, mcp_servers as servers, policy

from . import agent_tokens, keycloak, refresh, tickets, tokens, users
from .models import SecurityContext
from .tickets import ExchangeRefused

GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
OWN_PROGRAM = "external-client"   # the agent in a token that a person's own program fetched (policy/data.json)
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"


RESEARCHER = "web-researcher"


def researcher_client_id() -> str:
    return f"{config.API_URL.rstrip('/')}/.well-known/oauth-client/{RESEARCHER}.json"


def researcher_metadata() -> dict[str, Any]:
    """web-researcher's Client ID Metadata Document (served at its own client_id URL)."""
    return {
        "client_id": researcher_client_id(), "client_name": "Web researcher (zero-trust-agentic)",
        "client_uri": config.API_URL, "grant_types": [GRANT_TYPE], "token_endpoint_auth_method": "none",
        "scope": " ".join(f"tool:{t}" for t in policy.agent_tools(RESEARCHER)), "software_id": "zta-web-researcher",
    }


def client_metadata() -> dict[str, Any]:
    """The support assistant's Client ID Metadata Document (served at its own client_id URL)."""
    return {
        "client_id": config.AGENT_CLIENT_ID,
        "client_name": "Support assistant (zero-trust-agentic)",
        "client_uri": config.API_URL,
        "grant_types": [GRANT_TYPE],
        "token_endpoint_auth_method": "none",  # in-process today; private_key_jwt once it runs as its own service
        "scope": " ".join(f"tool:{t}" for t in _all_tools()),
        "software_id": "zta-support-assistant",
    }


def authorization_server_metadata() -> dict[str, Any]:
    """RFC 8414 metadata, so clients find the token endpoint and know CIMD client ids are accepted."""
    base = config.API_URL.rstrip("/")
    return {"issuer": config.JWT_ISSUER, "token_endpoint": f"{base}/oauth/token", "jwks_uri": f"{base}/.well-known/jwks.json",
            "grant_types_supported": [GRANT_TYPE], "token_endpoint_auth_methods_supported": ["none"],
            "client_id_metadata_document_supported": True, "scopes_supported": [f"tool:{t}" for t in _all_tools()],
            "authorization_response_iss_parameter_supported": True}


def _all_tools() -> list[str]:
    try:
        return policy.tool_names()
    except policy.PolicyUnavailable:
        return []


def _trusted_client(client_id: str) -> None:
    """Only clients whose metadata document we know. A real authorization server fetches the CIMD URL
    (https only, size and time limits) and caches it; this one serves the two clients it trusts itself."""
    if client_id not in (config.AGENT_CLIENT_ID, researcher_client_id()):
        raise ExchangeRefused("invalid_client", "Unknown client_id: only our own agents' metadata URLs are trusted.")
    if GRANT_TYPE not in client_metadata()["grant_types"]:
        raise ExchangeRefused("unauthorized_client", "This client may not use token exchange.")


def mint(*, user: str, tenant: str, role: str, agent_id: str, parent_jti: str, tool: str,
         parent_iat: float | None = None, approval: str | None = None, args_sha256: str | None = None,
         client_id: str | None = None) -> tuple[str, dict]:
    """parent_iat: when the person's access token was issued. The gateway asks the kill switch with it, as this service
    has just done, so a switch that was pressed and lifted between the two looks still counts (B-185)."""
    # Downscoping: never a tool the role does not have. For a tool that belongs to an agent and to no role, the role
    # must have the tool a person starts that agent with (web_search: research).
    if policy.agent_only_tools().get(tool, tool) not in policy.tools_for(role):
        raise ExchangeRefused("invalid_scope", f"Your role ({role}) may not use {tool}.")
    if tool not in policy.agent_tools(agent_id):  # iteration 8: nor one the agent does not have
        raise ExchangeRefused("invalid_scope", f"The agent {agent_id} may not use {tool}.")
    server = servers.server_for(tool)
    if server is None:
        raise ExchangeRefused("invalid_scope", f"No tool server serves {tool}.")
    now = int(time.time())
    claims = {"iss": config.JWT_ISSUER, "aud": server.audience, "sub": user, "tenant": tenant,
              "role": role, "scope": f"tool:{tool}", "act": {"sub": agent_id}, "client_id": client_id or config.AGENT_CLIENT_ID,
              "parent_jti": str(parent_jti), "approval": approval or "", "args": args_sha256 or "", "iat": now, "nbf": now,
              "exp": now + config.TOOL_TOKEN_TTL_SECONDS, "jti": str(uuid.uuid4())}
    if parent_iat is not None:
        claims["parent_iat"] = int(parent_iat)
    person, seconds = killswitch.Scope(tenant, role, user), config.TOOL_TOKEN_TTL_SECONDS + tokens.LEEWAY_SECONDS
    claims["gateway_proof"] = db.scope_proof(person, "gateway", seconds)
    if server.scope_proof:
        claims["scope_proof"] = db.scope_proof(person, server.name, seconds)
    token = jwt.encode(claims, tokens._private_key(), algorithm=tokens.ALGORITHM,
                       headers={"kid": tokens.key_id(), "typ": "at+jwt"})
    return token, claims


def exchange_for(asked, tool: str, approval: str | None = None, args_sha256: str | None = None) -> str:
    """The agent's exchange: a run ticket (asked.ticket) for a one-tool, one-minute token in the name of asked.user."""
    _trusted_client(config.AGENT_CLIENT_ID)
    person = tickets.holder(asked)
    if asked.user != person.user:
        approver, person = person, tickets.absent(asked, person)
        if not approval_grants.approved_for(person, by=approver.user, approval_id=approval, tool=tool,
                                            args_sha256=args_sha256):
            raise ExchangeRefused("invalid_grant", "This run went on after a colleague's approval, and that is for one "
                                                   "action only. For anything else the person sends a new message.")
    token, _ = mint(user=person.user, tenant=person.tenant, role=person.role, agent_id=person.agent_id,
                    parent_jti=person.token_id, parent_iat=person.issued_at, tool=tool, approval=approval,
                    args_sha256=args_sha256)
    return token


def _access_token(token: str) -> SecurityContext:
    """The person whose access token this is, checked as at the API's edge: Keycloak's signature, the account, the
    sign-in and the kill switch."""
    try:
        claims = keycloak.verify_access_token(token)
    except keycloak.InvalidToken as exc:
        raise ExchangeRefused("invalid_grant", f"The subject token is not valid: {exc}") from exc
    except keycloak.IdpUnavailable as exc:
        raise ExchangeRefused("temporarily_unavailable", "The identity provider cannot be reached.") from exc
    scope = killswitch.Scope(claims.tenant, claims.role, claims.sub)
    if not users.allowed(users.get_user(claims.sub), claims.tenant, claims.role):
        raise ExchangeRefused("invalid_grant", "The subject token's account is disabled or has changed.")
    if refresh.session_revoked(scope, claims.sid) is not None:
        raise ExchangeRefused("invalid_grant", "The subject token's sign-in has ended.")
    if killswitch.token_revoked(scope, token_id=claims.jti, issued_at=claims.iat) or killswitch.blocking(scope):
        raise ExchangeRefused("invalid_grant", "The subject token was revoked by the kill switch.")
    return SecurityContext.from_claims(claims)


def exchange_ticket(access_token: str) -> tuple[SecretStr, int]:
    """A run ticket for a person's own access token, and how many seconds it lasts."""
    return tickets.issue(_access_token(access_token)), tickets.TTL_SECONDS


def exchange_http(form: dict[str, str]) -> dict[str, Any]:
    """POST /oauth/token. Returns the RFC 8693 response or raises ExchangeRefused."""
    if form.get("grant_type") != GRANT_TYPE:
        raise ExchangeRefused("unsupported_grant_type", "Only token exchange is supported.")
    _trusted_client(form.get("client_id", ""))
    if form.get("subject_token_type") not in (ACCESS_TOKEN_TYPE, JWT_TOKEN_TYPE):
        raise ExchangeRefused("invalid_request", "subject_token_type must be an access token.")
    scopes = form.get("scope", "").split()
    if len(scopes) != 1 or not scopes[0].startswith("tool:"):
        raise ExchangeRefused("invalid_scope", "Ask for exactly one scope, tool:<name>.")
    tool = scopes[0].removeprefix("tool:")
    server = servers.server_for(tool)
    audience = form.get("audience", config.TOOL_TOKEN_AUDIENCE)
    # "zta-tools" (any tool server: the token gets the right one) or exactly the tool's own server
    if audience != config.TOOL_TOKEN_AUDIENCE and (server is None or audience != server.audience):
        raise ExchangeRefused("invalid_target", f"Tokens are only issued for {config.TOOL_TOKEN_AUDIENCE}/<the tool's server>.")
    if form["client_id"] == researcher_client_id():
        token, minted = _for_researcher(form.get("subject_token", ""), tool)
        return _answer(token, minted)
    person = _access_token(form.get("subject_token", ""))
    if tool in policy.needs_approval():
        raise ExchangeRefused("invalid_scope", f"{tool} needs an approved request; it is only issued inside a run.")
    token, minted = mint(user=person.user, tenant=person.tenant, role=person.role, agent_id=OWN_PROGRAM,
                         parent_jti=str(person.token_id), parent_iat=person.issued_at.timestamp(), tool=tool,
                         client_id=form.get("client_id"))
    return _answer(token, minted)


def _for_researcher(delegation_token: str, tool: str) -> tuple[str, dict]:
    """web-researcher's exchange: the delegation token it was handed, for a token of its one tool. The person, the
    question's digest and the approval are the delegation token's; the researcher chooses nothing."""
    try:
        claims = agent_tokens.verify(delegation_token, RESEARCHER)
    except agent_tokens.InvalidAgentToken as exc:
        raise ExchangeRefused("invalid_grant", f"The subject token is not valid: {exc}") from exc
    scope = killswitch.Scope(claims["tenant"], claims["role"], claims["sub"])
    if not users.allowed(users.get_user(claims["sub"]), claims["tenant"], claims["role"]):
        raise ExchangeRefused("invalid_grant", "The subject token's account is disabled or has changed.")
    if (killswitch.token_revoked(scope, token_id=claims["parent_jti"], issued_at=claims.get("parent_iat", claims["iat"]))
            or killswitch.blocking(scope)):
        raise ExchangeRefused("invalid_grant", "The subject token was revoked by the kill switch.")
    return mint(user=claims["sub"], tenant=claims["tenant"], role=claims["role"], agent_id=RESEARCHER,
                parent_jti=claims["parent_jti"], parent_iat=claims.get("parent_iat", claims["iat"]), tool=tool,
                approval=claims.get("approval"),
                args_sha256=claims.get("args"), client_id=researcher_client_id())


def _answer(token: str, minted: dict) -> dict[str, Any]:
    return {"access_token": token, "issued_token_type": ACCESS_TOKEN_TYPE, "token_type": "Bearer",
            "expires_in": minted["exp"] - minted["iat"], "scope": minted["scope"]}


class InvalidToolToken(Exception):
    pass


def verify(token: str, audience: str | None = None) -> dict[str, Any]:
    """A tool token's claims, or InvalidToolToken: signature, algorithm, issuer, expiry, and the audience: exactly
    `audience` (a tool server checks its own), or with None any tool server's (the gateway, which then checks
    that it is the audience of the server the request goes to)."""
    accepted = [audience] if audience else sorted(servers.audiences())
    try:
        claims = jwt.decode(token, tokens.public_key(), algorithms=[tokens.ALGORITHM], audience=accepted,
                            issuer=config.JWT_ISSUER, leeway=tokens.LEEWAY_SECONDS,
                            options={"require": ["iss", "aud", "sub", "exp", "iat", "jti", "scope", "parent_jti"]})
    except jwt.ExpiredSignatureError as exc:
        raise InvalidToolToken("tool token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise InvalidToolToken(f"invalid tool token: {type(exc).__name__}") from exc
    if claims["exp"] - claims["iat"] > config.TOOL_TOKEN_TTL_SECONDS + 1:
        raise InvalidToolToken("tool token lives too long")
    for key in ("tenant", "role"):
        if not isinstance(claims.get(key), str) or not claims[key]:
            raise InvalidToolToken(f"tool token has no {key}")
    return claims
