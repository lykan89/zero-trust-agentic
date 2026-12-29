"""What every tool server does first: verify the tool token again, for its own audience only.

The gateway already checked the token, the kill switch and OPA. A tool server trusts none of that: it verifies
the token's signature, issuer, expiry and audience (its own: a token for another server is refused), and that
the scope names this tool. Identity (tenant, role, user) comes from the token, never from the arguments. The token
also names the arguments it was made for, by their digest, and every tool server compares them with the ones it got.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_headers

from services import approval_grants
from services.auth import tool_tokens

from . import SERVERS


@dataclass(frozen=True)
class ToolCaller:
    """Who a tool runs for, from the verified tool token (a db.Scope)."""
    tenant: str
    role: str
    user: str
    agent_id: str
    approval: str
    args_sha256: str
    token_id: str
    scope_proof: str = field(default="", repr=False)   # what Postgres asks this login for (seed/020)


def caller(server: str, tool: str) -> ToolCaller:
    auth = get_http_headers(include={"authorization"}).get("authorization", "")
    scheme, _, token = auth.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise ToolError("No tool token.")
    try:
        claims = tool_tokens.verify(token, audience=SERVERS[server].audience)
    except tool_tokens.InvalidToolToken as exc:
        raise ToolError(f"Refused: {exc}.") from exc
    if f"tool:{tool}" not in str(claims.get("scope", "")).split():
        raise ToolError(f"Refused: this tool token is not for {tool}.")
    return ToolCaller(tenant=claims["tenant"], role=claims["role"], user=claims["sub"],
                      agent_id=str((claims.get("act") or {}).get("sub", "")), approval=str(claims.get("approval", "")),
                      args_sha256=str(claims.get("args", "")), token_id=str(claims["jti"]),
                      scope_proof=str(claims.get("scope_proof", "")))


def same_arguments(who: ToolCaller, tool: str, args: dict[str, str]) -> None:
    """Refuses a call with other arguments than the token was made for (B-272). Only a token that a person's own program
    fetched itself (POST /oauth/token) names none: that program asks before it knows the question."""
    if not who.args_sha256 and who.agent_id == tool_tokens.OWN_PROGRAM:
        return
    if who.args_sha256 != approval_grants.args_digest(tool, args):
        raise ToolError("Refused (args_mismatch): the tool token was not made for these arguments.")


def http_app(mcp):
    """Streamable HTTP, stateless, JSON responses (MCP 2026-07-28; no server-sent events needed)."""
    return mcp.http_app(path="/mcp", stateless_http=True, json_response=True)
