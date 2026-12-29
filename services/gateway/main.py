"""The tool gateway (iteration 5): the only way to a tool.

    agent --(tool token, MCP 2026-07-28)--> gateway --> the tool's own MCP server (services/mcp_servers/)
                                                         kb-search | tickets | email | code-runner

Before it forwards a request the gateway checks, in this order, and refuses with a JSON-RPC error:

1. the path and method: only POST /mcp (GET /health answers for monitoring);
2. the tool token (Authorization: Bearer): signature, audience zta-tools/<server> (an access token for the
   API is refused here, and a tool token is refused by the API), expiry (60 seconds), issuer -> 401; and the
   audience must be the server that serves the tool named in Mcp-Name: a kb-search token replayed at the email
   server is refused -> 401;
3. the MCP headers of spec 2026-07-28: MCP-Protocol-Version must be 2026-07-28, Mcp-Method and Mcp-Name must
   be there (the MCP server then refuses a body that does not match them, so the decision below is about the
   call that really runs) -> 400;
4. the kill switch: a kill on the user, their organisation, or the access token the tool token was made
   from (parent_jti) stops the call, even if the tool token itself is still within its minute -> 403;
5. OPA (policy rule `gateway`): only tools/call, a known tool, one the role has, named in the token's scope,
   and for send_email an approval id in the token -> 403;
6. the tool manifest (iteration 6, F11): the server's tools/list entry for the tool must match the signed
   release manifest (services/gateway/manifests.py); a changed description or schema -> 403 "tool_manifest";
7. the approval in the token, if there is one: it is used up here, right before the call, so a token that is sent again
   does nothing (B-155) -> 403. Only the email server uses its approval up itself, with the email in front of it.

Every decision, allowed or not, goes to the audit log (gateway.decision) with the tool token's id and its
parent's, never the arguments. It fails closed: a call whose decision cannot be recorded is refused (503) and
never reaches a tool. The MCP server checks the token again (defence in depth).

Run on its own (the cloud), it verifies tool tokens with the public key alone (JWT_PUBLIC_KEY_PATH: it cannot sign
one) and uses its own Vault identity (VAULT_IDENTITY=gateway) to read the kill switches and
append audit rows, only for the person of the request (Postgres wants the note in the token's claim gateway_proof,
seed/023), and to use up an approval whose id it was given (seed/024). Nothing else.

Routing: one MCP server per tool, picked by the Mcp-Name header. Each runs inside this process
as its own ASGI app, or as its own process when MCP_<SERVER>_URL is set (then the request is forwarded to it
over HTTP, the same bytes).

The API starts this gateway inside its own process when TOOL_GATEWAY_URL is empty (services/gateway/client.py).
To run it on its own:

    uvicorn services.gateway.main:app --host 127.0.0.1 --port 8510
    # and in .env: TOOL_GATEWAY_URL=http://localhost:8510/mcp
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

import anyio
import logfire

import contextlib

import httpx

from services import approval_grants, audit, config, integrity, killswitch, log_privacy, mcp_servers, policy
from services.auth import tool_tokens
from services.observability import Standalone

from . import manifests

PROTOCOL_VERSION = "2026-07-28"


@dataclass(frozen=True)
class Caller:
    """The verified tool token, as the audit log and the kill switch want it."""
    tenant: str
    role: str
    user: str
    agent_id: str
    approval: str = ""      # the id of the approval grant, and
    args_sha256: str = ""   # the digest of the arguments it is for
    scope_proof: str = field(default="", repr=False)   # what Postgres asks this login for (seed/023)


def _headers(scope) -> dict[str, str]:
    return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}


async def _send_json(send, status: int, body: dict[str, Any], extra: list[tuple[bytes, bytes]] = ()) -> None:
    raw = json.dumps(body).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode()),
                            *extra]})
    await send({"type": "http.response.body", "body": raw})


def _rpc_error(code: int, message: str, data: dict | None = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if data:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": None, "error": error}


def _check(headers: dict[str, str]) -> tuple[int, dict, Caller | None, dict]:
    """The gateway's decision (runs in a worker thread: the kill switch and OPA are blocking calls).
    Returns (http status, response body if refused, caller, audit detail); status 0 means forward."""
    scheme, _, token = headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        return 401, _rpc_error(-32001, "A tool token is needed (Authorization: Bearer)."), None, {}
    try:
        claims = tool_tokens.verify(token)
    except tool_tokens.InvalidToolToken as exc:
        return 401, _rpc_error(-32001, f"Refused: {exc}."), None, {}
    caller = Caller(tenant=claims["tenant"], role=claims["role"], user=claims["sub"],
                    agent_id=str((claims.get("act") or {}).get("sub", "")),
                    approval=str(claims.get("approval", "")), args_sha256=str(claims.get("args", "")),
                    scope_proof=str(claims.get("gateway_proof", "")))
    method, name = headers.get("mcp-method", ""), headers.get("mcp-name", "")
    detail = {"method": method[:64], "tool": name[:64], "token": claims["jti"], "parent": claims["parent_jti"],
              "client_id": str(claims.get("client_id", ""))[:200]}
    server = mcp_servers.server_for(name)
    if server is not None and claims["aud"] != server.audience:
        detail |= {"verdict": "deny", "rule": "audience", "server": server.name}
        return 401, _rpc_error(-32001, f"Refused: this tool token is for {claims['aud']}, not {server.audience}."), \
            caller, detail
    if server is not None:
        detail["server"] = server.name
    if headers.get("mcp-protocol-version") != PROTOCOL_VERSION:
        detail |= {"verdict": "deny", "rule": "protocol_version"}
        return 400, _rpc_error(-32600, f"MCP-Protocol-Version must be {PROTOCOL_VERSION}."), caller, detail
    if not method or not name:
        detail |= {"verdict": "deny", "rule": "mcp_headers"}
        return 400, _rpc_error(-32600, "Mcp-Method and Mcp-Name headers are required."), caller, detail
    issued_at = claims.get("parent_iat", claims["iat"])   # of the person's own token, not of this one (B-185)
    kill = (killswitch.token_revoked(caller, token_id=claims["parent_jti"], issued_at=issued_at)
            or killswitch.blocking(caller))
    if kill:
        detail |= {"verdict": "deny", "rule": "kill_switch", "kill": kill.get("id")}
        return 403, _rpc_error(-32003, f"Stopped by the kill switch (#{kill.get('id')})."), caller, detail
    decision = policy.gateway(method=method, name=name, role=caller.role, tenant=caller.tenant,
                              scope=str(claims.get("scope", "")).split(), approval=caller.approval,
                              agent=caller.agent_id)
    detail |= {"verdict": decision.verdict, "rule": decision.rule}
    if caller.approval:
        detail["approval"] = caller.approval[:80]
    if decision.verdict != "allow":
        return 403, _rpc_error(-32003, f"Refused by policy ({decision.rule}): {decision.reason}"), caller, detail
    return 0, {}, caller, detail


def _spend(server: mcp_servers.Server, caller: Caller, detail: dict) -> tuple[int, dict]:
    """Uses the token's approval up, unless there is none or the tool's own server does it. Returns (http status,
    response body) of a refusal, or (0, {}). The digest in the token is what was approved; the server refuses the call
    if the arguments it gets have another one."""
    if not caller.approval or server.spends_approval:
        return 0, {}
    # An agent's own tool runs on the approval of the tool that the person was asked about: web_search on research's.
    asked = policy.agent_only_tools().get(detail["tool"], detail["tool"])
    try:
        spent = approval_grants.spend(caller, approval_id=caller.approval, tool=asked, args_sha256=caller.args_sha256)
    except Exception as exc:  # noqa: BLE001 - Postgres, Vault or anything else: any failure to ask is the same failure
        logfire.error("gateway: an approval could not be checked: {error}", error=log_privacy.safe_error(exc))
        detail |= {"verdict": "deny", "rule": "approval_unavailable"}
        return 503, _rpc_error(-32603, "The approval could not be checked. No tool ran.")
    if spent == "ok":
        return 0, {}
    detail |= {"verdict": "deny", "rule": f"approval_{spent}"}
    return 403, _rpc_error(-32003, f"Refused (approval_{spent}): {approval_grants.REFUSALS.get(spent, spent)}. "
                                   "No tool ran.")


def _without_a_tool(scope) -> tuple[int, dict, list[tuple[bytes, bytes]]] | None:
    """The answer to a request that is no tool call (status, body, extra headers), or None: it is one."""
    path, method = scope.get("path", ""), scope["method"]
    if path == "/health" and method == "GET":
        servers = {name: server.url or "in-process" for name, server in mcp_servers.SERVERS.items()}
        return 200, {"status": "ok", "protocol": PROTOCOL_VERSION, "servers": servers}, []
    if path != "/mcp":
        return 404, _rpc_error(-32601, "Not found. The only endpoint is POST /mcp."), []
    if method != "POST":  # stateless: no GET stream, no DELETE session
        return 405, _rpc_error(-32601, "Only POST /mcp."), [(b"allow", b"POST")]
    return None


class Gateway:
    """A pure ASGI app in front of the tool servers: it decides on the headers, then hands the request, untouched,
    to the server of the tool named in Mcp-Name (in this process, or forwarded over HTTP)."""

    def __init__(self):
        self.inner = dict.fromkeys(mcp_servers.SERVERS)
        self._stack: contextlib.AsyncExitStack | None = None
        self._http: httpx.AsyncClient | None = None
        self._checked: dict[str, tuple[float, dict[str, str]]] = {}  # server -> (when, {tool: problem})
        self._reported: set[tuple[str, str]] = set()

    async def manifest_problem(self, server: mcp_servers.Server, tool: str) -> str | None:
        """Why this tool must not be called (its served definition is not the signed one), or None."""
        when, problems = self._checked.get(server.name, (0.0, {}))
        if time.monotonic() - when >= config.TOOL_MANIFEST_RECHECK_SECONDS or server.name not in self._checked:
            try:
                pins = integrity.mcp_pins(server.name)
                if server.url:
                    served = await manifests.fetch_tools(self._http, server.url)
                else:
                    served = await manifests.fetch_in_process(self._app(server))
                problems = manifests.compare(server.name, served, pins)
            except (integrity.IntegrityError, ValueError, httpx.HTTPError) as exc:
                problems = dict.fromkeys(server.tools,
                                         f"{server.name}: the tool manifest could not be checked ({exc})")
            self._checked[server.name] = (time.monotonic(), problems)
        problem = problems.get(tool)
        if problem is None:
            return None
        if (server.name, problem) not in self._reported:
            self._reported.add((server.name, problem))
            logfire.error("gateway: tool {tool} quarantined: {problem}", tool=tool, problem=problem)
        return None if not integrity.enforcing() else problem

    def _app(self, server: mcp_servers.Server):
        if self.inner.get(server.name) is None:
            self.inner[server.name] = server.http_app()
        return self.inner[server.name]

    async def _lifespan(self, receive, send):
        """Starts and stops each in-process server's own lifespan (FastMCP's session manager)."""
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                try:
                    self._stack = contextlib.AsyncExitStack()
                    for server in mcp_servers.SERVERS.values():
                        if not server.url:
                            app = self._app(server)
                            await self._stack.enter_async_context(app.router.lifespan_context(app))
                    self._http = httpx.AsyncClient(timeout=httpx.Timeout(60.0, connect=5.0), trust_env=False)
                except Exception as exc:  # pragma: no cover - start-up failure
                    await send({"type": "lifespan.startup.failed", "message": str(exc)})
                    return
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                if self._http is not None:
                    await self._http.aclose()
                if self._stack is not None:
                    await self._stack.aclose()
                await send({"type": "lifespan.shutdown.complete"})
                return

    async def _forward(self, server: mcp_servers.Server, scope, receive, send):
        """MCP_<SERVER>_URL set: the same request, over HTTP, to that server's own process."""
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        keep = ("authorization", "content-type", "accept", "mcp-protocol-version", "mcp-method", "mcp-name")
        headers = {k: v for k, v in _headers(scope).items() if k in keep}
        try:
            r = await self._http.post(server.url, content=body, headers=headers)
        except httpx.HTTPError as exc:
            return await _send_json(send, 502, _rpc_error(-32603, f"The {server.name} server is unreachable "
                                                                   f"({type(exc).__name__}). No tool ran."))
        await send({"type": "http.response.start", "status": r.status_code,
                    "headers": [(b"content-type", r.headers.get("content-type", "application/json").encode()),
                                (b"content-length", str(len(r.content)).encode())]})
        await send({"type": "http.response.body", "body": r.content})

    async def _decide(self, headers: dict[str, str]) -> tuple[int, dict]:
        """Every check of one call, and its audit row. Returns (http status, response body) of a refusal, or (0, {})."""
        status, body, caller, detail = await anyio.to_thread.run_sync(_check, headers)
        server = mcp_servers.server_for(headers.get("mcp-name", ""))
        if not status and server is not None:
            problem = await self.manifest_problem(server, headers.get("mcp-name", ""))
            if problem:
                detail |= {"verdict": "deny", "rule": "tool_manifest", "problem": problem[:300]}
                status, body = 403, _rpc_error(-32003, f"Refused (tool_manifest): {problem}. No tool ran.")
            else:
                status, body = await anyio.to_thread.run_sync(_spend, server, caller, detail)
        if caller is not None:
            try:  # fail closed: a call that cannot be recorded does not go through (a refusal is refused anyway)
                await anyio.to_thread.run_sync(lambda: audit.record(caller, "gateway.decision", detail,
                                                                    actor=caller.user, required=not status))
            except audit.AuditUnavailable:
                detail |= {"verdict": "deny", "rule": "audit_unavailable"}
                status, body = 503, _rpc_error(-32603, "The audit log is unavailable. No tool ran.")
        logfire.info("gateway {tool} -> {verdict}", tool=detail.get("tool", "?"),
                     verdict=detail.get("verdict", "unauthenticated"), rule=detail.get("rule"),
                     user=caller.user if caller else None, tenant=caller.tenant if caller else None)
        return status, body

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            await self._lifespan(receive, send)
        elif scope["type"] == "http":
            await self._answer(scope, receive, send)

    async def _answer(self, scope, receive, send):
        if (reply := _without_a_tool(scope)) is not None:
            return await _send_json(send, *reply)
        headers = _headers(scope)
        status, body = await self._decide(headers)
        server = mcp_servers.server_for(headers.get("mcp-name", ""))
        if not status and server is None:  # OPA only allows known tools, so this is a policy table without a server
            status, body = 404, _rpc_error(-32601, "No tool server serves this tool.")
        if status:
            return await _send_json(send, status, body)
        if server.url:
            return await self._forward(server, scope, receive, send)
        return await self._app(server)(scope, receive, send)


gateway = Gateway()   # the one the API runs inside its own process (services/gateway/client.py)
app = Standalone(gateway, "zta-gateway", continue_trace=True)
