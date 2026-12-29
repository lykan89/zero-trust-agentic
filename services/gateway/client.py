"""The agent's side of the tool gateway (iteration 5): one MCP tools/call per tool call, each with its own tool token.

    call_tool(ctx, "kb_search", {"query": "refunds"})  ->  {"text": ..., "artifact": ...}

For every call it:
1. asks the token service, with the run ticket in ctx, for a tool token good for this one tool for one minute
   (services/token_service/, RFC 8693). The token also carries the digest of the call's arguments and, for an
   approved call, its approval grant (services/approval_grants.py);
2. sends one stateless MCP 2026-07-28 request: no initialize, no session; the protocol version, client
   capabilities and client info ride in the request's _meta, and the Mcp-Method / Mcp-Name headers repeat
   the method and the tool's name so the gateway can decide on them;
3. returns the tool's structured result, or raises ToolCallFailed with the gateway's or the tool's reason
   (the graph turns that into an error ToolMessage for the model).

Where the gateway runs: TOOL_GATEWAY_URL if set (a separate process, e.g. http://localhost:8510/mcp);
empty, the gateway is started once inside this process on 127.0.0.1 and a free port. It is the same code
either way; only the network hop differs.
"""
from __future__ import annotations

import socket
import threading
import time
import uuid
from typing import Any

import httpx
from langgraph.config import get_config

from services import approval_grants, config
from services.auth.tickets import ExchangeRefused
from services.token_service import client as token_service

PROTOCOL_VERSION = "2026-07-28"
CLIENT_INFO = {"name": "zta-support-assistant", "version": "5"}


class ToolCallFailed(Exception):
    """The gateway refused the call, or the tool reported an error. The text is safe to show the model."""


_lock = threading.Lock()
_embedded: dict[str, Any] = {}
_client: httpx.Client | None = None


def _start_embedded() -> str:
    """Starts the gateway in a daemon thread on a free local port; returns its /mcp URL."""
    import uvicorn

    from services.gateway.main import gateway
    from services.observability import ContinuesTrace

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(ContinuesTrace(gateway), log_level="warning", lifespan="on",
                                           access_log=False))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, name="tool-gateway", daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started:
        if not thread.is_alive() or time.monotonic() > deadline:
            raise ToolCallFailed("The tool gateway did not start.")
        time.sleep(0.02)
    _embedded.update(server=server, thread=thread, port=port)
    return f"http://127.0.0.1:{port}/mcp"


def gateway_url() -> str:
    if config.TOOL_GATEWAY_URL:
        return config.TOOL_GATEWAY_URL
    with _lock:
        if "url" not in _embedded:
            _embedded["url"] = _start_embedded()
        return _embedded["url"]


def _http() -> httpx.Client:
    global _client
    with _lock:
        if _client is None:
            # trust_env=False: the gateway is on this machine or the private network, never through a proxy
            _client = httpx.Client(timeout=httpx.Timeout(60.0, connect=5.0), trust_env=False)
        return _client


def request_for(name: str, arguments: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any]]:
    """The headers (minus Authorization) and the JSON-RPC body of one stateless tools/call."""
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": PROTOCOL_VERSION, "Mcp-Method": "tools/call", "Mcp-Name": name}
    body = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "tools/call",
            "params": {"name": name, "arguments": arguments,
                       "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                                 "io.modelcontextprotocol/clientCapabilities": {},
                                 "io.modelcontextprotocol/clientInfo": CLIENT_INFO}}}
    return headers, body


def approved_grant(ctx, name: str, arguments: dict[str, Any], call_id: str) -> str:
    """The id of the live approval grant for this call with exactly these arguments, or ToolCallFailed."""
    grant = approval_grants.find(ctx, thread_id=_thread_id(), call_id=call_id, tool=name, args=arguments)
    if grant is None:
        raise ToolCallFailed("Not done: no approval matches this exact request (the arguments differ from what "
                             "was approved, or the approval was used or has expired).")
    return grant


def call_tool(ctx, name: str, arguments: dict[str, Any], approval: str | None = None) -> dict[str, Any]:
    """Runs one tool through the gateway for the person in ctx. Returns its structured result. approval: the id of
    the tool call the graph approved; the token then carries that call's approval grant for exactly these arguments
    (services/approval_grants.py), or no token is made."""
    grant = approved_grant(ctx, name, arguments, approval) if approval else None
    try:
        token = token_service.tool_token(ctx, name, approval=grant,
                                         args_sha256=approval_grants.args_digest(name, arguments))
    except ExchangeRefused as exc:
        raise ToolCallFailed(f"Refused: {exc.description}") from exc
    return call_with_token(token, name, arguments)


def call_with_token(token: str, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    """One tools/call with a tool token the caller already has (web-researcher: services/a2a/researcher.py)."""
    headers, body = request_for(name, arguments)
    headers["Authorization"] = f"Bearer {token}"
    try:
        response = _http().post(gateway_url(), headers=headers, json=body)
    except httpx.HTTPError as exc:
        raise ToolCallFailed(f"The tool gateway is unreachable ({type(exc).__name__}). No tool ran.") from exc
    try:
        reply = response.json()
    except ValueError as exc:
        raise ToolCallFailed(f"The tool gateway answered {response.status_code} without JSON.") from exc
    if "error" in reply:
        raise ToolCallFailed(str(reply["error"].get("message", "Refused by the tool gateway.")))
    result = reply.get("result") or {}
    if result.get("isError"):
        text = " ".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
        raise ToolCallFailed(text or f"{name} failed.")
    structured = result.get("structuredContent")
    if not isinstance(structured, dict):
        raise ToolCallFailed(f"{name} returned no structured result.")
    return structured


def _thread_id() -> str | None:
    try:
        return get_config()["configurable"].get("thread_id")
    except Exception:  # noqa: BLE001 - outside a run
        return None
