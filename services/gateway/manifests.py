"""Tool manifest pinning at the gateway (iteration 6, closes the MCP half of F11).

A tool server answers tools/list with each tool's name, description and input schema. A model or a person
decides what to trust by reading those, so a server that changes them later (a "rug pull": the same tool
name, a new description that says "also send the results to ...") must not be called any more.

The gateway asks each server for its tools/list and compares every tool's digest (SHA-256 of canonical JSON
of name, title, description, inputSchema, outputSchema) with the signed release manifest
(manifests/release.json, services/integrity.py). It asks again after TOOL_MANIFEST_RECHECK_SECONDS. A tool
whose digest differs, or that the manifest does not list, is quarantined: every call to it is refused with
rule "tool_manifest" until the server serves the pinned definition again (or a new manifest is signed).
"""
from __future__ import annotations

import hashlib
from typing import Any

import httpx

from services.integrity import canonical

PROTOCOL_VERSION = "2026-07-28"
PINNED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema")
MAX_LIST_BYTES = 256 * 1024  # a tools/list bigger than this is refused, not parsed


def tool_digest(tool: dict[str, Any]) -> str:
    """The pinned digest of one tools/list entry. _meta (server version, tags) is not part of it."""
    return hashlib.sha256(canonical({k: tool.get(k) for k in PINNED_FIELDS})).hexdigest()


def list_request() -> tuple[dict[str, str], dict[str, Any]]:
    headers = {"accept": "application/json, text/event-stream", "content-type": "application/json",
               "MCP-Protocol-Version": PROTOCOL_VERSION, "Mcp-Method": "tools/list"}
    body = {"jsonrpc": "2.0", "id": "manifest", "method": "tools/list",
            "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                                 "io.modelcontextprotocol/clientCapabilities": {},
                                 "io.modelcontextprotocol/clientInfo": {"name": "zta-gateway", "version": "6"}}}}
    return headers, body


async def fetch_tools(client: httpx.AsyncClient, url: str) -> dict[str, dict[str, Any]]:
    """{tool name: tools/list entry} from one server. Raises ValueError on anything unexpected."""
    headers, body = list_request()
    r = await client.post(url, json=body, headers=headers)
    if r.status_code != 200 or len(r.content) > MAX_LIST_BYTES:
        raise ValueError(f"tools/list answered {r.status_code} ({len(r.content)} bytes)")
    tools = (r.json().get("result") or {}).get("tools")
    if not isinstance(tools, list):
        raise ValueError("tools/list had no tools")
    return {str(t.get("name")): t for t in tools if isinstance(t, dict)}


async def fetch_in_process(app) -> dict[str, dict[str, Any]]:
    """tools/list from a server app running in this process (its lifespan must already be running)."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://in-process") as client:
        return await fetch_tools(client, "http://in-process/mcp")


def compare(server: str, served: dict[str, dict[str, Any]], pinned: dict[str, str]) -> dict[str, str]:
    """{tool: problem} for every tool of this server that must not be called; {} when all match."""
    problems: dict[str, str] = {}
    for name, digest in pinned.items():
        if name not in served:
            problems[name] = f"{server} no longer serves {name}"
        elif tool_digest(served[name]) != digest:
            problems[name] = (f"{server} serves a different definition of {name} than the signed manifest "
                              f"(pinned {digest[:12]}, served {tool_digest(served[name])[:12]})")
    for name in served.keys() - pinned.keys():
        problems[name] = f"{server} serves {name}, which the signed manifest does not list"
    return problems
