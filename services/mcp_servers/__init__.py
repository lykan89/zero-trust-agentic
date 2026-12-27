"""The MCP tool servers (iteration 5): one server per tool.

Each tool runs in its own FastMCP server with its own token audience, database login and Vault identity:

    server        tools        token audience           database login (Vault)            Vault identity
    kb-search     kb_search    zta-tools/kb-search      member of zta_kb_reader           AppRole zta-kb-search
    tickets       ticket_read  zta-tools/tickets        member of zta_ticket_reader       AppRole zta-tickets
    email         send_email   zta-tools/email          none                              AppRole zta-email (SMTP only)
    code-runner   run_python   zta-tools/code-runner    none                              AppRole zta-sandbox (nothing)
    web           web_search   zta-tools/web            member of zta_web_search          AppRole zta-web (Firecrawl key)

web_search is for the web-researcher agent only (services/a2a/); no person's role has it.

A tool token minted for one server is refused by every other one, by the gateway and by the server itself
(Flow 4 step 9: "wrong audience at email-api answers 401"). The tool gateway (services/gateway/main.py) is the
only way in: it picks the server from the Mcp-Name header. By default every server runs inside the gateway's
process (an ASGI app per server); set MCP_<SERVER>_URL (for example MCP_KB_SEARCH_URL=http://localhost:8511/mcp)
to run one as its own process:

    uvicorn services.mcp_servers.kb_search:app --host 127.0.0.1 --port 8511
"""
from __future__ import annotations

import importlib
from dataclasses import dataclass

from services import config


@dataclass(frozen=True)
class Server:
    name: str
    tools: tuple[str, ...]
    module: str
    scope_proof: bool   # its database login works for one company, and only with a proof (seed/020, 023). No default:
                        # whoever adds a server has to decide. The same for:
    spends_approval: bool   # it uses the approval in its token up itself. If not, the gateway does (seed/024)

    @property
    def audience(self) -> str:
        return f"{config.TOOL_TOKEN_AUDIENCE}/{self.name}"

    @property
    def url(self) -> str:
        """Where it runs as its own process, or "" for inside the gateway."""
        return config.env(f"MCP_{self.name.upper().replace('-', '_')}_URL")

    def http_app(self):
        return importlib.import_module(self.module).app


SERVERS: dict[str, Server] = {s.name: s for s in (
    Server("kb-search", ("kb_search",), "services.mcp_servers.kb_search", scope_proof=True, spends_approval=False),
    Server("tickets", ("ticket_read",), "services.mcp_servers.tickets", scope_proof=True, spends_approval=False),
    Server("email", ("send_email",), "services.mcp_servers.email_sender", scope_proof=False, spends_approval=True),
    Server("code-runner", ("run_python",), "services.mcp_servers.code_runner", scope_proof=False,   # iteration 7
           spends_approval=False),
    Server("web", ("web_search",), "services.mcp_servers.web_search", scope_proof=True,   # ADR 0026
           spends_approval=False),
)}


def server_for(tool: str) -> Server | None:
    return next((s for s in SERVERS.values() if tool in s.tools), None)


def audiences() -> set[str]:
    return {s.audience for s in SERVERS.values()}
