"""Test code for semgrep/tool-chooses-identity.yaml. Semgrep reads these files; nothing runs them."""
from langchain_core.tools import tool

from services.mcp_servers.web_search import mcp


@tool
# ruleid: tool-chooses-identity
def search_everywhere(query: str, tenant: str) -> str:
    return query + tenant


@tool(response_format="content")
# ruleid: tool-chooses-identity
def read_as(ticket_id: str, runtime, user_id: str = "alice") -> str:
    return ticket_id + user_id


@mcp.tool
# ruleid: tool-chooses-identity
def kb_search(query: str, organisation: str) -> dict:
    return {query: organisation}


@mcp.tool
# ok: tool-chooses-identity
def ticket_read(ticket_id: str) -> dict:
    return {"id": ticket_id}


# ok: tool-chooses-identity
def allowed(tenant: str, role: str) -> bool:
    return tenant == role
