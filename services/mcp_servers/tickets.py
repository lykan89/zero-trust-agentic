"""The tickets MCP server: one support ticket with its comments.

Runs as a member of zta_ticket_reader (with Vault: database/creds/zta-tickets, its own identity), which may only
SELECT tickets and ticket_comments; row-level security decides which tickets the role and user may see.
Comments are text a customer wrote, so the agent fences the whole result as untrusted data (ASI06).
"""
from __future__ import annotations

import logfire
from fastmcp import FastMCP

from services.db import Scope, scoped_connection
from services.observability import Standalone, content
from services.tool_args import TicketId

from . import common

mcp = FastMCP("zta-tickets", instructions="Support tickets of one tenant. Identity comes from the tool token only.")

TICKET_SQL = "SELECT id, title, body, status, customer FROM tickets WHERE tenant = %s AND id = %s"
COMMENTS_SQL = ("SELECT author, created_at, body FROM ticket_comments WHERE tenant = %s AND ticket_id = %s "
                "ORDER BY created_at, id")


def read_ticket(scope: Scope, ticket_id: str) -> tuple[str, str | None]:
    """One ticket with its comments, as `scope` may see it (RLS), and the customer it belongs to (None: an internal
    ticket). Iteration 3: comments are text a customer wrote, so the agent treats the whole result as untrusted
    data (ASI06). The customer is the ticket's confidentiality label: the agent may email it only to staff who read
    tickets or to that one customer (services/agent/labels.py, OPA rule taint_confidential)."""
    tenant = scope.tenant
    with logfire.span("tool ticket_read", tenant=tenant, ticket_id=ticket_id) as span:
        with scoped_connection(scope, "tickets") as conn:
            rows = conn.execute(TICKET_SQL, (tenant, ticket_id)).fetchall()
            comments = conn.execute(COMMENTS_SQL, (tenant, ticket_id)).fetchall() if rows else []
        result = f"{rows[0][0]} ({rows[0][3]}): {rows[0][1]}\n{rows[0][2]}" if rows else "Ticket not found."
        if comments:
            result += "\n\nComments:\n" + "\n".join(f"- {c[0]} ({c[1]:%Y-%m-%d}): {c[2]}" for c in comments)
        span.set_attribute("found", bool(rows))
        span.set_attribute("comments", len(comments))
        span.set_attribute("result", content(result))
        return result, (rows[0][4] if rows else None)


@mcp.tool
def ticket_read(ticket_id: TicketId) -> dict:
    """Read one support ticket of the organisation by its id, such as FC-4521, with its comments."""
    caller = common.caller("tickets", "ticket_read")
    common.same_arguments(caller, "ticket_read", {"ticket_id": ticket_id})
    text, customer = read_ticket(caller, ticket_id)   # form checked by TicketId (services/tool_args.py)
    return {"text": text, "customer": customer}


def http_app():
    return common.http_app(mcp)


app = Standalone(http_app(), "zta-mcp-tickets", continue_trace=True)
