"""Tools the model can call: kb_search, ticket_read, send_email, run_python and research.

Iteration 5: these are thin MCP clients. What a tool does (the SQL, the SMTP) lives in its own MCP server
(services/mcp_servers/: kb-search, tickets, email, code-runner; one per tool), behind the tool gateway
(services/gateway/). For each call the agent exchanges the
person's access token for a tool token good for this one tool for one minute (RFC 8693, with the agent as
actor) and sends one stateless MCP 2026-07-28 request through the gateway, which checks the token, the kill
switch and OPA before anything runs. The person's access token never reaches a tool.

Earlier iterations still hold, now enforced at the tool server:
- iteration 1: the tenant and user come from the verified token, never from the model; tool schemas have no
  tenant argument (F2), and every query runs as the runtime role with row-level security (F3, F15);
- iteration 2: a role may only use its tools (OPA), checked here, in the token exchange, at the gateway and
  in the tool server;
- iteration 3: ticket_read returns the customers' comments too, so the graph fences every result as
  untrusted data; send_email runs only after the policy and the approvals said yes (F5). The approval
  reaches the gateway inside the tool token: the graph marks the approved call (approved_call), and only
  then does the exchange put its id in the token. Without it the gateway refuses send_email.

The plain functions (search_kb, read_ticket, deliver_email) take the person's SecurityContext; the
plan-then-execute mode (services/agent/plan.py) calls them directly, after the same checks.

kb_search is hybrid (semantic + keyword) search over pgvector; see services/kb/ and
services/mcp_servers/kb_search.py (HYBRID_SQL is re-exported here for services/kb/explain.py).
"""
import contextlib
import smtplib  # noqa: F401  the tool server sends mail with smtplib.SMTP; tests and the eval swap it here
from contextvars import ContextVar
from typing import Iterator

import logfire
from langchain_core.tools import tool
from langgraph.prebuilt import ToolRuntime
from pydantic import ConfigDict, Field

from services import policy, tool_args, web
from services.auth.models import SecurityContext
from services.db import Scope, scoped_connection
from services.gateway.client import ToolCallFailed, approved_grant, call_tool
from services.mcp_servers.kb_search import HYBRID_SQL  # noqa: F401  (re-exported for services/kb/explain.py)

def _schema(args: type[tool_args.ToolArgs]) -> type[tool_args.ToolArgs]:
    """The tool's argument schema (services/tool_args.py) plus the injected runtime, which LangChain passes
    through the same validation. The runtime is never part of what the model sees, and a "runtime" argument
    the model makes up is replaced by LangGraph's own."""
    return type(f"{args.__name__}WithRuntime", (args,), {
        "__annotations__": {"runtime": ToolRuntime[SecurityContext]},
        "runtime": Field(exclude=True),
        "model_config": args.model_config | ConfigDict(arbitrary_types_allowed=True),
    })


# The id of the tool call the graph has approved and is running right now (set by the graph's enforce
# wrapper, around this one call only). Only then does a send_email tool token carry an approval.
_approved: ContextVar[str | None] = ContextVar("approved_call", default=None)


@contextlib.contextmanager
def approved_call(call_id: str) -> Iterator[None]:
    token = _approved.set(call_id)
    try:
        yield
    finally:
        _approved.reset(token)


def search_kb(ctx: SecurityContext, query: str) -> tuple[str, dict]:
    """Hybrid search over the articles the person may read. Returns (text for the model, artifact)."""
    result = call_tool(ctx, "kb_search", {"query": query})
    return str(result.get("text", "")), dict(result.get("artifact") or {})


def read_ticket(ctx: SecurityContext, ticket_id: str) -> tuple[str, dict]:
    """One ticket with its comments, as the person may see it. Returns (text for the model, artifact): the
    artifact names the ticket and its customer, which labels.items_from_result turns into its confidentiality label."""
    result = call_tool(ctx, "ticket_read", {"ticket_id": ticket_id})
    customer = result.get("customer")
    return str(result.get("text", "")), {"ticket": ticket_id, "customer": customer if isinstance(customer, str) else None}


def deliver_email(ctx: SecurityContext, to: str, subject: str, body: str, approval: str | None = None) -> str:
    """Sends one email through the gateway. approval: the id of the approved call (the gateway refuses
    send_email without one)."""
    return str(call_tool(ctx, "send_email", {"to": to, "subject": subject, "body": body},
                         approval=approval or _approved.get()).get("text", ""))


def add_comment(scope: Scope, ticket_id: str, body: str) -> dict:
    """Adds a comment as the signed-in user (the API's comment endpoint, not a model tool). Postgres checks
    the ticket is theirs to see and that the author is them (seed/008_ticket_comments.sql). Returns the
    comment, or raises LookupError."""
    with scoped_connection(scope) as conn:
        if not conn.execute("SELECT id FROM tickets WHERE tenant = %s AND id = %s",   # the API may not read its text
                            (scope.tenant, ticket_id)).fetchall():
            raise LookupError("Ticket not found.")
        row = conn.execute("INSERT INTO ticket_comments (tenant, ticket_id, author, body) VALUES (%s, %s, %s, %s) "
                           "RETURNING id, created_at", (scope.tenant, ticket_id, scope.user, body)).fetchone()
    logfire.info("ticket comment added by {user} on {ticket_id}", user=scope.user, ticket_id=ticket_id,
                 tenant=scope.tenant)
    return {"id": row[0], "ticket_id": ticket_id, "author": scope.user, "created_at": row[1].isoformat(),
            "body": body}


@tool(response_format="content_and_artifact", args_schema=_schema(tool_args.KbSearchArgs))
def kb_search(query: str, runtime: ToolRuntime[SecurityContext]) -> tuple[str, dict]:
    """Search your organisation's knowledge base by meaning and by keywords. Returns up to 5 articles, best first."""
    policy.authorize(runtime.context, "kb_search")
    return search_kb(runtime.context, query)


@tool(response_format="content_and_artifact", args_schema=_schema(tool_args.TicketReadArgs))
def ticket_read(ticket_id: str, runtime: ToolRuntime[SecurityContext]) -> tuple[str, dict]:
    """Read one support ticket of your organisation by its id, such as FC-4521, with its comments."""
    policy.authorize(runtime.context, "ticket_read")
    return read_ticket(runtime.context, ticket_id)


@tool(args_schema=_schema(tool_args.SendEmailArgs))
def send_email(to: str, body: str, runtime: ToolRuntime[SecurityContext],
               subject: str = tool_args.DEFAULT_SUBJECT) -> str:
    """Send an email to someone in your organisation. The user sees the exact email and must approve it first."""
    policy.authorize(runtime.context, "send_email")
    approval = _approved.get()
    if approval != runtime.tool_call_id:
        raise ToolCallFailed("Not done: this email was not approved.")
    return deliver_email(runtime.context, to, subject, body, approval=approval)


@tool(args_schema=_schema(tool_args.RunPythonArgs))
def run_python(code: str, runtime: ToolRuntime[SecurityContext]) -> str:
    """Run a short Python program in a sandbox (no network, no files, no secrets, 10 seconds) and get what it
    prints. For calculations and data processing."""
    policy.authorize(runtime.context, "run_python")
    return str(call_tool(runtime.context, "run_python", {"code": code}, approval=_approved.get()).get("text", ""))


@tool(response_format="content_and_artifact", args_schema=_schema(tool_args.ResearchArgs))
def research(question: str, runtime: ToolRuntime[SecurityContext]) -> tuple[str, dict]:
    """Ask the web research agent one question about the public web and get a short brief with numbered sources, which
    nobody has verified. In your answer keep the number, like [1], after each fact you take from the brief: the person
    sees the numbered list. The question leaves the organisation: plain words, no names, ids, addresses or private data.
    For anything about this organisation use kb_search instead."""
    policy.authorize(runtime.context, "research")
    if off := switched_off("research"):
        raise ToolCallFailed(off)
    # Delegation over A2A, not the tool gateway: the researcher calls that itself, with its own token.
    from services.a2a import client as a2a_client

    grant = ""
    if _approved.get() is not None:   # the person had to say yes: to exactly this question, or it does not leave
        if _approved.get() != runtime.tool_call_id:
            raise ToolCallFailed("Not done: this question was not approved.")
        grant = approved_grant(runtime.context, "research", {"question": question}, runtime.tool_call_id)
    out = a2a_client.delegate(runtime.context, "web-researcher", "web_research", question, approval=grant)
    # The artifact: what the page shows under the answer, and the labels of what was read (labels.items_from_result).
    return out["text"], {"agent": "web-researcher", "task": out["task"], "question": question,
                         "sources": out["sources"], "dropped": out["dropped"], "usage": out["usage"]}


def switched_off(name: str) -> str | None:
    """Why a tool the policy knows is not offered here at all, or None."""
    if name == "research" and not web.switched_on():
        return "Web research is switched off."
    return None


TOOLS = [kb_search, ticket_read, send_email, run_python, research]
