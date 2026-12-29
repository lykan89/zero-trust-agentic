"""The web MCP server: one question to Firecrawl, at most three sanitized pages back (docs/adr/0026-web-researcher.md).

The only process that holds the Firecrawl key and the only one with a way to the internet. Nothing leaves before:
1. the tool token is for this server and this tool (the exchange gives web_search tokens to web-researcher only);
2. the question is the one in the token: its SHA-256 was taken when the assistant's call was allowed or approved, so
   neither the researcher nor a page it read can change it (question_changed);
3. OPA agrees once more that this text may leave (policy.web_question: form, our ids, personal data by its shape);
4. the organisation has a search left today (services/web/quota.py). If it cannot be counted, it is not sent.
Then services/web/firecrawl.py sends it and services/web/sanitize.py checks every page. The answer is
{status, pages, dropped}: a page a check refused appears only as a number in dropped, by reason.
"""
from __future__ import annotations

import logfire
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from services import approval_grants, log_privacy, policy, tool_args, web
from services.observability import Standalone, content_attrs
from services.tool_args import Question
from services.web import firecrawl, quota, sanitize

from . import common

mcp = FastMCP("zta-web", instructions="Searches the public web for one question. Identity comes from the tool token only.")


def search(scope, question: str) -> dict:
    """The search and the checks on what comes back. Only ever called after steps 1 to 3."""
    def answer(status: str, pages=(), dropped=None) -> dict:
        return {"status": status, "pages": [p.as_dict() for p in pages], "dropped": dropped or {}}

    with logfire.span("tool web_search", tenant=scope.tenant, role=scope.role, **content_attrs(question=question)) as span:
        if not web.switched_on():
            return answer("not_set_up")
        if not quota.take(scope, int(policy.table("web_limits")["daily_searches"])):
            return answer("limit")
        try:
            results = firecrawl.search(question)
        except firecrawl.NotSetUp:
            return answer("not_set_up")
        except firecrawl.LimitReached as exc:
            logfire.warn("web search: {problem}", problem=log_privacy.safe_error(exc))
            return answer("limit")
        except firecrawl.Unreachable as exc:
            logfire.warn("web search: {problem}", problem=log_privacy.safe_error(exc))
            return answer("unreachable")
        pages, dropped = sanitize.pages(results, scope.tenant)
        span.set_attributes({"pages": len(pages), "hosts": [p.address.split("/")[0] for p in pages],
                             "dropped": sum(dropped.values())})
        return answer("ok" if pages else "no_pages", pages, dropped)


@mcp.tool
def web_search(question: Question) -> dict:
    """Search the public web for one question. Returns at most three pages, cleaned and checked, as plain text."""
    caller = common.caller("web", "web_search")
    try:
        question = tool_args.validate("research", {"question": question})["question"]
    except tool_args.BadArguments as exc:
        raise ToolError(f"Refused (bad_arguments): {exc}") from None
    if caller.args_sha256 != approval_grants.args_digest("research", {"question": question}):
        raise ToolError("Refused (question_changed): this is not the question that was allowed.")
    decision = policy.web_question(question)
    if decision.verdict != "allow":
        raise ToolError(f"Refused by policy ({decision.rule}): {decision.reason}")
    return search(caller, question)


def http_app():
    return common.http_app(mcp)


app = Standalone(http_app(), "zta-mcp-web", continue_trace=True)
