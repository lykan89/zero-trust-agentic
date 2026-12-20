"""Recovering when the model calls a tool it does not have.

Models sometimes invent or misspell a tool name (rb_search for kb_search, tool_ticket_read for
ticket_read). Providers react in two ways, and both are handled without any vendor-specific code:

- The provider checks the call against the tools in the request and refuses the whole reply with
  HTTP 400 (Groq: "tool call validation failed: attempted to call tool 'rb_search' which was not in
  request.tools"). invalid_tool_call() recognises that error; the agent node asks the model once
  more, with a note naming the tools that exist (retry_note()). A second failure ends the turn with
  a plain answer (give_up_answer()) instead of an error page.
- The provider passes the call through. Then policy.decide() refuses it before anything runs
  ("unknown_tool"), and the model reads the refusal, with the list of its tools, as a tool result.

Neither path lets the model reach a tool its role may not use: the tools offered come from
services/policy.py, and every call is checked again before it runs.
"""
from __future__ import annotations

import re

# Words providers use when they refuse a reply because of its tool call.
_HINTS = ("not in request.tools", "tool_use_failed", "tool call validation", "unknown tool", "invalid tool",
          "no such tool", "tool not found")
_QUOTED_TOOL = re.compile(r"""tool\s+['"`]([^'"`\s]{1,100})['"`]""", re.IGNORECASE)
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")


def invalid_tool_call(exc: BaseException) -> str | None:
    """If `exc` is a provider's 400 refusing the model's tool call, return the tool name the model
    used ('' when the error does not say, or the name looks odd). Otherwise None: not this error."""
    if getattr(exc, "status_code", None) != 400:
        return None
    text = f"{exc} {getattr(exc, 'body', '') or ''}"
    if not any(hint in text.lower() for hint in _HINTS):
        return None
    match = _QUOTED_TOOL.search(text)
    # The name was written by the model, which may have copied it from retrieved text: only a plain
    # identifier goes back into the prompt.
    return match.group(1) if match and _SAFE_NAME.match(match.group(1)) else ""


def tool_list(tools: list[str]) -> str:
    return ", ".join(tools) if tools else "none"


def retry_note(bad_tool: str, tools: list[str]) -> str:
    """Added to the system prompt for the one retry."""
    what = f"a tool named {bad_tool}, which does not exist" if bad_tool else "a tool in a way that was not valid"
    return (f"\n\nYour previous reply was rejected because it called {what}. "
            f"The only tools you can call are: {tool_list(tools)}. Use their exact names and arguments, "
            "or answer without a tool.")


def give_up_answer(bad_tool: str) -> str:
    name = f" ({bad_tool})" if bad_tool else ""
    return ("Sorry, I could not finish this: the model asked twice for a tool that does not exist"
            f"{name}. Please ask again, maybe in other words.")
