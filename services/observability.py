"""Tracing with Pydantic Logfire (OpenTelemetry), shared by the API and the Streamlit UI.

Iteration 4 (closes F12): spans follow the OpenTelemetry GenAI semantic conventions and carry NO content
by default.

- Names: "invoke_agent support-assistant" for a chat turn, "chat <model>" for each model call,
  "execute_tool <tool>" for each tool call, with gen_ai.* attributes (gen_ai.operation.name,
  gen_ai.provider.name, gen_ai.request.model, gen_ai.agent.id, gen_ai.agent.name, gen_ai.conversation.id,
  gen_ai.tool.name, gen_ai.tool.call.id, gen_ai.tool.type, gen_ai.usage.input_tokens / output_tokens).
  The conventions are still at "Development" status in OpenTelemetry (schema gen-ai/1.42.0, 2026).
- Content: TRACE_CONTENT=off (default) keeps prompts, answers, tool arguments and results, email bodies
  and document text out of every span: they become {"sha256": ..., "chars": n} (digest()), so two spans
  can still be matched without either holding the text. TRACE_CONTENT=on adds gen_ai.input.messages,
  gen_ai.output.messages, gen_ai.tool.call.arguments and gen_ai.tool.call.result, for debugging on your
  own machine. This is the same opt-in that OpenTelemetry's GenAI instrumentations use
  (OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT).
- With content off, the integrations that cannot leave content out are not switched on: LangSmith's
  OpenTelemetry export (it records every node's inputs and outputs), Logfire's OpenAI integration (every
  message) and HTTP body capture. FastAPI request spans keep the route and status, not the body values.

Also traced: FastAPI requests, the UI's calls to the API (the trace id travels in the traceparent
header, so one chat turn is one trace) and every SQL statement (statement text, never its parameters).
Without LOGFIRE_TOKEN nothing leaves your machine: spans print to the console only.

Import this module BEFORE anything that imports langchain or langgraph: LangChain only turns on its
OpenTelemetry tracing if the LANGSMITH_* variables are set when it is first imported.
"""
import hashlib
import os
from contextlib import contextmanager
from typing import Any, Iterator

from dotenv import load_dotenv

load_dotenv()
if os.getenv("TRACE_CONTENT", "off").strip().lower() == "on":
    os.environ.setdefault("LANGSMITH_OTEL_ENABLED", "true")
    os.environ.setdefault("LANGSMITH_OTEL_ONLY", "true")   # export to OTel (Logfire) only, never to LangSmith
    os.environ.setdefault("LANGSMITH_TRACING", "true")

import logfire  # noqa: E402
from opentelemetry.trace import SpanKind  # noqa: E402

from services import config  # noqa: E402

_done = False

AGENT_NAME = "support-assistant"


def setup(service_name: str) -> None:
    """Configure Logfire once per process. Safe to call on every Streamlit rerun."""
    global _done
    if _done:
        return
    logfire.configure(
        service_name=service_name,
        environment=config.LOGFIRE_ENVIRONMENT,
        send_to_logfire="if-token-present",  # LOGFIRE_TOKEN in .env sends to the cloud; otherwise local only
        console=logfire.ConsoleOptions(verbose=True) if config.LOGFIRE_CONSOLE else False,
    )
    logfire.instrument_psycopg()                 # every SQL statement (text only, not the parameters)
    if config.TRACE_CONTENT:
        logfire.instrument_httpx(capture_all=True)   # headers and bodies of every HTTP call
        logfire.instrument_openai()                  # every message to and from the model
    else:
        logfire.instrument_httpx(capture_headers=True)  # Logfire scrubs Authorization; no bodies
    _done = True


def fastapi_request_attributes(_request, attributes: dict[str, Any]) -> dict[str, Any] | None:
    """For logfire.instrument_fastapi: with content off, keep which endpoint ran but not the body values
    (a chat message, an approval's decisions, a ticket comment)."""
    if config.TRACE_CONTENT:
        return attributes
    values = attributes.get("values") or {}
    return {"fields": sorted(values) if isinstance(values, dict) else [], "errors": attributes.get("errors")}


# ------------------------------------------------------------------ content: off by default

def digest(value: Any) -> dict[str, Any]:
    """A stand-in for content: its SHA-256 and length. Same text, same digest; the text itself is not kept."""
    text = value if isinstance(value, str) else repr(value)
    return {"sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(), "chars": len(text)}


def content(value: Any) -> Any:
    """The value itself with TRACE_CONTENT=on, otherwise its digest. Use for anything a person or a
    document wrote: messages, answers, queries, tool arguments and results, email subjects and bodies."""
    return value if config.TRACE_CONTENT else digest(value)


def content_attrs(**values: Any) -> dict[str, Any]:
    """content() for several attributes: {"query": ...} -> {"query": ...} or {"query_digest": {...}}."""
    if config.TRACE_CONTENT:
        return values
    return {f"{key}_digest": digest(value) for key, value in values.items()}


# ------------------------------------------------------------------ GenAI span helpers

def provider_name() -> str:
    return "openai" if config.MODEL_PROVIDER == "openai" else "scripted"


@contextmanager
def invoke_agent_span(ctx, conversation_id: str, mode: str) -> Iterator[Any]:
    """One chat turn: the agent invoked on behalf of ctx.user."""
    attrs = {
        "gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": AGENT_NAME, "gen_ai.agent.id": ctx.agent_id,
        "gen_ai.conversation.id": conversation_id, "gen_ai.provider.name": provider_name(),
        "gen_ai.request.model": config.MODEL_NAME,
        "zta.tenant": ctx.tenant, "zta.user": ctx.user, "zta.role": ctx.role, "zta.mode": mode,
    }
    with logfire.span("invoke_agent {gen_ai.agent.name}", _span_name=f"invoke_agent {AGENT_NAME}",
                      _span_kind=SpanKind.INTERNAL, **attrs) as span:
        yield span


@contextmanager
def chat_span(ctx, purpose: str = "agent") -> Iterator[Any]:
    """One model call. Usage and finish reason are set by record_chat()."""
    attrs = {"gen_ai.operation.name": "chat", "gen_ai.provider.name": provider_name(),
             "gen_ai.request.model": config.MODEL_NAME, "gen_ai.agent.id": ctx.agent_id, "zta.purpose": purpose,
             "zta.tenant": ctx.tenant, "zta.user": ctx.user}
    with logfire.span("chat {gen_ai.request.model}", _span_name=f"chat {config.MODEL_NAME}",
                      _span_kind=SpanKind.CLIENT, **attrs) as span:
        yield span


def record_chat(span, messages_in: list, response, usage: dict[str, int]) -> None:
    span.set_attribute("gen_ai.usage.input_tokens", usage.get("input_tokens", 0))
    span.set_attribute("gen_ai.usage.output_tokens", usage.get("output_tokens", 0))
    span.set_attribute("zta.usage_estimated", bool(usage.get("estimated")))
    calls = getattr(response, "tool_calls", None) or []
    span.set_attribute("gen_ai.response.finish_reasons", ["tool_calls" if calls else "stop"])
    span.set_attribute("zta.tool_calls", [c["name"] for c in calls])   # names only: arguments are content
    if config.TRACE_CONTENT:
        span.set_attribute("gen_ai.input.messages", [{"role": getattr(m, "type", "?"), "content": str(m.content)}
                                                     for m in messages_in])
        span.set_attribute("gen_ai.output.messages", [{"role": "assistant", "content": str(response.content),
                                                       "tool_calls": [{"name": c["name"], "arguments": c["args"]}
                                                                      for c in calls]}])
    else:
        span.set_attribute("zta.output_digest", digest(str(response.content)))


@contextmanager
def execute_tool_span(ctx, name: str, call_id: str, args: dict) -> Iterator[Any]:
    attrs = {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": name, "gen_ai.tool.call.id": call_id,
             "gen_ai.tool.type": "function", "gen_ai.agent.id": ctx.agent_id, "zta.tenant": ctx.tenant,
             "zta.user": ctx.user}
    if config.TRACE_CONTENT:
        attrs["gen_ai.tool.call.arguments"] = args
    else:
        attrs["zta.arguments_digest"] = digest(repr(sorted((args or {}).items())))
    with logfire.span("execute_tool {gen_ai.tool.name}", _span_name=f"execute_tool {name}",
                      _span_kind=SpanKind.INTERNAL, **attrs) as span:
        yield span


def record_tool_result(span, result_text: str, status: str) -> None:
    span.set_attribute("zta.status", status)
    if config.TRACE_CONTENT:
        span.set_attribute("gen_ai.tool.call.result", result_text)
    else:
        span.set_attribute("zta.result_digest", digest(result_text))
