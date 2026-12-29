"""Tracing with Pydantic Logfire (OpenTelemetry), shared by the API and the Streamlit UI.

Iteration 4 (closes F12): spans follow the OpenTelemetry GenAI semantic conventions and carry NO content
by default.

- Names: "invoke_agent support-assistant" for a chat turn, "chat <model>" for each model call,
  "execute_tool <tool>" for each tool call, with gen_ai.* attributes (gen_ai.operation.name,
  gen_ai.provider.name, gen_ai.request.model, gen_ai.agent.id, gen_ai.agent.name, gen_ai.conversation.id,
  gen_ai.tool.name, gen_ai.tool.call.id, gen_ai.tool.type, gen_ai.usage.input_tokens / output_tokens).
  The conventions are still at "Development" status in OpenTelemetry (schema gen-ai/1.42.0, 2026).
- Content: TRACE_CONTENT=off (default) keeps prompts, answers, tool arguments and results, email bodies
  and document text out of every span: they become {"hmac": ..., "chars": n} (digest()), so two spans
  can still be matched without either holding the text. TRACE_CONTENT=on adds gen_ai.input.messages,
  gen_ai.output.messages, gen_ai.tool.call.arguments and gen_ai.tool.call.result, for debugging on your
  own machine. This is the same opt-in that OpenTelemetry's GenAI instrumentations use
  (OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT).
- With content off, the integrations that cannot leave content out are not switched on: LangSmith's
  OpenTelemetry export (it records every node's inputs and outputs), Logfire's OpenAI integration (every
  message) and HTTP body capture. FastAPI request spans keep the route, the status and which fields were wrong,
  not the body values. No headers are recorded in either direction: tokens travel in them.
- Whatever a library still puts into a span passes services/log_privacy.py on its way out: secrets are removed,
  usernames become pseudonyms, URLs lose their query, SQL its literal values, exceptions the input they quote.
  What each field holds, and why, is listed in docs/logging-standard.md.

Also traced: FastAPI requests, the calls from one program to the next (the trace id travels in the traceparent
header, so one chat turn is one trace, from the UI to the tool servers) and every SQL statement (statement text, never
its parameters). Without LOGFIRE_TOKEN nothing leaves your machine: spans print to the console only. On AWS no pod has
that token: the pods send their spans to the collector pod, which has it (OTEL_EXPORTER_OTLP_TRACES_ENDPOINT, ADR 0049).

Import this module BEFORE anything that imports langchain or langgraph: LangChain only turns on its
OpenTelemetry tracing if the LANGSMITH_* variables are set when it is first imported.
"""
import os
import re
import sys
from contextlib import contextmanager, nullcontext
from typing import Any, Iterator

from dotenv import load_dotenv

load_dotenv()
if os.getenv("TRACE_CONTENT", "off").strip().lower() == "on":
    os.environ.setdefault("LANGSMITH_OTEL_ENABLED", "true")
    os.environ.setdefault("LANGSMITH_OTEL_ONLY", "true")   # export to OTel (Logfire) only, never to LangSmith
    os.environ.setdefault("LANGSMITH_TRACING", "true")

import logfire  # noqa: E402
from logfire.propagate import attach_context  # noqa: E402
from opentelemetry.trace import SpanKind, get_current_span  # noqa: E402

from services import config, log_privacy  # noqa: E402

_done = False

AGENT_NAME = "support-assistant"


def logfire_options() -> dict[str, Any]:
    """The privacy half of logfire.configure(): what every exporter, the console included, gets to see."""
    return {"scrubbing": logfire.ScrubbingOptions(extra_patterns=log_privacy.EXTRA_PATTERNS,
                                                  callback=log_privacy.keep_our_words,
                                                  transform_string=log_privacy.transform),
            "advanced": logfire.AdvancedOptions(exception_callback=log_privacy.record_safely)}


def httpx_options() -> dict[str, Any]:
    """Outgoing HTTP calls: method, address, path and status. Headers and bodies only with TRACE_CONTENT=on."""
    return {"capture_all": True} if config.TRACE_CONTENT else {}


def fastapi_options() -> dict[str, Any]:
    """Incoming requests: route, status and field names. Never headers (Authorization, cookies, Referer)."""
    return {"capture_headers": False, "request_attributes_mapper": fastapi_request_attributes}


def setup(service_name: str, continue_trace: bool = False) -> None:
    """Configure Logfire once per process. Safe to call on every Streamlit rerun. continue_trace: whether a request may
    name the trace it belongs to. Only for a program that nobody but our own programs can reach."""
    global _done
    if _done:
        return
    for stream in (sys.stdout, sys.stderr):      # sent to a file on Windows: cp1252, which has no arrow; keep the line
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    logfire.configure(
        service_name=service_name,
        environment=config.LOGFIRE_ENVIRONMENT,
        send_to_logfire="if-token-present",  # LOGFIRE_TOKEN in .env sends to the cloud; otherwise local only
        console=logfire.ConsoleOptions(verbose=True) if config.LOGFIRE_CONSOLE else False,
        distributed_tracing=continue_trace,
        **logfire_options(),
    )
    log_privacy.guard_standard_logging()         # uvicorn's access log is not Logfire's: same rules
    logfire.instrument_psycopg()                 # every SQL statement (text only, not the parameters)
    logfire.instrument_httpx(**httpx_options())
    if config.TRACE_CONTENT:
        logfire.instrument_openai()              # every message to and from the model
    _done = True


def fastapi_request_attributes(_request, attributes: dict[str, Any]) -> dict[str, Any] | None:
    """For logfire.instrument_fastapi: with content off, keep which endpoint ran but not the body values
    (a chat message, an approval's decisions, a ticket comment)."""
    if config.TRACE_CONTENT:
        return attributes
    values = attributes.get("values") or {}
    # A validation error repeats the value it refused (a whole message, a sign-in code): only where and why.
    errors = [f"{'.'.join(str(p) for p in e.get('loc', ()))[:100]}: {e.get('type')}" for e in attributes.get("errors") or []]
    return {"fields": sorted(values) if isinstance(values, dict) else [], "errors": errors[:20]}


# ------------------------------------------------------------------ content: off by default

def digest(value: Any) -> dict[str, Any]:
    """A stand-in for content: a keyed hash and its length. Same text, same digest; the text itself is not kept, and
    without the key a short text cannot be found by hashing guesses (services/log_privacy.py)."""
    text = value if isinstance(value, str) else repr(value)
    return {"hmac": log_privacy.keyed_hash(text), "chars": len(text)}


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
def chat_span(ctx, purpose: str = "agent", model: str = "") -> Iterator[Any]:
    """One call of `model` (empty: the main one). Usage and finish reason are set by record_chat()."""
    model = model or config.MODEL_NAME
    attrs = {"gen_ai.operation.name": "chat", "gen_ai.provider.name": provider_name(),
             "gen_ai.request.model": model, "gen_ai.agent.id": ctx.agent_id, "zta.purpose": purpose,
             "zta.tenant": ctx.tenant, "zta.user": ctx.user}
    with logfire.span("chat {gen_ai.request.model}", _span_name=f"chat {model}",
                      _span_kind=SpanKind.CLIENT, **attrs) as span:
        yield span


_MODEL_NAME = re.compile(r"[\w.:/@-]{1,100}")


def _answering_model(response) -> str:
    """The model the provider says answered; "" if it says nothing usable. Not always the one we asked for: the model
    gateway may have switched to the fallback (services/agent/model_gateway.py)."""
    name = (getattr(response, "response_metadata", None) or {}).get("model_name")
    return name if isinstance(name, str) and _MODEL_NAME.fullmatch(name) else ""


def record_chat(span, messages_in: list, response, usage: dict[str, int], asked_for: str = "") -> None:
    """asked_for: the model the call went to (empty: the main one)."""
    if model := _answering_model(response):
        span.set_attribute("gen_ai.response.model", model)
        # A line of its own: the primary model is failing. Not when this model was the one asked (confidential text).
        if model == config.MODEL_FALLBACK_MODEL != asked_for:
            logfire.warn("the fallback model answered: {model}", model=model)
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


def trace_id() -> str | None:
    """The current trace's id, for the audit log: it links a row (who) to the trace (what happened technically)."""
    context = get_current_span().get_span_context()
    return f"{context.trace_id:032x}" if context.is_valid else None


class ContinuesTrace:
    """An ASGI app whose requests belong to the trace of whoever sent them. Only the trace's own header counts: a
    caller's `baggage` would end up in our spans as text of its choice."""

    def __init__(self, app: Any):
        self.inner_app = app

    async def __call__(self, scope, receive, send) -> None:
        sent = next((v for k, v in scope.get("headers") or () if k.lower() == b"traceparent"), b"")
        with attach_context({"traceparent": sent.decode("latin-1")}) if sent else nullcontext():
            await self.inner_app(scope, receive, send)


class Standalone:
    """An ASGI app that sets up tracing when a server process starts it (its first message is "lifespan"). The tool
    gateway, the MCP servers and the researcher usually run inside the API process, which has done that already; as
    processes of their own (the cloud) they would otherwise log nothing. Importing the module sets up nothing.
    continue_trace: as in setup()."""

    def __init__(self, app: Any, service_name: str, continue_trace: bool = False):
        self.inner_app, self.service_name, self.continue_trace = app, service_name, continue_trace
        self._answer = ContinuesTrace(app) if continue_trace else app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "lifespan":
            setup(self.service_name, self.continue_trace)
        await self._answer(scope, receive, send)

    def __getattr__(self, name: str) -> Any:   # .router, .routes: as if the app were not wrapped
        return getattr(self.inner_app, name)
