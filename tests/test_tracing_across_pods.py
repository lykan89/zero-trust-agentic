"""One question is one trace, also when every part is a program of its own (AWS; ADR 0049). Nothing here leaves the
machine: the collector is a small web server of the test's own."""
import contextlib
import gzip
import os
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import logfire
import pytest
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

from services import audit, observability
from services.gateway import client
from tests.helpers import security_context

TRACE = "0af7651916cd43dd8448eb211c80319c"
CALLER = {"traceparent": f"00-{TRACE}-b7ad6b7169203331-01"}


@pytest.fixture
def outgoing_calls():
    """Outgoing calls carry the trace, as setup() arranges it in every service."""
    ours = not HTTPXClientInstrumentor().is_instrumented_by_opentelemetry
    if ours:
        logfire.instrument_httpx()
    yield
    if ours:
        HTTPXClientInstrumentor().uninstrument()


def _traces(capfire, name: str) -> set[int]:
    """The traces that the spans of this name belong to (or whose name begins like this)."""
    found = {s["context"]["trace_id"] for s in capfire.exporter.exported_spans_as_dict() if s["name"].startswith(name)}
    assert found, name
    return found


def test_the_gateway_and_the_tool_server_continue_the_callers_trace(capfire, outgoing_calls):
    alice = security_context("alice")
    with logfire.span("the question"):
        client.call_tool(alice, "kb_search", {"query": "refund policy"})
        asked_in = observability.trace_id()
    here = _traces(capfire, "the question")
    assert len(here) == 1
    assert _traces(capfire, "tool kb_search") == here
    assert _traces(capfire, "gateway ") == here
    # The audit row names the same trace, so it leads from the person to everything that happened.
    row = next(r for r in audit.tail(alice, 20) if r["event"] == "gateway.decision")
    assert row["detail"]["trace_id"] == asked_in


def _ask(app, path: str = "/", **headers) -> int:
    async def go():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://pod") as c:
            return (await c.get(path, headers=headers)).status_code

    import anyio
    return anyio.run(go)


async def _notes_a_span(scope, receive, send):
    logfire.info("inside")
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b""})


def test_a_program_of_its_own_continues_the_trace(capfire):
    assert _ask(observability.Standalone(_notes_a_span, "zta-test", continue_trace=True), **CALLER) == 200
    assert _traces(capfire, "inside") == {int(TRACE, 16)}


def test_a_page_open_to_the_internet_takes_no_trace_from_its_visitors(capfire):
    """The approval page is reached from outside: a stranger could otherwise write into somebody's trace. A program that
    says nothing about it takes none either (B-281)."""
    from services.approval_page.main import app
    assert app.continue_trace is False
    assert _ask(observability.Standalone(_notes_a_span, "zta-test"), **CALLER) == 200
    assert _traces(capfire, "inside") != {int(TRACE, 16)}


def test_only_programs_that_nobody_outside_can_reach_continue_a_trace():
    """The two pages open to the internet may not say continue_trace anywhere, also not where they start on a PC."""
    services = Path(observability.__file__).parent
    says = {str(f.relative_to(services).parts[0]) for f in services.rglob("*.py")
            if "continue_trace=True" in f.read_text(encoding="utf-8")}
    assert says == {"api", "gateway", "mcp_servers", "a2a", "token_service"}


@pytest.mark.parametrize("header", ["", "nonsense", f"00-{'0' * 32}-b7ad6b7169203331-01", "\x00"])
def test_a_broken_trace_header_changes_nothing(capfire, header):
    assert _ask(observability.Standalone(_notes_a_span, "zta-test", continue_trace=True), traceparent=header) == 200
    assert not _traces(capfire, "inside") & {0, int(TRACE, 16)}


@contextlib.contextmanager
def _collector():
    """A stand-in for the collector pod: (its address, the requests it got)."""
    got: list[tuple[str, dict, ExportTraceServiceRequest]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if self.headers.get("Content-Encoding") == "gzip":
                body = gzip.decompress(body)
            got.append((self.path, dict(self.headers), ExportTraceServiceRequest.FromString(body)))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            """Quiet: the test looks at what arrived."""

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/v1/traces", got
    finally:
        server.shutdown()
        server.server_close()


def _run_service(code: str, **env: str) -> subprocess.CompletedProcess:
    code = "from services import observability; observability.setup('zta-gateway'); import logfire\n" + code
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, check=False,
                          env={**os.environ, "LOGFIRE_TOKEN": "", "LOGFIRE_CONSOLE": "false", **env})


def test_what_reaches_the_collector_went_through_the_privacy_filter():
    token = ".".join(("eyJhbGciOiJFZERTQSJ9", "eyJzdWIiOiJhbGljZSJ9", "c2lnbmF0dXJl"))   # nobody's: made up here
    code = ("with logfire.span('policy: {tool}', tool='kb_search', user='alice', "
            f"note='Bearer {token}', url='http://api:8500/x?code=s3cr3t'):\n"
            "    pass\n"
            "logfire.force_flush()")
    with _collector() as (address, got):
        done = _run_service(code, OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=address)
    assert done.returncode == 0, done.stderr
    assert got, done.stderr
    assert {path for path, _, _ in got} == {"/v1/traces"}
    assert not any("authorization" in map(str.lower, headers) for _, headers, _ in got)   # the pod holds no token
    [resource] = [r for _, _, request in got for r in request.resource_spans]
    assert {a.key: a.value.string_value for a in resource.resource.attributes}["service.name"] == "zta-gateway"
    sent = str(got)
    assert "kb_search" in sent
    for secret in ("alice", "eyJhbGci", "c2lnbmF0", "s3cr3t"):
        assert secret not in sent, secret


def test_a_collector_that_never_answers_stops_nobody():
    code = "import time; start = time.monotonic()\nwith logfire.span('hello'): pass\nprint(time.monotonic() - start)"
    with socket.create_server(("127.0.0.1", 0)) as silent:   # takes the connection and says nothing
        address = f"http://127.0.0.1:{silent.getsockname()[1]}/v1/traces"
        done = _run_service(code, OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=address, OTEL_EXPORTER_OTLP_TIMEOUT="3")
    assert done.returncode == 0, done.stderr
    assert float(done.stdout) < 1   # sent in the background: the answer never waits for it
