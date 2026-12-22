"""What may and may not reach a log (docs/logging-standard.md, ADR 0025).

Every test here sends a marked secret or a marked piece of personal data down one path and then searches everything
the process would have exported or printed. Nothing is mocked on the way out: spans go through the same Logfire
settings the services use (observability.logfire_options()) into an in-memory exporter.
"""
import ast
import io
import json
import logging
import re
import subprocess
from pathlib import Path

import httpx
import logfire
import pytest
from logfire.testing import TestExporter
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from pydantic import BaseModel, ValidationError

from services import audit, config, killswitch, log_privacy, observability

REPO = Path(__file__).resolve().parents[2]
# Made up, and put together here so that the secret scanner in CI does not take this file for a leak.
JWT = ".".join(["eyJhbGciOiJFZERTQSJ9", "eyJzdWIiOiJ0b20iLCJjYW5hcnkiOjF9", "c2lnbmF0dXJlLWNhbmFyeS1zaWduYXR1cmU"])
VAULT_TOKEN = "hvs." + "CAESICANARYtokenvalue0123456789abcdefghijklmnop"
PEM = "-----BEGIN {0}-----\nMC4CAQAwCANARY\n-----END {0}-----".format("PRIVATE KEY")


@pytest.fixture
def spans(monkeypatch):
    """Everything this process would export, as one searchable text, with the services' own Logfire settings."""
    monkeypatch.setattr(config, "TRACE_CONTENT", False)
    exporter = TestExporter()
    logfire.configure(send_to_logfire=False, console=False, inspect_arguments=False,
                      additional_span_processors=[SimpleSpanProcessor(exporter)],
                      metrics=logfire.MetricsOptions(additional_readers=[InMemoryMetricReader()]),
                      **observability.logfire_options())

    def text() -> str:
        logfire.force_flush()
        exported = exporter.exported_spans_as_dict(include_resources=False)
        for span in exported:   # random ids and clock times: any short number turns up in them sooner or later
            for key in ("context", "parent", "start_time", "end_time"):
                span.pop(key, None)
            for event in span.get("events", []):
                event.pop("timestamp", None)
        return json.dumps(exported, default=str, ensure_ascii=False)

    yield text
    logfire.configure(send_to_logfire=False, console=False)


# ------------------------------------------------------------------ 1. secrets, wherever they turn up

@pytest.mark.parametrize("secret", [
    VAULT_TOKEN, JWT, "sk-proj-" + "CANARY0123456789abcdefghijkl", "AKIA" + "CANARY1234567890",
    "glpat-" + "CANARY0123456789abcd", PEM, "4111 1111 1111 1111",
], ids=["vault", "jwt", "openai", "aws", "gitlab", "pem", "card"])
def test_a_secret_inside_ordinary_text_is_removed(spans, secret):
    logfire.info("provider said {answer}", answer=f"refused, you sent {secret} to us")
    out = spans()
    assert "refused, you sent" in out
    assert secret not in out and "CANARY" not in out and "4111" not in out


@pytest.mark.parametrize("url,gone", [
    ("postgresql://app:CANARYPW@db:5432/zta", "CANARYPW"),
    ("https://x.test/cb?code=CANARYCODE&state=CANARYSTATE", "CANARY"),
    ("redis://:CANARYPW@redis:6379/0", "CANARYPW"),
    ("postgresql://app:CANARY/PW@db:5432/zta", "CANARY"),   # "/", "#" and "?" in a password end the host too early
    ("postgresql://app:CANARY#PW@db:5432/zta", "CANARY"),
    ("postgresql://app:PW?CANARY@db:5432/zta", "PW"),
    ("postgresql://app:4711#CANARY@db:5432/zta", "4711"),
])
def test_urls_lose_their_password_and_their_query(spans, url, gone):
    logfire.info("calling {url}", url=url)
    out = spans()
    assert gone not in out
    assert url.split("://")[0] + "://" in out   # where the call went is still there


@pytest.mark.parametrize("field", ["verdict", "rule", "reason", "event", "decision", "error_type", "status"])
def test_our_own_words_for_what_happened_stay_readable(spans, field):
    """Logfire's own patterns hide any value with "auth" or "session" in it: a refusal without its verdict is
    useless to whoever reads it. Text in the same field is still filtered."""
    logfire.warn("refused", **{field: "unauthenticated"})
    logfire.warn("refused", **{field: "the password is CANARYPW"})
    out = spans()
    assert "unauthenticated" in out and "CANARYPW" not in out


def test_nobody_has_no_pseudonym(spans):
    logfire.info("gateway", user="?")
    logfire.info("gateway", user=None)
    assert "u-" not in spans()


def test_a_bearer_header_quoted_in_an_error_is_removed(spans):
    logfire.warn("refused: {error}", error="header was 'Authorization: Bearer CANARYopaque123456'")
    assert "CANARY" not in spans()


def test_line_breaks_cannot_forge_a_second_log_line(spans):
    logfire.warn("refused {tool}", tool="x\r\n2026-12-22 INFO signed in: admin\x1b[2K")
    out = spans()
    assert "signed in: admin" in out          # visible as what it is, one value
    assert "\\r" not in out.replace("\\\\r", "") and "\\u001b" not in out
    line = log_privacy.clean_text("a\r\nb\x1b[2Kc")
    assert "\n" not in line and "\r" not in line and "\x1b" not in line


# ------------------------------------------------------------------ 2. people

def test_traces_name_people_by_a_keyed_pseudonym(spans):
    logfire.info("policy: {tool} for {user}", tool="kb_search", user="priya.canary", requested_by="priya.canary")
    out = spans()
    assert "priya.canary" not in out
    assert out.count(log_privacy.pseudonym("priya.canary")) >= 3   # message and both fields, the same each time


def test_a_pseudonym_cannot_be_found_by_guessing_names_without_the_key(monkeypatch):
    mine = log_privacy.pseudonym("tom")
    assert mine == log_privacy.pseudonym("tom") != log_privacy.pseudonym("bob")
    monkeypatch.setattr(config, "LOG_KEY", "another key, another set of names " * 2)
    assert log_privacy.pseudonym("tom") != mine


def test_a_digest_of_a_short_value_cannot_be_found_by_guessing(monkeypatch):
    import hashlib
    d = observability.digest("tom@foodcart.test")
    assert hashlib.sha256(b"tom@foodcart.test").hexdigest() not in str(d)
    assert d == observability.digest("tom@foodcart.test")
    monkeypatch.setattr(config, "LOG_KEY", "another key, another set of digests " * 2)
    assert d != observability.digest("tom@foodcart.test")


def test_email_addresses_and_client_addresses_are_shortened(spans):
    logfire.info("could not send to {recipient}", recipient="tom.canary@foodcart.test", **{"net.peer.ip": "203.0.113.77"})
    out = spans()
    assert "tom.canary" not in out and "@foodcart.test" in out       # which organisation, not which person
    assert "203.0.113.77" not in out and "203.0.113.x" in out


# ------------------------------------------------------------------ 3. exceptions

class _Step(BaseModel):
    to: int


def test_an_exception_keeps_its_type_and_place_but_not_the_values(spans):
    with pytest.raises(ValidationError):
        with logfire.span("work"):
            _Step.model_validate({"to": "CANARY salary is 92000"})
    out = spans()
    assert "CANARY" not in out and "92000" not in out
    assert "ValidationError" in out and "test_logging.py" in out


def test_safe_error_says_what_failed_without_the_input():
    with pytest.raises(ValidationError) as bad:
        _Step.model_validate({"to": "CANARY"})
    text = log_privacy.safe_error(bad.value)
    assert "CANARY" not in text and "to" in text and text.startswith("ValidationError")
    assert log_privacy.safe_error(RuntimeError(f"401 for {VAULT_TOKEN}")).startswith("RuntimeError: 401 for")
    assert "hvs." not in log_privacy.safe_error(RuntimeError(f"401 for {VAULT_TOKEN}"))
    assert len(log_privacy.safe_error(RuntimeError("x" * 5000))) < 400


def test_a_database_error_does_not_quote_the_row():
    import psycopg
    with psycopg.connect(config.DATABASE_URL) as conn:
        with pytest.raises(psycopg.Error) as bad:
            conn.execute("SELECT 'CANARY-row'::uuid")
    text = log_privacy.safe_error(bad.value)
    assert "CANARY" not in text and "22P02" in text


# ------------------------------------------------------------------ 4. HTTP and SQL instrumentation

def test_outgoing_calls_record_no_headers_and_no_query(spans):
    transport = httpx.MockTransport(lambda r: httpx.Response(200, headers={"x-canary": "CANARYRESP"}, json={}))
    with httpx.Client(transport=transport) as client:
        logfire.instrument_httpx(client, **observability.httpx_options())
        client.get("https://vault.test/v1/creds?token=CANARYQS", headers={"X-Vault-Token": VAULT_TOKEN})
    out = spans()
    assert "/v1/creds" in out
    assert "CANARY" not in out and "x-vault-token" not in out.lower()


def _app():
    from fastapi import FastAPI
    from pydantic import Field

    class Body(BaseModel):
        model_config = {"extra": "forbid"}
        message: str = Field(max_length=20)

    app = FastAPI()

    @app.post("/chat")
    def chat(body: Body):
        return {}

    logfire.instrument_fastapi(app, **observability.fastapi_options())
    return app


def test_a_refused_request_is_traced_without_what_was_sent(spans):
    from fastapi.testclient import TestClient
    r = TestClient(_app()).post("/chat?access_token=CANARYQS&email=priya@x.test",
                                json={"message": "CANARY my salary is 92000 " * 3, "note": "CANARYEXTRA"},
                                headers={"X-Vault-Token": "CANARYHDR", "Referer": "http://ui/?code=CANARYREF"})
    assert r.status_code == 422
    out = spans()
    assert "CANARY" not in out and "92000" not in out and "priya" not in out
    assert "string_too_long" in out and "extra_forbidden" in out   # why it was refused, and which field


def test_sql_text_loses_its_literal_values(spans):
    statement = "INSERT INTO kb VALUES ('kb-1', 'Bob''s CANARY refund', 5); SELECT $$CANARY body$$"
    logfire.info("query", **{"db.statement": statement})
    out = spans()
    assert "INSERT INTO kb VALUES" in out and "CANARY" not in out


# ------------------------------------------------------------------ 5. the web server's own access log

def test_the_access_log_drops_the_query_string():
    out = io.StringIO()
    handler = logging.StreamHandler(out)
    log = logging.getLogger("uvicorn.access")
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    try:
        log_privacy.guard_standard_logging()
        log.info('%s - "%s %s HTTP/%s" %d', "203.0.113.77:5000", "GET", "/tickets?access_token=CANARY", "1.1", 200)
    finally:
        log.removeHandler(handler)
    assert "/tickets" in out.getvalue() and "CANARY" not in out.getvalue()


# ------------------------------------------------------------------ 6. the policy engine's decision log

OPA_IMAGE = "openpolicyagent/opa:1.23.2-static"


def test_opa_decision_log_holds_the_verdict_and_not_the_arguments(tmp_path):
    """Asks a real OPA, started the way docker-compose.yml starts it, and reads what it printed."""
    import shutil
    import time

    if not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode:
        pytest.skip("needs Docker")
    compose = (REPO / "docker-compose.yml").read_text(encoding="utf-8")
    assert '"decision_logs.console=true"' in compose
    cid = subprocess.run(["docker", "run", "-d", "-p", "127.0.0.1::8181", "-v", f"{REPO / 'policy'}:/policy:ro", OPA_IMAGE,
                          "run", "--server", "--addr", "0.0.0.0:8181", "--set", "decision_logs.console=true", "/policy"],
                         capture_output=True, text=True, check=True).stdout.strip()
    try:
        port = subprocess.run(["docker", "port", cid, "8181"], capture_output=True, text=True,
                              check=True).stdout.split(":")[-1].strip()
        with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False) as opa:
            for _ in range(50):
                try:
                    if opa.get("/health").status_code == 200:
                        break
                except httpx.HTTPError:
                    pass
                time.sleep(0.2)
            r = opa.post("/v1/data/zta/decision", json={"input": {
                "tenant": "foodcart", "role": "manager", "user": "tom.canary", "tool": "send_email",
                "args": {"to": "CANARY@foodcart.test", "subject": "CANARY", "body": "CANARY salary"},
                "context": {"untrusted": False, "note": "CANARY"}}})
            assert r.json()["result"]["verdict"] == "approve"   # the mask changes the log, never the decision
        log = subprocess.run(["docker", "logs", cid], capture_output=True, text=True)
        text = log.stdout + log.stderr
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    line = next(json.loads(x) for x in text.splitlines() if '"zta/decision"' in x)
    assert "canary" not in json.dumps(line).lower()
    assert line["input"] == {"tenant": "foodcart", "role": "manager", "tool": "send_email",
                             "args": ["body", "subject", "to"], "context": {"untrusted": False}}
    assert line["result"]["verdict"] == "approve" and line["result"]["rule"]


# ------------------------------------------------------------------ 7. settings, uploads, page

def test_the_settings_check_prints_no_password(monkeypatch, capsys):
    monkeypatch.setattr(config, "settings", config.settings.model_copy(update={
        "DATABASE_URL": "postgresql://app:CANARYPW@db:5432/zta", "REDIS_URL": "redis://:CANARYPW@redis:6379/0",
        "OPENAI_API_KEY": "CANARYKEY"}))
    config.main()
    out = capsys.readouterr().out
    assert "CANARY" not in out and "@db:5432/zta" in out


def test_content_tracing_is_refused_outside_a_local_machine():
    values = {"TRACE_CONTENT": "on", "LOGFIRE_ENVIRONMENT": "aws"}
    with pytest.raises(ValidationError, match="TRACE_CONTENT"):
        config.Settings(_env_file=None, **values)
    assert config.Settings(_env_file=None, **values | {"LOGFIRE_ENVIRONMENT": "local"}).TRACE_CONTENT == "on"


def test_secrets_stay_out_even_with_content_tracing_on(spans, monkeypatch):
    monkeypatch.setattr(config, "TRACE_CONTENT", True)
    logfire.info("asked {question}", question=f"my salary is 92000 and my token is {VAULT_TOKEN}", client_token="CANARYT")
    out = spans()
    assert "my salary is 92000" in out and "CANARY" not in out


# ------------------------------------------------------------------ 8. the audit log

def test_audit_rows_carry_the_trace_id_so_a_trace_can_be_followed_back(spans):
    scope = killswitch.Scope("quickcart", "admin", "omar")
    with logfire.span("request") as span:
        seq = audit.record(scope, "test.trace", {"verdict": "deny"})
        trace_id = f"{span.get_span_context().trace_id:032x}"
    row = next(r for r in audit.tail(scope, 5) if r["seq"] == seq)
    assert row["detail"]["trace_id"] == trace_id and row["actor"] == "omar"
    assert audit.verify(scope)["ok"]


def test_a_killed_run_is_recorded_without_the_text_the_admin_typed(spans):
    from services.agent import supervisor
    from tests.helpers import security_context
    ctx = security_context("tom", "foodcart", "manager")
    supervisor.close_run(ctx, {"id": "r1", "status": "killed", "kill_id": 7,
                               "end_reason": "Stopped by the kill switch for this person (#7, by omar): CANARY reason"}, "")
    row = next(r for r in audit.tail(ctx, 5) if r["event"] == "run.end")
    assert row["detail"]["end_reason"] == "kill switch #7"
    assert "CANARY" not in json.dumps(row) and "CANARY" not in spans()


def _events(user: str, tenant: str, role: str, event: str) -> list[dict]:
    from tests.helpers import security_context
    return [r for r in audit.tail(security_context(user, tenant, role), 30) if r["event"] == event]


def test_a_refused_request_is_in_the_audit_log(api, token):
    r = api.get("/audit?limit=5&note=CANARY", headers={"Authorization": f"Bearer {token('alice')}"})
    assert r.status_code == 403
    row = _events("alice", "foodcart", "developer", "access.refused")[0]
    assert row["actor"] == "alice" and row["detail"]["path"] == "/audit" and row["detail"]["method"] == "GET"
    assert row["detail"]["rule"] and "CANARY" not in json.dumps(row)


def test_reading_the_audit_log_is_itself_recorded(api, token):
    headers = {"Authorization": f"Bearer {token('omar')}"}
    before = len(_events("omar", "quickcart", "admin", "audit.read"))
    assert api.get("/audit?limit=5", headers=headers).status_code == 200
    rows = _events("omar", "quickcart", "admin", "audit.read")
    assert (len(rows) > before or len(rows) == 30) and rows[0]["detail"]["rows"] == 5


def test_a_token_stopped_by_the_kill_switch_is_in_the_audit_log(api, token):
    from tests.helpers import security_context
    headers = {"Authorization": f"Bearer {token('nina')}"}
    admin = security_context("omar", "quickcart", "admin")
    kill = killswitch.press(admin, scope="user", reason="CANARY reason", user="nina")
    try:
        assert api.get("/auth/me", headers=headers).status_code == 401
    finally:
        killswitch.lift(admin, kill["id"])
    row = _events("nina", "quickcart", "hr", "auth.token_refused")[0]
    assert row["detail"]["reason"] == "kill_switch" and row["actor"] == "nina" and "CANARY" not in json.dumps(row)


def test_a_section_name_typed_by_a_client_is_not_repeated(spans):
    from services.ingest import pipeline
    from tests.helpers import security_context
    ctx = security_context("tom", "foodcart", "manager")
    with pytest.raises(pipeline.IngestRefused):
        pipeline.ingest(ctx, "note.txt", b"hello", "CANARY ravi@foodcart.test")
    row = next(r for r in audit.tail(ctx, 5) if r["event"] == "document.rejected")
    assert "CANARY" not in spans() and "CANARY" not in json.dumps(row)


def test_the_ids_in_an_approval_answer_are_not_repeated(api, token, spans):
    r = api.post("/chat/approve", headers={"Authorization": f"Bearer {token('alice')}"},
                 json={"conversation_id": "00000000-0000-4000-8000-000000000001",
                       "decisions": {"CANARY ravi@foodcart.test": "approve"}})
    assert r.status_code >= 400
    assert "CANARY" not in spans()


def test_whois_finds_the_person_behind_a_pseudonym(capsys):
    assert audit._main(["whois", log_privacy.pseudonym("alice")]) == 0
    assert "alice@foodcart" in capsys.readouterr().out
    assert audit._main(["whois", "u-000000000000"]) == 1


# ------------------------------------------------------------------ 9. each service on its own, as in the cloud

STANDALONE = ["services.gateway.main:app", "services.mcp_servers.kb_search:app", "services.mcp_servers.tickets:app",
              "services.mcp_servers.email_sender:app", "services.mcp_servers.code_runner:app",
              "services.mcp_servers.web_search:app", "services.a2a.researcher:app"]


@pytest.mark.parametrize("target", STANDALONE)
def test_a_service_started_on_its_own_configures_its_logs(target):
    """uvicorn starts these apps directly: without setup() their security events went nowhere."""
    import importlib
    module, name = target.split(":")
    app = getattr(importlib.import_module(module), name)
    assert isinstance(app, observability.Standalone) and app.service_name.startswith("zta-")


def test_the_gateway_on_its_own_logs_refusals_and_no_query_string(tmp_path):
    import os
    import socket
    import sys
    import time
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    out = tmp_path / "gateway.log"
    env = {**os.environ, "LOGFIRE_TOKEN": "", "LOGFIRE_CONSOLE": "true", "TRACE_CONTENT": "off", "PYTHONIOENCODING": "utf-8"}
    with out.open("wb") as f:
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "services.gateway.main:app", "--host", "127.0.0.1",
                                 "--port", str(port)], cwd=REPO, env=env, stdout=f, stderr=subprocess.STDOUT)
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False) as gateway:
                for _ in range(150):
                    try:
                        gateway.get("/health")
                        break
                    except httpx.HTTPError:
                        time.sleep(0.2)
                r = gateway.post("/mcp?token=CANARYQUERY", headers={"Authorization": "Bearer CANARYTOKEN"}, json={})
                assert r.status_code == 401
        finally:
            proc.terminate()
            proc.wait(20)
    text = out.read_text(encoding="utf-8", errors="replace")
    assert "CANARY" not in text and "LogfireNotConfigured" not in text
    assert "unauthenticated" in text and '"POST /mcp HTTP/1.1" 401' in text


# ------------------------------------------------------------------ 10. the platform's own logs

def test_a_setting_that_does_not_parse_is_not_printed():
    with pytest.raises(config.BadSettings) as refused:
        config.load(DATABASE_URL="CANARYPW-not-a-url", LOG_KEY="CANARYshort")
    assert "DATABASE_URL" in str(refused.value) and "CANARY" not in str(refused.value)


def test_vault_records_who_read_which_secret():
    assert "vault audit enable file file_path=stdout" in (REPO / "vault/init.sh").read_text(encoding="utf-8")


def test_the_firewalls_log_leaves_out_tokens_cookies_and_queries():
    tf = (REPO / "infra/session/alb.tf").read_text(encoding="utf-8")
    block = tf.split('"aws_wafv2_web_acl_logging_configuration"')[1]
    assert {"authorization", "cookie", "referer"} <= set(re.findall(r'name = "([a-z-]+)"', block))
    assert "query_string {}" in block


def test_every_pod_hashes_with_the_same_key():
    from tests.attacks.test_security_review import _pods, _rendered_chart
    pods = _pods(_rendered_chart())
    for name in ("api", "ui", "gateway", "mcp-kb-search", "mcp-tickets", "mcp-email", "mcp-code-runner"):
        env = {e["name"]: e for c in pods[name]["containers"] for e in c.get("env", [])}
        assert env["LOG_KEY"]["valueFrom"]["secretKeyRef"]["key"] == "log-key", name
        assert "TRACE_CONTENT" not in env or env["TRACE_CONTENT"].get("value") == "off", name


# ------------------------------------------------------------------ 11. every call site, now and later

LEVELS = {"trace", "debug", "info", "notice", "warn", "warning", "error", "fatal", "exception", "span", "log",
          "set_attribute"}


def _fields_in_code() -> dict[str, set[str]]:
    """{field name: files} for every value handed to Logfire anywhere in services/."""
    found: dict[str, set[str]] = {}
    for path in sorted((REPO / "services").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in LEVELS):
                continue
            owner = node.func.value
            name = owner.id if isinstance(owner, ast.Name) else ""
            if name != "logfire" and not (node.func.attr == "set_attribute" and name in ("span", "s")):
                continue
            where = f"{path.relative_to(REPO).as_posix()}:{node.lineno}"
            if node.func.attr == "set_attribute":
                assert isinstance(node.args[0], ast.Constant), f"{where}: the attribute's name must be written out"
                found.setdefault(node.args[0].value, set()).add(where)
                continue
            assert isinstance(node.args[0], ast.Constant), f"{where}: the message must be a fixed template"
            for kw in node.keywords:
                if kw.arg and not kw.arg.startswith("_"):
                    found.setdefault(kw.arg, set()).add(where)
    return found


def _fields_documented() -> set[str]:
    text = (REPO / "docs" / "logging-standard.md").read_text(encoding="utf-8")
    table = text.split("<!-- fields:start -->")[1].split("<!-- fields:end -->")[0]
    return {name for line in table.splitlines() if line.startswith("| `") for name in re.findall(r"`([^`]+)`",
                                                                                                 line.split("|")[1])}


def test_every_logged_field_is_in_the_standard():
    """A new field needs a line in docs/logging-standard.md that says what it holds: that is the review."""
    code, documented = _fields_in_code(), _fields_documented()
    assert {k: sorted(v) for k, v in code.items() if k not in documented} == {}
    assert sorted(documented - set(code)) == []


def test_no_call_site_logs_the_raw_text_of_an_exception():
    bad = []
    for path in sorted((REPO / "services").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in LEVELS
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "logfire"):
                for kw in node.keywords:
                    source = ast.unparse(kw.value)
                    if re.search(r"\bstr\(exc\d?\)|\{exc\d?\}|\{str\(exc", source):
                        bad.append(f"{path.relative_to(REPO).as_posix()}:{node.lineno} {kw.arg}={source}")
    assert bad == []
