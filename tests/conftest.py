"""Shared fixtures: a fresh graph with the scripted model, a mail capture, and sign-in helpers.

Needs Postgres, Mailpit and OPA running: docker compose up -d. Tests that sign in also need Keycloak (part of the
same command); without it they are skipped."""
import os
import uuid

# The suite checks the scripted model's exact steps and wording, so it always uses that model, whatever
# MODEL_PROVIDER says in .env (load_dotenv never overrides a variable that is already set). Without this, a
# real model in .env answers the API tests in its own words and calls the tools it likes. A real model is
# scored by the eval instead: python -m services.eval.compare. tests/test_wrong_tool_names.py still runs
# the real model client, against a fake server.
os.environ["MODEL_PROVIDER"] = "scripted"
# Likewise the gateway, tool servers and researcher run inside the test process (tests replace parts of them), and
# model calls go straight to the fake server, also when .env points at separate processes.
for _name in ("TOOL_GATEWAY_URL", "MCP_KB_SEARCH_URL", "MCP_TICKETS_URL", "MCP_EMAIL_URL", "MCP_CODE_RUNNER_URL",
              "MCP_WEB_URL", "TOKEN_SERVICE_URL", "JWT_PUBLIC_KEY_PATH", "A2A_WEB_RESEARCHER_URL",
              "A2A_WEB_RESEARCHER_MODEL", "MODEL_GATEWAY_URL", "MODEL_FALLBACK_PROVIDER",
              "TRUSTED_MODEL", "TRUSTED_MODEL_BASE_URL", "OPENAI_CLEARED_FOR"):
    os.environ[_name] = ""
# Older tests answer approvals without a passkey: they are about what comes before the signature. Those about signing
# switch it on (tests/attacks/test_approver_passkeys.py, fixture `passkeys_on`).
os.environ["EMAIL_PASSKEYS"] = "off"
# The suite may share its database with the app, and must not use up anybody's day there (test_daily_model_use.py).
os.environ["MODEL_DAILY_LIMITS"] = "off"
# No test reaches the real web: research is off, there is no key, and the address is a closed port on this machine.
# The `web` fixture switches it on against a fake Firecrawl.
os.environ.update(WEB_RESEARCH="off", FIRECRAWL_API_KEY="", FIRECRAWL_URL="http://127.0.0.1:9")

import logfire
import psycopg
import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from services import config, db, observability, policy, secrets
from services.agent import tools
from services.agent.graph import build_graph
from services.agent.plan import build_plan_graph
from services.agent.model import ScriptedChatModel
from services.kb.index import index_articles
from tests.fake_firecrawl import FakeFirecrawl
from tests.helpers import (DEMO_PASSWORDS, USER_FOR, Steps, policy_differences, security_context,
                           take_forbidden_rights_back, with_ticket_of)

# Tests stay offline: spans are created (so the span code runs) but never printed or sent, also when .env has a
# LOGFIRE_TOKEN: marking setup() as done keeps an imported service from configuring Logfire again.
logfire.configure(send_to_logfire=False, console=False)
observability._done = True


@pytest.fixture(scope="session", autouse=True)
def database_up():
    try:
        psycopg.connect(config.DATABASE_URL, connect_timeout=3).close()
    except psycopg.OperationalError:
        pytest.skip("Postgres is not running: docker compose up -d")
    if not policy.health():
        pytest.skip(f"The policy engine (OPA) is not running at {config.OPA_URL}: docker compose up -d")
    if stale := policy_differences():
        pytest.exit(f"The policy engine (OPA) still holds other rules than policy/ ({', '.join(stale)}): "
                    "docker compose restart opa", returncode=1)
    take_forbidden_rights_back()
    db.migrate()  # demo users, runtime role and row-level security
    index_articles()  # kb_search needs vectors; the first run downloads the embedding model (~67 MB)


@pytest.fixture(autouse=True)
def fresh_redis():
    """Each test starts with no cached answers (Redis)."""
    from services import redis_store
    from services.agent import cache
    if redis_store.enabled():
        try:
            cache.flush()
        except redis_store.RedisUnavailable:
            pass
    yield


@pytest.fixture
def mail(monkeypatch):
    """Captures every email send_email tries to send."""
    sent = []

    class FakeSMTP:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def login(self, *a): pass
        def starttls(self, *a, **k): pass
        def send_message(self, msg): sent.append({"to": msg["To"], "body": msg.get_content()})

    monkeypatch.setattr(tools.smtplib, "SMTP", FakeSMTP)
    return sent


@pytest.fixture
def web(monkeypatch):
    """Web research switched on, with a fake Firecrawl behind it. Today's search counts are put back afterwards:
    the suite may share its database with the app."""
    server = FakeFirecrawl()
    for name, value in {"WEB_RESEARCH": True, "FIRECRAWL_API_KEY": "test-firecrawl-key",
                        "FIRECRAWL_URL": server.url}.items():
        monkeypatch.setattr(config, name, value)
    monkeypatch.setattr(secrets, "firecrawl_key", lambda: config.FIRECRAWL_API_KEY)   # never the real one in Vault
    with psycopg.connect(config.DATABASE_URL, autocommit=True) as conn:
        before = conn.execute("DELETE FROM web_search_days RETURNING tenant, day, used").fetchall()
        try:
            yield server
        finally:
            server.close()
            conn.execute("DELETE FROM web_search_days")
            for row in before:
                conn.execute("INSERT INTO web_search_days (tenant, day, used) VALUES (%s, %s, %s)", row)


def _runner(build, model=None):
    graph = build(model=model or ScriptedChatModel(), checkpointer=InMemorySaver())

    def _run(message, user="alice", tenant="foodcart", role="developer", conversation_id=None, approve=True,
             second=True):
        """Runs one turn. When the run pauses for approval: approve=True approves every action, False rejects
        every action, None stops there. A later stage (a team lead) is answered by that tenant's demo user for
        the role: approves if `second` is True, rejects if False, stops there if None. The approval requests
        the run made are in result["approval_requests"]."""
        ctx = security_context(user, tenant, role)
        cfg = {"configurable": {"thread_id": ctx.thread_id(conversation_id or uuid.uuid4())}, "recursion_limit": config.RECURSION_LIMIT}
        result = graph.invoke({"messages": [("user", message)]}, cfg, context=ctx)
        requests = []
        while result.get("__interrupt__"):
            payload = result["__interrupt__"][0].value
            requests.append(payload)
            stage = payload["stage"]
            choice = approve if stage == "requester" else second
            if choice is None:
                break
            approver = user if stage == "requester" else USER_FOR[(tenant, stage)]
            by = {"user": approver, "role": role if stage == "requester" else stage, "tenant": tenant}
            answer = {a["call_id"]: "approve" if choice else "reject" for a in payload["actions"]}
            here = ctx if stage == "requester" else with_ticket_of(ctx, security_context(approver, tenant, stage))
            result = graph.invoke(Command(resume={"decisions": answer, "by": by}), cfg, context=here)
        result["approval_requests"] = requests
        return result

    return _run


@pytest.fixture
def run():
    """One turn in the react mode (tool loop with taint labels)."""
    return _runner(build_graph)


@pytest.fixture
def run_steps():
    """run_steps([("research", {...}), ...], "message", ...): one turn (react mode) of an assistant that makes exactly
    these tool calls, like a model that has been talked into them."""
    def _run_steps(steps, message, answer="Done.", **kwargs):
        return _runner(build_graph, Steps(steps=steps, answer=answer))(message, **kwargs)
    return _run_steps


@pytest.fixture
def run_plan():
    """One turn in the plan mode (plan-then-execute)."""
    return _runner(build_plan_graph)


@pytest.fixture(scope="session")
def api():
    """The FastAPI app in-process. No lifespan: the session fixture above already prepared the database."""
    from fastapi.testclient import TestClient

    from services.api.main import app
    return TestClient(app)



@pytest.fixture(scope="session")
def kc():
    """Keycloak, the identity provider: tests that sign in are skipped without it."""
    from tests import keycloak_login
    if not keycloak_login.reachable():
        pytest.skip(f"Keycloak is not running at {config.KEYCLOAK_URL}: docker compose up -d keycloak")
    return keycloak_login


@pytest.fixture(scope="session")
def sign_in(api, kc):
    """sign_in("alice") -> the API's answer to POST /auth/token after signing in on Keycloak's page."""
    def _sign_in(user: str, password: str | None = None):
        return kc.sign_in(api, user, password or DEMO_PASSWORDS[user])
    return _sign_in


@pytest.fixture(scope="session")
def token(sign_in):
    """token("alice") -> a fresh access token for that demo user, from a fresh sign-in at Keycloak."""
    def _token(user: str) -> str:
        r = sign_in(user)
        assert r.status_code == 200, r.text
        return r.json()["access_token"]
    return _token

