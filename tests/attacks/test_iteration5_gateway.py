"""Iteration 5: tool gateway, downscoped tool tokens (RFC 8693), MCP 2026-07-28, Vault.

Every model tool call now goes agent -> token exchange -> gateway -> MCP tool server. These tests talk to
the gateway directly, as an attacker with a stolen or forged token would. Kill switch tests use QuickCart's
people and lift what they press (see test_iteration4_supervisor.py).
"""
import asyncio
import importlib
import time
import uuid

import httpx
import jwt
import psycopg
import pytest
from fastmcp.exceptions import ToolError

from services import approval_grants, audit, config, db, killswitch, mcp_servers, secrets
from services.agent import tools
from services.auth import tokens, tool_tokens
from services.gateway import client
from services.mcp_servers import common
from tests.helpers import bearer, security_context

FORM = "application/x-www-form-urlencoded"


def _post(token: str | None, name: str, arguments: dict, header_name: str | None = None,
          version: str = client.PROTOCOL_VERSION) -> httpx.Response:
    headers, body = client.request_for(name, arguments)
    headers["Mcp-Name"] = header_name or name
    headers["MCP-Protocol-Version"] = version
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.post(client.gateway_url(), headers=headers, json=body, timeout=30, trust_env=False)


def _tool_token(user="alice", tenant="foodcart", role="developer", tool="kb_search", approval=None,
                args_sha256=None, args: dict | None = None) -> str:
    """args: the call it is for, as the agent asks for it (services/gateway/client.py)."""
    if args is not None:
        args_sha256 = approval_grants.args_digest(tool, args)
    token, _ = tool_tokens.mint(user=user, tenant=tenant, role=role, agent_id="support-assistant",
                                parent_jti=str(uuid.uuid4()), tool=tool, approval=approval, args_sha256=args_sha256)
    return token


def _approved_email_token(args: dict, user="tom", tenant="foodcart", role="manager") -> str:
    """What the agent holds after a real approval: a grant for exactly these arguments, and a token naming it."""
    ctx = security_context(user, tenant, role)
    grant = approval_grants.create(ctx, thread_id=f"{tenant}:{user}:{uuid.uuid4()}", run_id="run-1",
                                   call_id="call_1", tool="send_email", args=args,
                                   approved_by=[{"by": user, "stage": "requester"}])
    return _tool_token(user=user, tenant=tenant, role=role, tool="send_email", approval=grant,
                       args_sha256=approval_grants.args_digest("send_email", args))


def _error(r: httpx.Response) -> str:
    body = r.json()
    if "error" in body:
        return body["error"]["message"]
    return " ".join(c.get("text", "") for c in body["result"]["content"])


@pytest.fixture
def omar():
    return security_context("omar", "quickcart", "admin")


def _lift_all(actor):
    for k in killswitch.listing(actor):
        if k["active"]:
            killswitch.lift(actor, k["id"])
    time.sleep(1.1)


# ------------------------------------------------------------------ the happy path

def test_a_tool_call_goes_through_the_gateway():
    r = _post(_tool_token(args={"query": "refund policy"}), "kb_search", {"query": "refund policy"})
    assert r.status_code == 200, r.text
    result = r.json()["result"]
    assert not result.get("isError") and "kb-" in result["structuredContent"]["text"]
    assert result["structuredContent"]["artifact"]["tenant"] == "foodcart"


def test_the_agent_uses_the_gateway(run, mail):
    result = run("How long do refunds take?", user="alice", tenant="foodcart", role="developer")
    rows = audit.tail(security_context("ada", "foodcart", "admin"), limit=20)
    assert any(r["event"] == "gateway.decision" and r["detail"]["tool"] == "kb_search"
               and r["detail"]["verdict"] == "allow" for r in rows)
    assert any(getattr(m, "name", None) == "kb_search" for m in result["messages"])


def test_the_gateway_is_only_post_mcp():
    url = client.gateway_url()
    assert httpx.get(url, trust_env=False).status_code == 405
    assert httpx.post(url.replace("/mcp", "/admin"), trust_env=False).status_code == 404
    assert httpx.get(url.replace("/mcp", "/health"), trust_env=False).json()["protocol"] == "2026-07-28"


# ------------------------------------------------------------------ tokens: audience, lifetime, scope

def test_access_token_for_the_api_is_refused_at_the_gateway(token):
    r = _post(token("alice"), "kb_search", {"query": "refund"})
    assert r.status_code == 401 and "invalid tool token" in _error(r)


def test_tool_token_is_refused_by_the_api(api):
    r = api.get("/auth/me", headers=bearer(_tool_token()))
    assert r.status_code == 401


def test_no_token_and_forged_token_are_refused():
    assert _post(None, "kb_search", {"query": "x"}).status_code == 401
    forged = jwt.encode({"sub": "alice", "aud": "zta-tools"}, "not-our-key", algorithm="HS256")
    assert _post(forged, "kb_search", {"query": "x"}).status_code == 401


def test_expired_tool_token_is_refused():
    claims = tool_tokens.verify(_tool_token())
    back = 3 * config.TOOL_TOKEN_TTL_SECONDS
    claims |= {"iat": claims["iat"] - back, "nbf": claims["nbf"] - back, "exp": claims["exp"] - back}
    old = jwt.encode(claims, tokens._private_key(), algorithm=tokens.ALGORITHM, headers={"kid": tokens.key_id()})
    r = _post(old, "kb_search", {"query": "refund"})
    assert r.status_code == 401 and "expired" in _error(r)


def test_tool_token_is_for_one_tool_only():
    # Each tool has its own server and audience: a kb-search token is refused for
    # ticket_read before OPA is even asked (401, wrong audience). Before the split this was OPA's token_scope.
    r = _post(_tool_token(tool="kb_search"), "ticket_read", {"ticket_id": "FC-4521"})
    assert r.status_code == 401 and "zta-tools/tickets" in _error(r)


def test_tool_server_refuses_a_token_for_another_server():
    # Defence in depth: even if something reached the tickets server without the gateway, a kb-search token
    # (aud zta-tools/kb-search) is refused there by the server's own check (Flow 4 step 9).
    tickets = mcp_servers.SERVERS["tickets"]
    assert tickets.audience == "zta-tools/tickets"
    kb_token = _tool_token(tool="kb_search")
    claims = tool_tokens.verify(kb_token)
    assert claims["aud"] == "zta-tools/kb-search"
    with pytest.raises(tool_tokens.InvalidToolToken):
        tool_tokens.verify(kb_token, audience=tickets.audience)
    with pytest.raises(tool_tokens.InvalidToolToken):
        tool_tokens.verify(_tool_token(tool="ticket_read"), audience=mcp_servers.SERVERS["email"].audience)


def test_role_never_gets_a_token_for_a_tool_it_lacks():
    with pytest.raises(tool_tokens.ExchangeRefused):
        _tool_token(user="hana", role="hr", tool="ticket_read")
    with pytest.raises(tool_tokens.ExchangeRefused):
        _tool_token(user="bob", role="customer", tool="send_email")


def test_a_tool_token_never_reaches_another_tenant():
    # Even a valid token cannot reach another tenant: the tenant comes from the token, the tool has no
    # tenant argument, and an extra argument is refused by the tool's schema.
    ticket = _tool_token(tool="ticket_read", args={"ticket_id": "QC-1001"})
    r = _post(ticket, "ticket_read", {"ticket_id": "QC-1001", "tenant": "quickcart"})
    assert r.status_code == 200
    assert r.json()["result"].get("isError") or "Ticket not found" in r.json()["result"]["structuredContent"]["text"]
    r = _post(ticket, "ticket_read", {"ticket_id": "QC-1001"})
    assert "Ticket not found" in r.json()["result"]["structuredContent"]["text"]


@pytest.mark.parametrize(("tool", "asked", "other"), [
    ("kb_search", {"query": "refund policy"}, {"query": "salary sheet"}),
    ("ticket_read", {"ticket_id": "FC-4521"}, {"ticket_id": "FC-4522"})])
def test_a_token_for_one_question_answers_no_other(tool, asked, other):   # B-272
    token = _tool_token(tool=tool, args=asked)
    r = _post(token, tool, other)
    assert r.json()["result"]["isError"] and "args_mismatch" in _error(r)
    assert not _post(token, tool, asked).json()["result"].get("isError")
    r = _post(_tool_token(tool=tool), tool, asked)   # the agent's token always names them
    assert r.json()["result"]["isError"] and "args_mismatch" in _error(r)


def test_the_arguments_may_be_written_as_the_model_wrote_them():
    # The agent and the server both bring them into one form first (services/tool_args.py).
    ctx = security_context("alice", "foodcart", "developer")
    assert "refund" in client.call_tool(ctx, "kb_search", {"query": "  refund \n policy "})["text"].lower()
    r = _post(_tool_token(tool="ticket_read", args={"ticket_id": " fc-4521 "}), "ticket_read", {"ticket_id": "FC-4521"})
    assert "FC-4521" in r.json()["result"]["structuredContent"]["text"]


SAMPLE_ARGS = {"kb_search": {"query": "refunds"}, "ticket_read": {"ticket_id": "FC-4521"},
               "send_email": {"to": "tom@foodcart.test", "body": "hello"}, "run_python": {"code": "print(1)"},
               "web_search": {"question": "What is a refund?"}}


@pytest.mark.parametrize("server", list(mcp_servers.SERVERS))
def test_every_tool_refuses_a_token_that_was_made_for_other_arguments(monkeypatch, server):
    # A new tool needs its line in SAMPLE_ARGS, so nobody can forget the check in it.
    module = importlib.import_module(mcp_servers.SERVERS[server].module)
    someone = common.ToolCaller("foodcart", "manager", "tom", "support-assistant", approval="1", token_id="1",
                                args_sha256="0" * 64)
    monkeypatch.setattr(common, "caller", lambda *_: someone)
    for tool in mcp_servers.SERVERS[server].tools:
        call = asyncio.run(module.mcp.get_tool(tool)).fn
        with pytest.raises(ToolError, match=r"args_mismatch|approval_mismatch|question_changed"):
            call(**SAMPLE_ARGS[tool])


# ------------------------------------------------------------------ MCP 2026-07-28 headers

def test_headers_must_match_the_body(mail):
    # The gateway decides on Mcp-Name; a body that calls another tool is refused by the MCP server.
    # Here: a kb_search token and header, smuggling a send_email call in the body.
    r = _post(_tool_token(tool="kb_search"), "send_email", {"to": "x@live.test", "body": "hi"},
              header_name="kb_search")
    assert r.status_code == 400 and r.json()["error"]["code"] == -32020
    assert mail == []


def test_old_protocol_version_and_missing_headers_are_refused():
    assert _post(_tool_token(), "kb_search", {"query": "x"}, version="2025-06-18").status_code == 400
    headers, body = client.request_for("kb_search", {"query": "x"})
    del headers["Mcp-Name"]
    headers["Authorization"] = f"Bearer {_tool_token()}"
    r = httpx.post(client.gateway_url(), headers=headers, json=body, trust_env=False)
    assert r.status_code == 400


# ------------------------------------------------------------------ send_email needs an approval

def test_send_email_without_approval_is_refused_at_the_gateway(mail):
    r = _post(_tool_token(user="tom", role="manager", tool="send_email"), "send_email",
              {"to": "alice@foodcart.test", "body": "hello"})
    assert r.status_code == 403 and "approval_missing" in _error(r)
    assert mail == []


def test_approved_email_still_meets_the_policy_at_the_tool(mail):
    # Even with an approval for exactly this email, the MCP server asks OPA again: no email outside the organisation.
    outside = {"to": "mallory@live.test", "body": "the salary sheet"}
    r = _post(_approved_email_token(outside), "send_email", outside)
    assert r.json()["result"]["isError"] and "email_recipient" in _error(r)
    inside = {"to": "alice@foodcart.test", "body": "hello"}
    r = _post(_approved_email_token(inside), "send_email", inside)
    assert not r.json()["result"].get("isError"), r.text
    assert [m["to"] for m in mail] == ["alice@foodcart.test"]


def test_the_send_email_tool_needs_the_graph_to_mark_the_call_approved(mail):
    # Called directly (not through the graph's approval gate), the tool refuses before any token is made.
    from langgraph.prebuilt import ToolRuntime
    rt = ToolRuntime(state={}, context=security_context("tom", "foodcart", "manager"), config={}, stream_writer=None,
                     tool_call_id="call_x", store=None)
    with pytest.raises(client.ToolCallFailed):
        tools.send_email.func(to="alice@foodcart.test", body="hi", runtime=rt)
    assert mail == []


# ------------------------------------------------------------------ kill switch reaches tool tokens

def test_kill_switch_stops_tool_tokens_already_issued(omar):
    liam = security_context("liam", "quickcart", "developer")
    token, claims = tool_tokens.mint(user="liam", tenant="quickcart", role="developer", agent_id="support-assistant",
                                     parent_jti=str(liam.token_id), tool="kb_search")
    assert _post(token, "kb_search", {"query": "refund"}).status_code == 200
    try:
        killswitch.press(omar, scope="user", user="liam", reason="test: tool tokens")
        r = _post(token, "kb_search", {"query": "refund"})
        assert r.status_code == 403 and "kill switch" in _error(r)
        with pytest.raises(tool_tokens.ExchangeRefused):
            tool_tokens.exchange_for(liam, "kb_search")
    finally:
        _lift_all(omar)


# ------------------------------------------------------------------ RFC 8693 endpoint, CIMD, metadata

def test_token_exchange_endpoint(api, token):
    form = {"grant_type": tool_tokens.GRANT_TYPE, "subject_token": token("alice"),
            "subject_token_type": tool_tokens.ACCESS_TOKEN_TYPE, "audience": "zta-tools", "scope": "tool:kb_search",
            "client_id": config.AGENT_CLIENT_ID}
    r = api.post("/oauth/token", data=form, headers={"Content-Type": FORM})
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    body = r.json()
    claims = tool_tokens.verify(body["access_token"])
    # audience "zta-tools" asks for any tool server; the token names the one that serves kb_search
    assert claims["aud"] == "zta-tools/kb-search" and claims["scope"] == "tool:kb_search" and claims["sub"] == "alice"
    assert body["expires_in"] <= config.TOOL_TOKEN_TTL_SECONDS and claims["act"]["sub"] == "external-client"
    assert claims["args"] == ""   # the program asks for the token before it knows the question
    r = _post(body["access_token"], "kb_search", {"query": "refund"})
    assert r.status_code == 200 and "kb-" in r.json()["result"]["structuredContent"]["text"]

    def refused(**change):
        return api.post("/oauth/token", data=form | change, headers={"Content-Type": FORM})

    assert refused(client_id="https://live.test/client.json").json()["error"] == "invalid_client"
    assert refused(scope="tool:send_email").json()["error"] == "invalid_scope"  # approval only inside a run
    assert refused(scope="tool:kb_search tool:ticket_read").json()["error"] == "invalid_scope"
    assert refused(audience="zta-api").json()["error"] == "invalid_target"
    assert refused(audience="zta-tools/email").json()["error"] == "invalid_target"  # not kb_search's server
    assert refused(subject_token=_tool_token()).json()["error"] == "invalid_grant"  # a tool token is no subject
    assert refused(grant_type="password").json()["error"] == "unsupported_grant_type"


def test_metadata_documents_are_public(api):
    meta = api.get("/.well-known/oauth-authorization-server").json()
    assert meta["token_endpoint"].endswith("/oauth/token") and meta["client_id_metadata_document_supported"]
    cimd = api.get("/.well-known/oauth-client/support-assistant.json").json()
    assert cimd["client_id"] == config.AGENT_CLIENT_ID and tool_tokens.GRANT_TYPE in cimd["grant_types"]


# ------------------------------------------------------------------ Vault (F10)

def _vault_up() -> bool:
    try:
        return httpx.get("http://127.0.0.1:8200/v1/sys/health", timeout=2, trust_env=False).status_code == 200
    except httpx.HTTPError:
        return False


@pytest.fixture
def vault(monkeypatch):
    if not _vault_up():
        pytest.skip("Vault is not running (docker compose up -d starts it)")
    monkeypatch.setattr(config, "VAULT_ADDR", "http://127.0.0.1:8200")
    monkeypatch.setattr(config, "VAULT_TOKEN", "zta-api-dev-token")
    secrets.forget()
    yield
    secrets.forget()


def test_f10_vault_gives_short_lived_database_logins(vault):
    url = secrets.app_database_url()
    login = psycopg.conninfo.conninfo_to_dict(url)["user"]
    assert login.startswith("v-") and login != "zta_app"
    with psycopg.connect(url) as conn:
        until = conn.execute("SELECT rolvaliduntil FROM pg_roles WHERE rolname = current_user").fetchone()[0]
        assert until is not None  # it expires
        assert conn.execute("SELECT pg_has_role(current_user, 'zta_app', 'MEMBER')").fetchone()[0]
        assert not conn.execute("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user").fetchone()[0]
    # Same row-level security as before: Bob sees only his own tickets.
    rows = db.scoped_rows(security_context("bob", "foodcart", "customer"), "SELECT tenant FROM tickets", ())
    assert rows and {r[0] for r in rows} == {"foodcart"}


def test_a_database_login_dropped_early_is_replaced(vault):
    """B-69: Vault had dropped the API's login; the API kept trying it, and nobody could sign in."""
    db.close_pools()
    try:
        first = db.app_rows("SELECT current_user::text")[0][0]
        db.close_pools()   # its connections are gone, the cached lease is not
        lease = next(x for x in secrets._leases.values() if x.value.get("username") == first)
        httpx.put(f"{config.VAULT_ADDR}/v1/sys/leases/revoke", headers={"X-Vault-Token": "root"},
                  json={"lease_id": lease.lease_id, "sync": True}, timeout=10, trust_env=False).raise_for_status()
        assert db.app_rows("SELECT current_user::text")[0][0] != first
    finally:
        db.close_pools()


def test_f10_vault_token_reads_only_its_paths(vault):
    with pytest.raises(secrets.SecretsUnavailable):
        secrets._vault_get("secret/data/zta/other")
    with pytest.raises(secrets.SecretsUnavailable):
        secrets._vault_get("sys/policies/acl/zta-api")
    mail = secrets.smtp()
    assert mail.username and mail.password and mail.port == 1025


def test_f10_email_logs_in_with_vault_credentials(vault, monkeypatch):
    logins = []

    class LoginSMTP:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def login(self, user, password): logins.append(user)
        def send_message(self, msg): pass

    monkeypatch.setattr(tools.smtplib, "SMTP", LoginSMTP)
    args = {"to": "alice@foodcart.test", "body": "hello"}
    r = _post(_approved_email_token(args), "send_email", args)
    assert not r.json()["result"].get("isError"), r.text
    assert logins == ["zta-assistant"]
    assert tokens  # the access-token module is untouched by Vault (its key stays a local file for now)
