"""The token service (docs/adr/0037): a token for a tool needs a person who is there.

Until now whoever could run code in the API's process could make a tool token for anybody, of any company, with nobody
signed in: the signing key and Postgres's scope_proof() were both at hand. Now every token starts from a run ticket,
which the token service gives only for a person's own access token from Keycloak, and in the cloud that service is a
process of its own: the API holds neither the key nor the database right.
"""
import contextlib
import os
import socket
import subprocess
import sys
import time
import uuid

import httpx
import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import SecretStr

from services import approval_grants, config, db, killswitch, secrets
from services.a2a import client as a2a_client
from services.api import main as api_main
from services.auth import agent_tokens, tickets, tokens, tool_tokens
from services.gateway import client
from services.token_service import client as token_client
from tests.attacks.test_security_audit import _ask
from tests.helpers import REPO, Steps, bearer, security_context, someone, throwaway_accounts

ALICE = security_context("alice", "foodcart", "developer")
BEN = security_context("ben", "foodcart", "tl")
TOM = security_context("tom", "foodcart", "manager")
RAJ = security_context("raj", "quickcart", "tl")
EMAIL = {"to": "alice@foodcart.test", "subject": "Refunds", "body": "They take five days."}
DIGEST = approval_grants.args_digest("send_email", EMAIL)
QUESTION = approval_grants.args_digest("research", {"question": "Is AOF safer than RDB?"})


def _with(ctx, ticket: SecretStr | str | None):
    return ctx.model_copy(update={"ticket": SecretStr(ticket) if isinstance(ticket, str) else ticket})


# What can be had for a ticket. Each of these must refuse whoever has none.
WAYS_IN = {
    "a tool token": lambda ctx: token_client.tool_token(ctx, "kb_search"),
    "a delegation token": lambda ctx: token_client.agent_token(ctx, "web-researcher", "web_research",
                                                               args_sha256=QUESTION),
    "a note for the upload login": token_client.upload_note,
    "an approval": lambda ctx: approval_grants.create(
        ctx, thread_id=ctx.thread_id(uuid.uuid4()), run_id="run-1", call_id="call_1", tool="run_python",
        args={"code": "print(1)"}, approved_by=[{"by": ctx.user, "stage": "requester"}]),
}
way_in = pytest.mark.parametrize("ask", WAYS_IN.values(), ids=WAYS_IN.keys())


@way_in
def test_a_person_who_is_there_gets_it(ask):
    assert ask(TOM)


@way_in
def test_nobody_gets_it_without_a_ticket(ask):
    with pytest.raises(tickets.ExchangeRefused, match="ticket"):
        ask(_with(TOM, None))


def _changed(**claims) -> str:
    """tom's ticket with other claims, signed with our own key: only the service's own checks are left."""
    good = jwt.decode(TOM.ticket.get_secret_value(), options={"verify_signature": False})
    kept = {k: v for k, v in (good | claims).items() if v is not None}
    return jwt.encode(kept, tokens._private_key(), algorithm="EdDSA")


def _forged() -> str:
    good = jwt.decode(TOM.ticket.get_secret_value(), options={"verify_signature": False})
    return jwt.encode(good, Ed25519PrivateKey.generate(), algorithm="EdDSA")


@pytest.mark.parametrize("ticket", [
    lambda: "x", lambda: "", _forged,
    lambda: jwt.encode({"sub": "tom"}, "secret" * 8, algorithm="HS256"),
    lambda: _changed(exp=int(time.time()) - 60),
    lambda: _changed(exp=None), lambda: _changed(tenant=None), lambda: _changed(role=None),
    lambda: _changed(parent_jti=None),
    lambda: _changed(iss="somebody"), lambda: _changed(aud="zta-tools/kb-search"),
    lambda: tool_tokens.mint(user="tom", tenant="foodcart", role="manager", agent_id="support-assistant",
                             parent_jti=str(uuid.uuid4()), tool="kb_search")[0],
    lambda: agent_tokens.mint(TOM, "web-researcher", "web_research", args_sha256=QUESTION)[0],
], ids=["no token", "empty", "another key", "HS256", "too old", "no end", "no company", "no role", "no parent",
        "issuer", "audience", "a tool token", "a delegation token"])
def test_only_a_good_ticket_counts(ticket):
    for ask in WAYS_IN.values():
        with pytest.raises(tickets.ExchangeRefused, match="ticket"):
            ask(_with(TOM, ticket()))


def test_a_ticket_is_good_for_nothing_else(api):
    ticket = TOM.ticket.get_secret_value()
    assert api.get("/auth/me", headers=bearer(ticket)).status_code == 401
    with pytest.raises(tool_tokens.InvalidToolToken):
        tool_tokens.verify(ticket)
    with pytest.raises(agent_tokens.InvalidAgentToken):
        agent_tokens.verify(ticket, "web-researcher")


@pytest.mark.parametrize("other", [ALICE, BEN, RAJ], ids=["a developer", "a team lead", "the other company"])
@way_in
def test_a_ticket_is_only_for_its_own_person(ask, other):
    with pytest.raises(tickets.ExchangeRefused):
        ask(_with(TOM, other.ticket))


def test_the_company_the_role_and_the_agent_come_from_the_ticket():
    # The same user name, with what a taken-over API would like it to be.
    boss = ALICE.model_copy(update={"tenant": "quickcart", "role": "admin", "agent_id": "web-researcher"})
    claims = jwt.decode(token_client.tool_token(boss, "kb_search"), options={"verify_signature": False})
    assert (claims["tenant"], claims["role"], claims["act"]) == ("foodcart", "developer", {"sub": "support-assistant"})
    assert claims["parent_jti"] == str(ALICE.token_id)


@way_in
def test_a_ticket_ends_with_the_account(ask):
    with throwaway_accounts("ticketco", "manager"):
        ctx = someone("ticketco", "manager")
        assert ask(ctx)
        with psycopg.connect(config.DATABASE_URL) as conn:
            conn.execute("UPDATE app_users SET disabled = true WHERE username = %s", (ctx.user,))
        with pytest.raises(tickets.ExchangeRefused, match="account"):
            ask(ctx)


@way_in
def test_a_ticket_ends_with_the_kill_switch(ask):
    with throwaway_accounts("ticketco", "manager"):
        ctx = someone("ticketco", "manager")
        pressed = killswitch.press(ctx, scope="user", reason="a test", user=ctx.user)
        try:
            with pytest.raises(tickets.ExchangeRefused, match="kill switch"):
                ask(ctx)
        finally:
            killswitch.lift(ctx, pressed["id"])
            with psycopg.connect(config.DATABASE_URL) as conn:
                conn.execute("DELETE FROM kill_switches WHERE tenant = 'ticketco'")


# ------------------------------------------------------------------ a ticket for an access token, and only for that

def test_a_ticket_is_given_for_a_persons_own_access_token(token):
    ctx = _with(ALICE, token_client.ticket(token("alice")))
    claims = jwt.decode(token_client.tool_token(ctx, "kb_search"), options={"verify_signature": False})
    assert (claims["sub"], claims["tenant"], claims["role"]) == ("alice", "foodcart", "developer")


def test_no_ticket_for_anything_but_a_live_access_token(api, sign_in):
    pair = sign_in("alice").json()
    for not_one in ("", "x", pair["refresh_token"], ALICE.ticket.get_secret_value()):
        with pytest.raises(tickets.ExchangeRefused):
            token_client.ticket(not_one)
    assert token_client.ticket(pair["access_token"])
    ticket = _with(ALICE, token_client.ticket(pair["access_token"]))
    assert api.post("/auth/logout", json={"refresh_token": pair["refresh_token"]}).status_code == 204
    with pytest.raises(tickets.ExchangeRefused, match="sign-in"):     # the token itself is good for five more minutes
        token_client.ticket(pair["access_token"])
    assert token_client.tool_token(ticket, "kb_search")               # a run that is going on may finish


# ------------------------------------------------------------------ approvals: someone who is there

def _late(ctx=ALICE, lead=BEN):
    """A developer's run as it goes on after a team lead's yes: the developer's name, the team lead's ticket."""
    return _with(ctx, lead.ticket)


def _approve(ctx, by, tool="send_email", args=EMAIL):
    return approval_grants.create(ctx, thread_id=ctx.thread_id(uuid.uuid4()), run_id="run-1", call_id="call_1",
                                  tool=tool, args=args, approved_by=by)


BOTH = [{"by": "alice", "stage": "requester"}, {"by": "ben", "stage": "tl"}]


def test_a_team_lead_who_is_not_there_has_not_approved():
    # What a taken-over API could do until now with a developer who is signed in: write the team lead's yes itself.
    with pytest.raises(tickets.ExchangeRefused, match="here"):
        _approve(ALICE, BOTH)
    assert _approve(_late(), BOTH)


@pytest.mark.parametrize("by", [
    [{"by": "alice", "stage": "requester"}],                                                    # ben isn't in the list
    [*BOTH, {"by": "tom", "stage": "manager"}],                                                 # nor is tom there
    [{"by": "alice", "stage": "requester"}, {"by": "raj", "stage": "tl"}], [], {}, "ben", [None], ["ben"],
])
def test_the_list_of_approvers_names_who_is_there(by):
    with pytest.raises(tickets.ExchangeRefused):
        _approve(_late(), by)


def test_a_team_lead_of_the_other_company_approves_nothing():
    with pytest.raises(tickets.ExchangeRefused):
        _approve(_late(lead=RAJ), [{"by": "alice", "stage": "requester"}, {"by": "raj", "stage": "tl"}])


def test_after_a_team_leads_yes_the_run_may_do_that_one_thing(mail):
    grant = _approve(_late(), BOTH)
    ask = lambda ctx, tool="send_email", approval=grant, digest=DIGEST: token_client.tool_token(   # noqa: E731
        ctx, tool, approval=approval, args_sha256=digest)
    for refused in (lambda: ask(_late(), "kb_search", None, None),                       # nothing else for alice
                    lambda: ask(_late(), "ticket_read"), lambda: ask(_late(), "run_python"),
                    lambda: ask(_late(), digest="0" * 64), lambda: ask(_late(), digest=None),   # not this email
                    lambda: ask(_late(), approval=str(uuid.uuid4())), lambda: ask(_late(), approval="x"),
                    lambda: ask(_late(lead=TOM)), lambda: ask(_late(lead=RAJ)),          # tom and raj approved nothing
                    lambda: ask(_with(security_context("liam", "quickcart", "developer"), BEN.ticket)),
                    lambda: token_client.agent_token(_late(), "web-researcher", "web_research", args_sha256=QUESTION),
                    lambda: token_client.upload_note(_late())):
        with pytest.raises(tickets.ExchangeRefused):
            refused()
    claims = jwt.decode(ask(_late()), options={"verify_signature": False})
    assert (claims["sub"], claims["role"], claims["approval"], claims["args"]) == ("alice", "developer", grant, DIGEST)
    assert claims["parent_jti"] == str(ALICE.token_id)      # so the kill switch on alice's run still finds it
    client.call_with_token(ask(_late()), "send_email", EMAIL)
    assert len(mail) == 1
    with pytest.raises(tickets.ExchangeRefused):            # used
        ask(_late())


@pytest.mark.parametrize("change", ["closed", "another role", "killed"])
def test_the_person_who_asked_is_checked_too(change):
    with throwaway_accounts("ticketco", "developer", "tl"):
        dev, lead = someone("ticketco", "developer"), someone("ticketco", "tl")
        by = [{"by": dev.user, "stage": "requester"}, {"by": lead.user, "stage": "tl"}]
        late = _with(dev, lead.ticket)
        grant = _approve(late, by)
        assert token_client.tool_token(late, "send_email", approval=grant, args_sha256=DIGEST)
        with psycopg.connect(config.DATABASE_URL) as conn:
            if change == "closed":
                conn.execute("UPDATE app_users SET disabled = true WHERE username = %s", (dev.user,))
            elif change == "another role":
                conn.execute("UPDATE app_users SET role = 'customer' WHERE username = %s", (dev.user,))
        if change == "killed":
            killswitch.press(lead, scope="user", reason="a test", user=dev.user)
        try:
            with pytest.raises(tickets.ExchangeRefused):
                token_client.tool_token(late, "send_email", approval=grant, args_sha256=DIGEST)
            with pytest.raises(tickets.ExchangeRefused):
                _approve(late, by)
        finally:
            with psycopg.connect(config.DATABASE_URL) as conn:
                conn.execute("DELETE FROM kill_switches WHERE tenant = 'ticketco'")


# ------------------------------------------------------------------ the database

def test_the_apis_own_login_can_vouch_for_nobody():
    for sql in ("SELECT scope_proof('foodcart', 'manager', 'tom', 'tickets', 60)",
                "INSERT INTO approval_grants (approval_id, tenant, username, thread_id, run_id, call_id, tool, "
                "args_sha256, approved_by, expires_at) VALUES (gen_random_uuid(), 'foodcart', 'tom', 't', 'r', 'c', "
                f"'send_email', '{DIGEST}', "
                "'[{\"by\": \"tom\", \"stage\": \"requester\"}]', now() + interval '1 minute')"):
        with (pytest.raises(psycopg.errors.InsufficientPrivilege, match="permission denied"),
              db.scoped_connection(TOM) as conn):
            conn.execute(sql)
        with db.scoped_connection(TOM, "tokens") as conn:
            conn.execute(sql)


def test_the_token_services_login_reads_no_tickets_and_changes_nothing():
    for sql in ("SELECT title FROM tickets", "SELECT title FROM kb_articles", "SELECT detail FROM audit_log",
                "SELECT token_hash FROM refresh_tokens", "SELECT approval FROM approval_queue",
                "SELECT key FROM scope_proof_key", "SELECT scope_mac('x')",
                "UPDATE app_users SET role = 'admin'", "INSERT INTO kill_switches (tenant) VALUES ('foodcart')",
                "UPDATE approval_grants SET used_at = NULL", "DELETE FROM approval_grants",
                "UPDATE refresh_sessions SET revoked_at = NULL",
                f"SELECT consume_approval(gen_random_uuid(), 'foodcart', 'tom', 'send_email', '{DIGEST}')"):
        with (pytest.raises(psycopg.errors.InsufficientPrivilege, match="permission denied"),
              db.scoped_connection(TOM, "tokens") as conn):
            conn.execute(sql)


def test_the_password_of_the_services_login_is_made_up_on_this_machine(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "VAULT_ADDR", "")
    monkeypatch.setattr(config, "REPO_ROOT", tmp_path)
    first, second = (psycopg.conninfo.conninfo_to_dict(secrets.database_url("tokens")) for _ in range(2))
    assert first == second and first["user"] == "zta_tokens" and len(first["password"]) == 64
    monkeypatch.setattr(config, "REPO_ROOT", tmp_path / "another-machine")
    assert psycopg.conninfo.conninfo_to_dict(secrets.database_url("tokens"))["password"] != first["password"]


@pytest.mark.parametrize("role", secrets.MADE_UP.values())
def test_the_logins_name_is_not_its_password(role):
    with pytest.raises(psycopg.OperationalError, match="password authentication failed"):
        psycopg.connect(psycopg.conninfo.make_conninfo(config.DATABASE_URL, user=role, password=role)).close()


@pytest.mark.skipif(not secrets.vault_enabled(), reason="needs Vault")
def test_each_vault_identity_gets_only_its_own_login():
    assert secrets.database_url("tokens")
    for identity in ("api", "gateway", "email"):
        with pytest.raises(secrets.SecretsUnavailable, match="403"):
            secrets._vault_get("database/creds/zta-tokens", identity)
    for path in ("database/creds/zta-runtime", "database/creds/zta-migrate", "secret/data/zta/smtp"):
        with pytest.raises(secrets.SecretsUnavailable, match="403"):
            secrets._vault_get(path, "tokens")


# ------------------------------------------------------------------ the ticket stays out of everything that is kept

def _everything_kept() -> str:
    """All text in every table of the app."""
    with psycopg.connect(config.DATABASE_URL) as conn:
        tables = [r[0] for r in conn.execute("SELECT relname FROM pg_class WHERE relkind = 'r' "
                                             "AND relnamespace = 'public'::regnamespace")]
        return "\n".join(
            row[0] for t in tables for row in conn.execute(
                psycopg.sql.SQL("SELECT to_jsonb(x)::text FROM {} x").format(psycopg.sql.Identifier(t)))
        ) + "\n".join(bytes(r[0]).decode("latin-1") for r in conn.execute(
            "SELECT blob FROM checkpoint_blobs WHERE blob IS NOT NULL UNION ALL SELECT blob FROM checkpoint_writes"))


def test_a_ticket_is_never_written_down(api, token, mail, monkeypatch):
    given = []
    real = token_client.ticket
    monkeypatch.setattr(token_client, "ticket", lambda access: given.append(real(access)) or given[-1])
    waiting = _ask(api, bearer(token("alice")))
    done = api.post(f"/approvals/{waiting['id']}", headers=bearer(token("ben")), json=waiting["answer"])
    assert done.json()["status"] == "done" and len(mail) == 1
    assert len(given) == 3
    kept = _everything_kept()
    assert waiting["conversation"] in kept and waiting["id"] not in kept   # answered: out of the queue
    for ticket in given:
        signature = ticket.get_secret_value().split(".")[2]
        assert signature not in kept and signature not in done.text


def test_a_waiting_request_holds_no_ticket(api, token):
    waiting = _ask(api, bearer(token("alice")))
    with psycopg.connect(config.DATABASE_URL) as conn:
        [(queued,)] = conn.execute("DELETE FROM approval_queue WHERE approval_id = %s RETURNING requester::text",
                                   (waiting["id"],))
    assert "alice" in queued and "ticket" not in queued and "eyJ" not in queued


def test_a_ticket_shows_in_no_copy_of_the_person():
    secret = TOM.ticket.get_secret_value()
    assert secret not in f"{TOM} {TOM!r} {TOM.model_dump()} {TOM.model_dump_json()} {TOM.model_dump(mode='json')}"


def test_the_agent_goes_on_as_the_team_lead_only_as_far_as_the_email(mail, monkeypatch, api, token):
    # The model would like to look something up afterwards, in alice's name, with nobody but ben there.
    from langgraph.checkpoint.memory import InMemorySaver

    from services.agent.graph import build_graph
    monkeypatch.setitem(api_main.GRAPHS, "react", build_graph(checkpointer=InMemorySaver(), model=Steps(steps=[
        ("send_email", EMAIL | {"to": "bob@foodcart.test"}), ("kb_search", {"query": "refund policy"})])))
    monkeypatch.setattr(config, "CHECKPOINTER", "memory")
    asked = api.post("/chat", headers=bearer(token("alice")),
                     json={"message": "Email bob that refunds take five days", "mode": "react"}).json()
    actions = {a["call_id"]: "approve" for a in asked["approval"]["actions"]}
    waiting = api.post("/chat/approve", headers=bearer(token("alice")), json={
        "conversation_id": asked["conversation_id"], "decisions": actions}).json()
    done = api.post(f"/approvals/{waiting['approval']['approval_id']}", headers=bearer(token("ben")),
                    json={"decisions": actions}).json()
    assert len(mail) == 1 and done["sent"]
    trace = api.get(f"/conversations/{asked['conversation_id']}", headers=bearer(token("alice"))).json()["trace"]
    assert [(c["tool"], c["refused"]) for c in trace] == [("send_email", False), ("kb_search", True)]
    assert "new message" in trace[1]["result"]


# ------------------------------------------------------------------ on its own: the API has no key

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def service(tmp_path_factory):
    """The token service as a process of its own; the address it answers at, and the public key's file."""
    public = tmp_path_factory.mktemp("keys") / "public.pem"
    public.write_text(tokens.public_pem())
    port = _free_port()
    env = os.environ | {"VAULT_IDENTITY": "tokens" if secrets.vault_enabled() else "api", "LOGFIRE_TOKEN": "",
                        "TOKEN_SERVICE_URL": "", "JWT_PUBLIC_KEY_PATH": ""}
    log = open(tmp_path_factory.mktemp("log") / "service.log", "w+", encoding="utf-8")   # noqa: SIM115
    command = [sys.executable, "-m", "uvicorn", "services.token_service.main:app", "--port", str(port)]
    process = subprocess.Popen(command, cwd=REPO, env=env, stdout=log, stderr=subprocess.STDOUT)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(150):
            with contextlib.suppress(httpx.HTTPError):
                if httpx.get(f"{url}/health", trust_env=False).status_code == 200:
                    break
            if process.poll() is not None:
                break
            time.sleep(0.2)
        else:
            process.kill()
        log.seek(0)
        assert process.poll() is None, log.read()
        yield url, str(public), log
    finally:
        process.terminate()
        process.wait(10)
        log.close()


@pytest.fixture
def apart(service, monkeypatch):
    """This process as the API's: the service's address and the public key alone."""
    url, public, _ = service
    monkeypatch.setattr(config, "TOKEN_SERVICE_URL", url)
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", public)
    monkeypatch.setattr(tool_tokens, "mint", _never)
    monkeypatch.setattr(agent_tokens, "mint", _never)
    monkeypatch.setattr(db, "scope_proof", _never)
    monkeypatch.setattr(approval_grants, "record", _never)
    return url


def _never(*_args, **_kwargs):
    raise AssertionError("the API's process did this itself")


def test_apart_the_whole_way_works_and_the_api_signs_nothing(apart, api, token, mail):
    with pytest.raises(tokens.VerifyOnly):
        tokens._private_key()
    waiting = _ask(api, bearer(token("alice")))
    done = api.post(f"/approvals/{waiting['id']}", headers=bearer(token("ben")), json=waiting["answer"]).json()
    assert done["status"] == "done" and len(mail) == 1
    trace = api.get(f"/conversations/{waiting['conversation']}", headers=bearer(token("alice"))).json()["trace"]
    assert {t["tool"] for t in trace if not t["refused"]} == {"ticket_read", "kb_search", "send_email"}


def test_apart_a_question_for_the_web_still_reaches_the_researcher(apart, web, api, token):
    ctx = _with(TOM, token_client.ticket(token("tom")))
    answer = a2a_client.delegate(ctx, "web-researcher", "web_research", "Is AOF safer than RDB?")
    assert web.questions == ["Is AOF safer than RDB?"] and "text" in answer


def test_apart_a_document_is_taken_in(apart, api, token):
    text = f"# Token service test {uuid.uuid4()}\n\nRefunds take five days."
    r = api.post("/documents", headers=bearer(token("tom")), data={"space": "support"},
                 files={"file": ("a.md", text.encode(), "text/markdown")})
    assert r.status_code == 201, r.text
    assert api.delete(f"/documents/{r.json()['doc_id']}", headers=bearer(token("tom"))).status_code == 200


def test_apart_the_token_endpoint_is_the_same(apart, api, token):
    form = {"grant_type": tool_tokens.GRANT_TYPE, "client_id": config.AGENT_CLIENT_ID, "subject_token": token("alice"),
            "subject_token_type": tool_tokens.ACCESS_TOKEN_TYPE, "scope": "tool:kb_search"}
    good = api.post("/oauth/token", data=form)
    assert good.status_code == 200 and tool_tokens.verify(good.json()["access_token"])["sub"] == "alice"
    for change, status, error in (({"scope": "tool:send_email"}, 400, "invalid_scope"),
                                  ({"client_id": "https://evil.test/x.json"}, 401, "invalid_client"),
                                  ({"subject_token": "x"}, 400, "invalid_grant")):
        r = api.post("/oauth/token", data=form | change)
        assert (r.status_code, r.json()["error"]) == (status, error)
        assert httpx.post(f"{apart}/oauth/token", data=form | change, trust_env=False).json() == r.json()


@pytest.mark.parametrize("path, body", [
    ("/tickets", {"access_token": "x"}), ("/tickets", {}), ("/tickets", {"access_token": "x", "user": "tom"}),
    ("/tool-tokens", {}), ("/tool-tokens", {"tool": "kb_search", "asked": {"user": "tom", "role": "manager"}}),
    ("/agent-tokens", {}), ("/upload-notes", {}), ("/approvals", {}), ("/approvals", []),
])
def test_apart_the_service_refuses_whoever_shows_nothing(service, path, body):
    r = httpx.post(f"{service[0]}{path}", json=body, trust_env=False)
    assert r.status_code == 400 and set(r.json()) == {"error", "error_description"}


def test_apart_a_refusal_repeats_nothing_and_the_log_holds_no_ticket(service):
    url, _, log = service
    ticket = _forged()
    asked = {"ticket": ticket, "user": "tom", "role": "manager", "token_id": str(uuid.uuid4())}
    r = httpx.post(f"{url}/tool-tokens", json={"asked": asked, "tool": "kb_search"}, trust_env=False)
    assert r.status_code == 400 and ticket not in r.text
    wrong = httpx.post(f"{url}/tool-tokens", json={"asked": asked | {"extra": ticket}, "tool": 5}, trust_env=False)
    assert wrong.status_code == 400 and ticket not in wrong.text
    assert httpx.post(f"{url}/tool-tokens", content=b"x" * 300_000, trust_env=False).status_code == 413
    for path in ("/docs", "/openapi.json", "/redoc", "/"):
        assert httpx.get(f"{url}{path}", trust_env=False).status_code == 404
    log.flush()
    with open(log.name, encoding="utf-8") as f:
        written = f.read()
    assert "eyJ" not in written and ticket.split(".")[2] not in written


def test_without_the_service_nothing_runs(api, token, monkeypatch, service):
    access = token("alice")
    monkeypatch.setattr(config, "TOKEN_SERVICE_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", service[1])
    r = api.post("/chat", headers=bearer(access), json={"message": "refund policy?"})
    assert r.status_code == 503 and "token service" in r.json()["detail"]
    with pytest.raises(client.ToolCallFailed, match="token service"):
        client.call_tool(ALICE, "kb_search", {"query": "refund policy"})
    r = api.post("/oauth/token", data={"grant_type": "x"})
    assert r.status_code == 503 and r.json()["error"] == "temporarily_unavailable"


@pytest.mark.parametrize("error, status", [("invalid_grant", 401), ("invalid_request", 503), ("invalid_client", 503)])
def test_only_a_bad_sign_in_asks_for_a_new_one(api, token, monkeypatch, error, status):
    # Anything else is our own mistake: a new sign-in would end in the same place.
    def refused(_access):
        raise tickets.ExchangeRefused(error, "No.")
    monkeypatch.setattr(token_client, "ticket", refused)
    r = api.post("/chat", headers=bearer(token("alice")), json={"message": "refund policy?"})
    assert r.status_code == status and ("Sign in again" in r.json()["detail"]) == (status == 401), r.text


def test_an_api_that_would_still_hold_the_key_does_not_start(monkeypatch, service):
    monkeypatch.setattr(config, "TOKEN_SERVICE_URL", service[0])
    with pytest.raises(RuntimeError, match="JWT_PUBLIC_KEY_PATH"):
        token_client.check_settings()
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", service[1])
    token_client.check_settings()
    monkeypatch.setattr(config, "TOKEN_SERVICE_URL", "")
    with pytest.raises(RuntimeError, match="TOKEN_SERVICE_URL"):     # nobody could sign
        token_client.check_settings()


def test_nobody_in_the_api_asks_past_the_client():
    """Whatever needs a token, a note or an approval goes through services/token_service/client.py: anything that calls
    the signing side directly works here, where the API has the key, and fails in the cloud."""
    inside = {"services/auth/tool_tokens.py", "services/auth/agent_tokens.py", "services/auth/tickets.py",
              "services/auth/tokens.py", "services/db.py", "services/approval_grants.py",
              "services/token_service/client.py", "services/token_service/main.py", "services/token_service/issue.py"}
    names = ("db.scope_proof", "tool_tokens.mint", "tool_tokens.exchange_", "agent_tokens.mint",
             "approval_grants.record", "tokens._private_key", "token_service.issue", "token_service import issue")
    found = [f"{p.relative_to(REPO).as_posix()}: {n}" for p in (REPO / "services").rglob("*.py")
             for n in names if n in p.read_text(encoding="utf-8") and p.relative_to(REPO).as_posix() not in inside]
    assert found == []
