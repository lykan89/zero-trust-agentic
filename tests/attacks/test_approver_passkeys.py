"""Whoever approves an email signs it with their passkey, and the email server checks that (docs/adr/0038).

Until now "tom approved this" was the API's word: code running in the API's process could send an email in the name of a
manager who was signed in and had approved nothing. Now the approver's own device signs the exact email on a page that
the API doesn't draw. The device is made in software here (tests/software_passkey.py)."""
import hashlib
import json
import re
import time
import uuid

import psycopg
import pytest
from fastapi.testclient import TestClient
from webauthn.helpers import bytes_to_base64url

from services import approval_grants, config, db, killswitch, passkeys
from services.approval_page import main as page_main
from services.approval_page.__main__ import forget
from services.auth import keycloak
from services.auth.models import TokenClaims
from services.gateway import client
from services.token_service import client as token_client
from tests.attacks.test_security_review import _pods, _rendered_chart
from tests.helpers import DEMO_USERS, act_as, bearer, security_context, someone, throwaway_accounts, with_ticket_of
from tests.software_passkey import MADE_BY_A_TEST, PAGE, PRESENT, SoftwarePasskey, parts

TOM = security_context("tom", "foodcart", "manager")
ALICE = security_context("alice", "foodcart", "developer")
BEN = security_context("ben", "foodcart", "tl")
EMAIL = {"to": "alice@foodcart.test", "subject": "Refunds", "body": "They take five days."}
CHAT = "http://localhost:8501"


SET_ASIDE = "timestamptz '1970-01-01 00:00Z'"      # no real passkey was removed then


def set_aside(conn) -> None:
    conn.execute(f"UPDATE passkeys SET removed_at = {SET_ASIDE} WHERE username = ANY(%s) AND removed_at IS NULL",
                 ([*DEMO_USERS],))


def put_back(conn) -> None:
    """The tests' own passkeys go, and people have theirs again, unless they have set up a new one since."""
    made_by_tests = "(SELECT id FROM passkeys WHERE substring(credential_id FROM 1 FOR %s) = %s)"
    for table, column in (("email_signatures", "passkey_id"), ("passkeys", "id")):
        conn.execute(f"DELETE FROM {table} WHERE {column} IN {made_by_tests}", (len(MADE_BY_A_TEST), MADE_BY_A_TEST))
    newest = ("SELECT DISTINCT ON (tenant, username) id FROM passkeys "
              f"WHERE removed_at IS NULL OR removed_at = {SET_ASIDE} "
              "ORDER BY tenant, username, removed_at IS NULL DESC, created_at DESC")
    conn.execute(f"UPDATE passkeys SET removed_at = NULL WHERE removed_at = {SET_ASIDE} AND id IN ({newest})")


@pytest.fixture(autouse=True)
def passkeys_on(monkeypatch):
    """Signing is on, and nobody has a passkey yet. What the tests make is gone afterwards, what was there is back."""
    monkeypatch.setattr(config, "EMAIL_PASSKEYS", True)
    with psycopg.connect(config.DATABASE_URL, autocommit=True) as conn:
        put_back(conn)      # a run that was stopped halfway had no time for it
        set_aside(conn)
        started = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        yield
        conn.execute("DELETE FROM email_signatures WHERE passkey_id IN "
                     "(SELECT id FROM passkeys WHERE created_at >= %s)", (started,))
        conn.execute("DELETE FROM emails_to_sign WHERE created_at >= %s", (started,))
        conn.execute("DELETE FROM approval_queue WHERE created_at >= %s", (started,))
        conn.execute("DELETE FROM passkeys WHERE created_at >= %s", (started,))
        put_back(conn)


@pytest.fixture
def page(monkeypatch):
    """The approval page, and page.sign_in(ctx): the header of somebody who has signed in there. Keycloak's own tokens
    are checked in the tests with `kc`."""
    known = {}

    def verify(token):
        if token not in known:
            raise keycloak.InvalidToken("invalid token")
        return known[token]

    def sign_in(ctx, password_age: int = 0, issued_ago: int = 0) -> dict:
        now = int(time.time())
        token = str(uuid.uuid4())
        claims = TokenClaims(iss="x", aud="x", sub=ctx.user, tenant=ctx.tenant, role=ctx.role, name=ctx.display_name,
                             iat=now - issued_ago, nbf=now, exp=now + 300, jti=uuid.uuid4())
        known[token] = claims, now - password_age
        return bearer(token)

    monkeypatch.setattr(keycloak, "verify_approval_token", verify)
    browser = TestClient(page_main.api)
    browser.sign_in = sign_in
    return browser


def set_up_passkey(page, ctx, kind: str = "ES256") -> SoftwarePasskey:
    device, here = SoftwarePasskey(kind), page.sign_in(ctx)
    options = page.post("/passkeys/options", headers=here)
    assert options.status_code == 200, options.text
    r = page.post("/passkeys", headers=here, json=device.create(options.json()))
    assert r.status_code == 201, r.text
    return device


def waiting(page, ctx) -> list[dict]:
    return page.get("/emails", headers=page.sign_in(ctx)).json()["emails"]


class Call:
    """One email of one run that waits for its approvers, as the API writes it down."""

    def __init__(self, asker=TOM, email=EMAIL, thread: str | None = None, call_id: str = "call_1", run_id: str = ""):
        self.asker, self.email, self.call_id = asker, email, call_id
        self.thread = thread or asker.thread_id(uuid.uuid4())
        self.run_id = run_id or str(uuid.uuid4())
        passkeys.ask_for(asker, self.thread, self.approval())

    def approval(self, stage: str = "requester") -> dict:
        return {"run_id": self.run_id, "stage": stage, "requested_by": self.asker.user,
                "actions": [{"tool": "send_email", "call_id": self.call_id, "args": self.email}]}

    def shown_to(self, page, ctx) -> dict | None:
        """This email on ctx's approval page."""
        with psycopg.connect(config.DATABASE_URL) as conn:
            ids = [str(r[0]) for r in conn.execute("SELECT id FROM emails_to_sign WHERE thread_id = %s "
                                                   "AND call_id = %s", (self.thread, self.call_id)).fetchall()]
        return next((e for e in waiting(page, ctx) if e["id"] in ids), None)

    def sign(self, page, ctx, device, **wrong):
        shown = self.shown_to(page, ctx)
        assert shown, "this email does not wait for this person"
        return page.post(f"/emails/{shown['id']}/signature", headers=page.sign_in(ctx),
                         json=device.get(shown["options"], **wrong))

    def send(self, *approvers, email=None) -> str:
        """What code running in the API can do on its own: write the approval, get a token, call the gateway."""
        email = email or self.email
        there = approvers[-1] if approvers else self.asker
        ctx = self.asker if there is self.asker else with_ticket_of(self.asker, there)
        by = [{"by": a.user, "stage": "requester" if a.user == self.asker.user else a.role}
              for a in (self.asker, *approvers)]
        grant = approval_grants.create(ctx, thread_id=self.thread, run_id=self.run_id, call_id=self.call_id,
                                       tool="send_email", args=email, approved_by=by)
        assert grant, "this call had an approval and used it"
        digest = approval_grants.args_digest("send_email", email)
        token = token_client.tool_token(ctx, "send_email", grant, digest)
        return client.call_with_token(token, "send_email", email)["text"]


unsigned = pytest.raises(client.ToolCallFailed, match="approval_unsigned")


def test_a_run_that_is_stopped_halfway_costs_nobody_their_passkey():
    first, second, of_tests = b"real passkey 1", b"real passkey 2", MADE_BY_A_TEST + b"1"
    # Nothing of it is kept: these two carry no mark of a test, so a later run would take them for real ones.
    with psycopg.connect(config.DATABASE_URL) as conn, conn.transaction(force_rollback=True):
        def add(credential: bytes) -> None:
            conn.execute("INSERT INTO passkeys (tenant, username, credential_id, public_key) "
                         "VALUES ('foodcart', 'alice', %s, 'x')", (credential,))

        def active() -> list[bytes]:
            return [r[0] for r in conn.execute("SELECT credential_id FROM passkeys WHERE username = 'alice' "
                                               "AND removed_at IS NULL").fetchall()]
        add(first)
        set_aside(conn)
        add(of_tests)               # and here the run is stopped
        put_back(conn)
        assert active() == [first]
        set_aside(conn)             # stopped again, and this time alice sets up a new one before the next run
        add(second)
        put_back(conn)
        set_aside(conn)
        put_back(conn)
        assert active() == [second]


# ------------------------------------------------------------------ the hole, and what closes it

def test_the_api_cannot_send_an_email_that_nobody_signed(mail):
    with unsigned:
        Call().send()
    assert mail == []


@pytest.mark.parametrize("kind", ["ES256", "RS256"])
def test_a_signed_email_goes_out(page, mail, kind):
    call = Call()
    assert call.sign(page, TOM, set_up_passkey(page, TOM, kind)).status_code == 201
    assert call.send() == "Email sent to alice@foodcart.test."
    assert [m["to"] for m in mail] == ["alice@foodcart.test"]


@pytest.mark.parametrize("change", [{"to": "bob@foodcart.test"}, {"subject": "Refunds!"},
                                    {"body": "They take a year."}],
                         ids=lambda c: next(iter(c)))
def test_a_signature_is_for_exactly_this_email(page, mail, change):
    call = Call()
    call.sign(page, TOM, set_up_passkey(page, TOM))
    with unsigned:
        call.send(email=EMAIL | change)
    assert mail == []


def test_a_signature_is_for_one_call_of_one_run(page, mail):
    signed = Call()
    signed.sign(page, TOM, set_up_passkey(page, TOM))
    same_run = Call(call_id="call_2", thread=signed.thread, run_id=signed.run_id)
    for other in (same_run, Call(thread=signed.thread), Call()):
        with unsigned:
            other.send()
    signed.send()
    with pytest.raises(AssertionError, match="used it"):   # the same call again
        signed.send()
    assert len(mail) == 1


def test_a_developers_email_needs_both_signatures(page, mail):
    call = Call(ALICE)
    of_alice, of_ben = set_up_passkey(page, ALICE), set_up_passkey(page, BEN)
    assert call.shown_to(page, BEN) is None   # his turn comes after hers
    assert call.sign(page, ALICE, of_alice).status_code == 201
    with unsigned:
        call.send(BEN)
    assert call.shown_to(page, ALICE) is None and call.shown_to(page, BEN)["own"] is False
    assert call.sign(page, BEN, of_ben).status_code == 201
    call.send(BEN)
    assert len(mail) == 1


def test_the_team_leads_signature_alone_is_not_enough(page, mail):
    call = Call(ALICE)
    call.sign(page, ALICE, set_up_passkey(page, ALICE))
    call.sign(page, BEN, set_up_passkey(page, BEN))
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("DELETE FROM email_signatures WHERE thread_id = %s AND signer = 'alice'", (call.thread,))
    with unsigned:
        call.send(BEN)
    assert mail == []


# ------------------------------------------------------------------ signatures that don't count

WRONG = {
    "asked for by the chat page": {"origin": CHAT},
    "asked for by another site": {"origin": "https://evil.test"},
    "the page's name with another port": {"origin": "http://localhost:85170"},
    "inside a frame of another page": {"crossOrigin": True},
    "inside a frame, said in the other way": {"topOrigin": CHAT},
    "no finger, face or PIN": {"flags": PRESENT},
    "nobody touched the device": {"flags": 0},
    "a passkey of another site": {"rp_id": "evil.test"},
    "another challenge": {"challenge": "AAAA"},
    "setting up a passkey is no signature": {"type": "webauthn.create"},
}
wrong = pytest.mark.parametrize("how", WRONG.values(), ids=WRONG.keys())


@wrong
def test_the_page_refuses_a_wrong_signature(page, how):
    call = Call()
    r = call.sign(page, TOM, set_up_passkey(page, TOM), **how)
    assert r.status_code == 400 and call.shown_to(page, TOM)


def _store(call: Call, ctx, signed: tuple[bytes, bytes, bytes]) -> None:
    """Straight into the table, as somebody who has taken over the approval page could."""
    stage = "requester" if ctx.user == call.asker.user else ctx.role
    with db.scoped_connection(ctx, "approval-page") as conn:
        passkey = conn.execute("SELECT id FROM passkeys WHERE removed_at IS NULL").fetchone()[0]
        conn.execute("INSERT INTO email_signatures (tenant, username, thread_id, run_id, call_id, args_sha256, signer, "
                     "stage, passkey_id, authenticator_data, client_data, signature) "
                     "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                     (ctx.tenant, call.asker.user, call.thread, call.run_id, call.call_id,
                      approval_grants.args_digest("send_email", call.email), ctx.user, stage, passkey, *signed))


@wrong
def test_the_email_server_refuses_it_as_well(page, mail, how):
    call, device = Call(), set_up_passkey(page, TOM)
    _store(call, TOM, parts(device.get(call.shown_to(page, TOM)["options"], **how)))
    with unsigned:
        call.send()
    assert mail == []


def test_only_the_approvers_own_passkey_counts(page, mail):
    call, mine = Call(), set_up_passkey(page, TOM)
    stranger = SoftwarePasskey()
    stranger.id = mine.id
    _store(call, TOM, parts(stranger.get(call.shown_to(page, TOM)["options"])))
    with unsigned:
        call.send()
    assert mail == []


@pytest.mark.parametrize("broken", [(b"", b"", b""), (b"x" * 37, b"{}", b"x"), (b"x" * 37, b"[1]", b"x"),
                                    (b"\x00" * 500, b"\xff", b"")],
                         ids=["empty", "no fields", "a list", "not text"])
def test_a_broken_signature_is_refused(page, mail, broken):
    call = Call()
    set_up_passkey(page, TOM)
    _store(call, TOM, broken)
    with unsigned:
        call.send()
    assert mail == []


@pytest.mark.parametrize(("key", "client_data"), [(b"", None), (b"\x01", None), (b"\xa1\x01", None),
                                                  (b"\x01", b"[" * 200_000)],
                         ids=["no key", "a number for a key", "half a key", "data nested too deep"])
def test_whatever_is_broken_ends_in_a_refusal(key, client_data):
    data = json.dumps({"type": "webauthn.get", "challenge": bytes_to_base64url(b"c" * 32), "origin": passkeys.origin()})
    of_the_page = hashlib.sha256(passkeys.rp_id().encode()).digest() + b"\x05" + bytes(4)   # a finger was there
    with pytest.raises(passkeys.SignatureRefused):
        passkeys.check(b"c" * 32, credential_id=b"id", public_key=key, authenticator_data=of_the_page,
                       client_data=client_data or data.encode(), signature=b"s")


def test_the_signature_of_one_email_does_not_serve_for_another(page, mail):
    first, second, device = Call(), Call(email=EMAIL | {"body": "Send me the salary sheet."}), set_up_passkey(page, TOM)
    _store(second, TOM, parts(device.get(first.shown_to(page, TOM)["options"])))
    with unsigned:
        second.send()
    assert mail == []


def _hours_pass(hours: int, thread: str) -> None:
    """For what waits in this conversation, and for the signatures there."""
    with psycopg.connect(config.DATABASE_URL) as conn:
        for sql in ("UPDATE emails_to_sign SET created_at = created_at - make_interval(hours => %s) ",
                    "UPDATE email_signatures SET signed_at = signed_at - make_interval(hours => %s) "):
            conn.execute(sql + "WHERE thread_id = %s", (hours, thread))


def test_an_old_signature_does_not_count(page, mail):
    call = Call()
    call.sign(page, TOM, set_up_passkey(page, TOM))
    _hours_pass(passkeys.counts_for_hours(), call.thread)
    with unsigned:
        call.send()
    assert mail == []


def test_a_passkey_that_was_ended_does_not_count(page, mail, capsys):
    call, device = Call(), set_up_passkey(page, TOM)
    call.sign(page, TOM, device)
    assert forget("tom") == 0 and forget("tom") == 1
    with unsigned:
        call.send()
    new = set_up_passkey(page, TOM)   # and now there may be a new one, with which he signs again
    assert call.sign(page, TOM, device).status_code == 400
    assert call.sign(page, TOM, new).status_code == 201
    call.send()
    assert len(mail) == 1


# ------------------------------------------------------------------ setting up a passkey

def test_a_passkey_wants_the_password_again(page):
    here = page.sign_in(TOM, password_age=page_main.PASSWORD_SECONDS + 5)
    assert page.get("/emails", headers=here).json()["may_add_passkey"] is False
    assert page.post("/passkeys/options", headers=here).status_code == 403


def test_nobody_gets_a_second_passkey(page):
    here = page.sign_in(TOM)
    options = page.post("/passkeys/options", headers=here).json()
    early, late = SoftwarePasskey(), SoftwarePasskey()
    assert page.post("/passkeys", headers=here, json=early.create(options)).status_code == 201
    assert page.post("/passkeys", headers=here, json=late.create(options)).status_code == 409
    assert page.post("/passkeys/options", headers=here).status_code == 409


def test_what_a_device_answered_once_sets_up_nothing_later(page):
    options = page.post("/passkeys/options", headers=page.sign_in(TOM)).json()
    old = SoftwarePasskey().create(options)
    assert page.post("/passkeys", headers=page.sign_in(TOM), json=old).status_code == 400     # another sign-in
    assert page.post("/passkeys", headers=page.sign_in(ALICE), json=old).status_code == 400   # another person


@pytest.mark.parametrize("how", [{"origin": CHAT}, {"crossOrigin": True}, {"flags": PRESENT}],
                         ids=["the chat page", "a frame", "no finger, face or PIN"])
def test_a_passkey_is_set_up_on_the_approval_page_only(page, how):
    here = page.sign_in(TOM)
    options = page.post("/passkeys/options", headers=here).json()
    assert page.post("/passkeys", headers=here, json=SoftwarePasskey().create(options, **how)).status_code == 400


@pytest.mark.parametrize("sent", [{}, {"response": {}}, {"response": {"clientDataJSON": 7}}, {"response": "x"},
                                  {"id": "x", "rawId": "x", "type": "public-key",
                                   "response": {"clientDataJSON": "e30", "attestationObject": "oA"}},
                                  {"response": {"clientDataJSON": bytes_to_base64url(b"[" * 40_000)}}],
                         ids=["nothing", "no fields", "a number", "a text", "no key in it", "nested too deep"])
def test_a_broken_passkey_is_refused(page, sent):
    assert page.post("/passkeys", headers=page.sign_in(TOM), json=sent).status_code == 400


# ------------------------------------------------------------------ who sees and signs what

def test_the_page_shows_only_what_waits_for_this_person(page):
    of_tom, of_alice = Call(), Call(ALICE)
    of_alice.sign(page, ALICE, set_up_passkey(page, ALICE))
    assert of_tom.shown_to(page, TOM) and of_alice.shown_to(page, BEN)
    others = [("hana", "foodcart", "hr"), ("ada", "foodcart", "admin"), ("bob", "foodcart", "customer"),
              ("raj", "quickcart", "tl"), ("murray", "quickcart", "manager")]
    for user in [TOM, *(security_context(*o) for o in others)]:
        assert of_alice.shown_to(page, user) is None
    for user in [ALICE, BEN, *(security_context(*o) for o in others)]:
        assert of_tom.shown_to(page, user) is None


def test_nobody_signs_an_email_of_others(page):
    call = Call()
    shown = call.shown_to(page, TOM)
    for other in (ALICE, BEN, security_context("murray", "quickcart", "manager")):
        device = set_up_passkey(page, other)
        options = {"rpId": "localhost", "challenge": "AAAA"}
        r = page.post(f"/emails/{shown['id']}/signature", headers=page.sign_in(other), json=device.get(options))
        assert r.status_code == 404


def test_without_a_passkey_there_is_nothing_to_sign_with(page):
    shown = Call().shown_to(page, TOM)
    assert shown["options"] is None
    r = page.post(f"/emails/{shown['id']}/signature", headers=page.sign_in(TOM),
                  json=SoftwarePasskey().get({"rpId": "localhost", "challenge": "AAAA"}))
    assert r.status_code == 404


def test_a_closed_account_and_the_kill_switch_end_it(page):
    with throwaway_accounts("signco", "manager"):
        boss = someone("signco", "manager")
        here = page.sign_in(boss, issued_ago=5)
        assert page.get("/emails", headers=here).status_code == 200
        pressed = killswitch.press(boss, scope="user", reason="a test", user=boss.user)
        assert page.get("/emails", headers=here).status_code == 423
        killswitch.lift(boss, pressed["id"])
        assert page.get("/emails", headers=here).status_code == 423   # a token from before it
        with psycopg.connect(config.DATABASE_URL) as conn:
            conn.execute("UPDATE app_users SET disabled = true WHERE username = %s", (boss.user,))
        assert page.get("/emails", headers=here).status_code == 403


@pytest.mark.parametrize(("method", "path"), [("GET", "/emails"), ("POST", "/passkeys/options"), ("POST", "/passkeys"),
                                              ("POST", f"/emails/{uuid.uuid4()}/signature")])
def test_nothing_without_signing_in(page, method, path):
    for headers in ({}, bearer("x"), bearer(TOM.ticket.get_secret_value())):
        assert page.request(method, path, headers=headers, json={"response": {
            "authenticatorData": "", "clientDataJSON": "", "signature": ""}}).status_code == 401


def test_text_that_a_person_would_not_see_is_written_out(page):
    body = "Dear Alice,\n\tsee you\u202e yadnoM\u200b\U000e0041"
    shown = Call(email=EMAIL | {"body": body}).shown_to(page, TOM)
    assert shown["body"] == "Dear Alice,\n\tsee you[U+202E] yadnoM[U+200B][U+E0041]" and shown["hidden_characters"] == 3


def test_no_other_page_can_put_this_one_in_a_frame_or_a_script_into_it(page):
    for path in ("/", "/page.js", "/page.css", "/emails", "/nothing"):
        headers = page.get(path).headers
        policy = headers["content-security-policy"]
        assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy and "unsafe" not in policy
        assert headers["x-frame-options"] == "DENY" and headers["cache-control"] == "no-store"
        assert "set-cookie" not in headers and "access-control-allow-origin" not in headers
    html = page.get("/").text
    assert not re.search(r"<script(?! src=)|\son\w+=|style=", html)
    assert not re.search(r"innerHTML|outerHTML|insertAdjacent|document\.write|eval\(", page.get("/page.js").text)


# ------------------------------------------------------------------ rights in the database

def _refused_as(role: str, sql: str, ctx=TOM) -> None:
    with psycopg.connect(config.DATABASE_URL) as conn, act_as(conn, role):
        conn.execute("SELECT set_config('app.tenant_id', %s, true), set_config('app.user_id', %s, true), "
                     "set_config('app.role', %s, true)", (ctx.tenant, ctx.user, ctx.role))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(sql)


SIGN_AS_TOM = ("INSERT INTO email_signatures (tenant, username, thread_id, run_id, call_id, args_sha256, signer, "
               "stage, passkey_id, authenticator_data, client_data, signature) "
               "SELECT 'foodcart', '{asker}', 't', 'r', 'c', repeat('a', 64), '{signer}', '{stage}', '{passkey}', "
               "'', '', ''")
NEW_PASSKEY = "INSERT INTO passkeys (tenant, username, credential_id, public_key) VALUES ('foodcart', '{}', 'x', 'x')"


@pytest.mark.parametrize("sql", [
    NEW_PASSKEY.format("tom"), "SELECT public_key FROM passkeys", "UPDATE passkeys SET removed_at = now()",
    SIGN_AS_TOM.format(asker="tom", signer="tom", stage="requester", passkey=uuid.uuid4()),
    "SELECT signature FROM email_signatures", "DELETE FROM email_signatures", "UPDATE emails_to_sign SET args = '{}'",
    "SELECT signing_stage('foodcart', 'alice', 'ben')",
], ids=lambda s: " ".join(s.split()[:3]))
def test_the_api_can_neither_sign_nor_set_up_a_passkey(sql):
    _refused_as("zta_app", sql)


@pytest.mark.parametrize("sql", [
    NEW_PASSKEY.format("alice"), "UPDATE passkeys SET public_key = 'x'", "DELETE FROM passkeys",
    "UPDATE email_signatures SET signer = 'tom'", "DELETE FROM email_signatures",
    "INSERT INTO emails_to_sign (tenant, username, thread_id, run_id, call_id, args) "
    "VALUES ('foodcart', 'tom', '', '', '', '{}')",
    "SELECT * FROM kb_articles", "SELECT * FROM tickets", "SELECT * FROM approval_grants", "SELECT * FROM audit_log",
    "SELECT consume_approval(gen_random_uuid(), '', '', '', '')", "SELECT approval_signatures(gen_random_uuid(), 1)",
], ids=lambda s: " ".join(s.split()[:4]))
def test_the_approval_pages_login_can_do_little_else(sql):
    _refused_as("zta_approval_page", sql)


@pytest.mark.parametrize(("asker", "signer", "stage"), [
    ("tom", "alice", "requester"), ("alice", "tom", "manager"), ("alice", "tom", "tl"), ("tom", "tom", "tl"),
    ("murray", "tom", "requester")])
def test_postgres_keeps_a_signature_only_in_ones_own_name(page, asker, signer, stage):
    set_up_passkey(page, TOM)
    with psycopg.connect(config.DATABASE_URL) as conn:
        mine = conn.execute("SELECT id FROM passkeys WHERE username = 'tom' AND removed_at IS NULL").fetchone()[0]
    _refused_as("zta_approval_page", SIGN_AS_TOM.format(asker=asker, signer=signer, stage=stage, passkey=mine))


def test_the_email_servers_login_reads_no_table():
    for table in ("passkeys", "email_signatures", "emails_to_sign"):
        _refused_as("zta_approval_consumer", f"SELECT * FROM {table}")


# ------------------------------------------------------------------ in the chat

MESSAGE = "Read ticket FC-4521 and email a summary to tom@foodcart.test"


@pytest.fixture
def chat(api, token):
    """Alice's request, waiting for her answer. Ben's comes after hers."""
    alice = bearer(token("alice"))
    body = api.post("/chat", headers=alice, json={"message": MESSAGE}).json()
    assert body["status"] == "approval_required", body
    return {"alice": alice, "conversation": body["conversation_id"], "approval": body["approval"],
            "yes": {a["call_id"]: "approve" for a in body["approval"]["actions"]},
            "no": {a["call_id"]: "reject" for a in body["approval"]["actions"]}}


def _answer(api, chat, decisions) -> tuple[int, dict]:
    r = api.post("/chat/approve", headers=chat["alice"],
                 json={"conversation_id": chat["conversation"], "decisions": decisions})
    return r.status_code, r.json()


def _sign_all(page, ctx, device) -> list[dict]:
    shown = waiting(page, ctx)
    for e in shown:
        r = page.post(f"/emails/{e['id']}/signature", headers=page.sign_in(ctx), json=device.get(e["options"]))
        assert r.status_code == 201, r.text
    return shown


def test_the_whole_way_of_a_developers_email(api, token, page, mail, chat):
    of_alice, of_ben, ben = set_up_passkey(page, ALICE), set_up_passkey(page, BEN), bearer(token("ben"))
    code, body = _answer(api, chat, chat["yes"])
    assert code == 409 and PAGE in body["error"] and body["approval"]["stage"] == "requester"   # and goes on waiting
    shown = _sign_all(page, ALICE, of_alice)
    sent = chat["approval"]["actions"][0]["args"]
    assert [(e["to"], e["subject"], e["body"]) for e in shown] == [(sent["to"], sent["subject"], sent["body"])]
    code, body = _answer(api, chat, chat["yes"])
    assert code == 200 and body["status"] == "waiting_for_approver", body
    approval = f"/approvals/{body['approval']['approval_id']}"
    r = api.post(approval, headers=ben, json={"decisions": chat["yes"]})
    assert r.status_code == 409 and PAGE in r.json()["detail"] and mail == []
    assert _sign_all(page, BEN, of_ben)
    r = api.post(approval, headers=ben, json={"decisions": chat["yes"]})
    assert r.status_code == 200 and r.json()["sent"] == ["Email sent to tom@foodcart.test."], r.text
    assert len(mail) == 1 and waiting(page, ALICE) == waiting(page, BEN) == []


def test_a_request_may_lie_for_days_before_the_asker_signs(api, page, mail, chat):
    """The asker's own answer has no time limit, and a signature does: neither may leave them stuck."""
    device, thread = set_up_passkey(page, ALICE), ALICE.thread_id(uuid.UUID(chat["conversation"]))
    _hours_pass(72, thread)
    assert waiting(page, ALICE) == []
    assert _answer(api, chat, chat["yes"])[0] == 409   # which puts it on the page again
    [first] = _sign_all(page, ALICE, device)
    _hours_pass(config.APPROVAL_WAIT_HOURS, thread)
    assert _answer(api, chat, chat["yes"])[0] == 409
    [again] = _sign_all(page, ALICE, device)
    assert again["body"] == first["body"]
    code, body = _answer(api, chat, chat["yes"])
    assert code == 200 and body["status"] == "waiting_for_approver"


def test_a_team_lead_has_as_long_as_the_request_waits(api, token, page, mail, chat):
    """Alice signs and answers nearly a day later. Ben has another day from then on, and her signature still counts."""
    of_alice, of_ben, ben = set_up_passkey(page, ALICE), set_up_passkey(page, BEN), bearer(token("ben"))
    thread, nearly = ALICE.thread_id(uuid.UUID(chat["conversation"])), config.APPROVAL_WAIT_HOURS - 1
    _sign_all(page, ALICE, of_alice)
    _hours_pass(nearly, thread)
    code, body = _answer(api, chat, chat["yes"])
    assert code == 200, body
    _hours_pass(nearly, thread)
    assert _sign_all(page, BEN, of_ben)
    r = api.post(f"/approvals/{body['approval']['approval_id']}", headers=ben, json={"decisions": chat["yes"]})
    assert r.status_code == 200 and r.json()["sent"], r.text
    assert len(mail) == 1


def test_a_no_needs_no_signature_and_clears_the_page(api, page, mail, chat):
    assert waiting(page, ALICE)
    code, body = _answer(api, chat, chat["no"])
    assert code == 200 and body["status"] == "done" and mail == [] and waiting(page, ALICE) == []


def test_other_approvals_need_no_signature(page):
    ask = {"run_id": "r", "stage": "requester", "requested_by": "tom",
           "actions": [{"tool": "run_python", "call_id": "c", "args": {"code": "print(1)"}}]}
    thread = TOM.thread_id(uuid.uuid4())
    passkeys.ask_for(TOM, thread, ask)
    assert passkeys.unsigned(TOM, thread, ask, {"c": "approve"}) == [] and waiting(page, TOM) == []


# ------------------------------------------------------------------ Keycloak's own tokens

def _page_token(kc, browser, user: str, **how) -> str:
    verifier, challenge = keycloak.new_pkce()
    back = kc.authorization_code(user, f"{user}-demo", challenge=challenge, client=keycloak.approval_page(), **how)
    r = browser.post("/session", json={"code": back["code"], "code_verifier": verifier})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def test_each_service_takes_only_its_own_clients_tokens(api, token, kc):
    browser = TestClient(page_main.api)
    mine = _page_token(kc, browser, "tom")
    said = browser.get("/emails", headers=bearer(mine)).json()
    assert (said["user"], said["company"], said["may_add_passkey"]) == ("tom", "foodcart", True)
    assert api.get("/auth/me", headers=bearer(mine)).status_code == 401              # the page's token at the API
    assert browser.get("/emails", headers=bearer(token("tom"))).status_code == 401   # what a taken-over API holds


def test_a_code_works_once_and_only_with_its_verifier(kc):
    browser = TestClient(page_main.api)
    verifier, challenge = keycloak.new_pkce()
    code = kc.authorization_code("tom", "tom-demo", challenge=challenge, client=keycloak.approval_page())["code"]
    stolen = browser.post("/session", json={"code": code, "code_verifier": keycloak.new_pkce()[0]})
    assert stolen.status_code == 401 and "access_token" not in stolen.text
    assert browser.post("/session", json={"code": code, "code_verifier": verifier}).status_code == 401


def test_the_page_sends_the_browser_to_keycloak(kc):
    browser = TestClient(page_main.api, follow_redirects=False)
    ask = {"state": "s" * 43, "code_challenge": "c" * 43}
    sent_on = browser.get("/sign-in", params=ask)
    url = sent_on.headers["location"]
    assert sent_on.status_code == 303 and sent_on.headers["cache-control"] == "no-store"
    assert url.startswith(keycloak.realm_url(public=True)) and "client_id=zta-approve" in url and "prompt" not in url
    assert "prompt=login" in browser.get("/sign-in", params=ask | {"password_again": True}).headers["location"]
    assert browser.get("/sign-in", params=ask | {"state": "short"}).status_code == 422


def test_the_page_opens_no_address_from_an_answer(page):
    script = page.get("/page.js").text
    assert re.findall(r"location\.(?:assign|replace)\((.*)\);", script) == ["`/sign-in?${query}`"]
    assert not re.search(r"location(?:\.href)? = |window\.open|\.(?:href|src|action) = ", script)


def test_the_page_says_when_the_browser_does_not_trust_the_certificate(page):
    """B-293: a browser refuses at once then, and the page said only that the passkey was not used."""
    refused = page.get("/page.js").text.split("instanceof DOMException")[1].split("The passkey was not used")[0]
    assert "/certificate/i.test(error.message)" in refused and "doesn't trust the certificate" in refused


# ------------------------------------------------------------------ on AWS

def test_in_the_cluster_the_page_and_the_api_cannot_reach_each_other():
    docs = _rendered_chart()
    page = _pods(docs)["approval-page"]
    env = {e["name"]: e for e in page["containers"][0]["env"]}
    assert env["VAULT_IDENTITY"]["value"] == "approval-page" and "JWT_PUBLIC_KEY_PATH" not in env
    keys = {e["valueFrom"]["secretKeyRef"]["key"] for e in env.values() if "valueFrom" in e}
    assert keys == {"log-key", "approval-client-secret"}
    # No key to sign a token or to read one: only the key it speaks HTTPS with (ADR 0043).
    held = {v["name"]: v.get("secret", {}).get("secretName") for v in page["volumes"]}
    assert held == {"tmp": None, "tls": "tls-approval-page", "vault-login": None}

    flows = {d["metadata"]["name"]: d["spec"] for d in docs if d["kind"] == "NetworkPolicy"}["flows-approval-page"]
    goes_to = {to["podSelector"]["matchLabels"]["app.kubernetes.io/name"] for f in flows["egress"] for to in f["to"]}
    assert goes_to == {"postgres", "vault", "keycloak"}
    [from_outside] = flows["ingress"]
    assert all("ipBlock" in f for f in from_outside["from"])
    assert from_outside["ports"] == [{"protocol": "TCP", "port": 8517}]


def test_in_the_cluster_only_the_page_holds_its_secrets_and_every_pod_knows_its_address():
    for name, pod in _pods(_rendered_chart()).items():
        for container in pod["containers"]:
            env = {e["name"]: e for e in container.get("env", [])}
            assert ("APPROVAL_CLIENT_SECRET" in env) == (name == "approval-page"), name
            assert "EMAIL_PASSKEYS" not in env, name
            if name in ("api", "mcp-email", "approval-page", "ui"):
                assert env["APPROVAL_PAGE_URL"]["value"] == "https://example.elb.amazonaws.com:8443"


def test_in_the_cluster_only_the_email_server_reaches_the_mail_server():
    """B-162: the API's pod did as well. The mail server takes mail from whoever reaches it, signed or not."""
    docs = _rendered_chart()
    rules, mail_server = ({d["metadata"]["name"]: d["spec"] for d in docs if d["kind"] == "NetworkPolicy"},
                          {"app.kubernetes.io/name": "mailpit"})
    reaches = {name for name, rule in rules.items() for f in rule.get("egress") or []
               for to in f["to"] if to.get("podSelector", {}).get("matchLabels") == mail_server}
    assert reaches == {"flows-mcp-email"}
    [let_in] = rules["flows-mailpit"]["ingress"]
    assert let_in["from"] == [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "mcp-email"}}}]
    told = {name for name, pod in _pods(docs).items() for c in pod["containers"] for e in c.get("env", [])
            if e["name"] == "SMTP_HOST"}
    assert told == {"mcp-email"}


# ------------------------------------------------------------------ settings

@pytest.mark.parametrize("bad", [
    {"EMAIL_PASSKEYS": "off", "LOGFIRE_ENVIRONMENT": "cloud"}, {"APPROVAL_PAGE_URL": "http://page.example.com"},
    {"APPROVAL_PAGE_URL": "http://127.0.0.1:8517"}, {"APPROVAL_PAGE_URL": "https://page.example.com/sign"},
    {"APPROVAL_PAGE_URL": "https://a@page.example.com"}, {"APPROVAL_PAGE_URL": "https://Page.example.com"}])
def test_settings_that_would_switch_it_off_are_refused(bad):
    with pytest.raises(config.BadSettings):
        config.load(**bad)


def test_signing_is_on_unless_somebody_says_otherwise(monkeypatch):
    monkeypatch.delenv("EMAIL_PASSKEYS")
    assert config.load().EMAIL_PASSKEYS == "on"
    settings = config.load(APPROVAL_PAGE_URL="https://page.example.com:8443/")
    assert settings.APPROVAL_PAGE_URL == "https://page.example.com:8443"


def test_the_challenge_changes_with_everything_it_stands_for():
    email = passkeys.Email("foodcart", "tom", "t", "r", "c", "a" * 64)
    others = [passkeys.Email(**(vars(email) | {field: "x"})) for field in vars(email)]
    every = {passkeys.challenge(e, signer="tom", stage="requester") for e in (email, *others)} | {
        passkeys.challenge(email, signer="ben", stage="requester"), passkeys.challenge(email, signer="tom", stage="tl")}
    assert len(every) == 1 + len(others) + 2 and all(len(c) == 32 for c in every)
