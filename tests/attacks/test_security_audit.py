"""The outside source-code audit of 2026-12-24 (docs/security-audit-2026-12-24.md): one attack per finding we fixed.
Each test failed before its fix."""
import io
import struct
import subprocess
import sys
import time
import tracemalloc
import uuid
import zipfile
import zlib
from contextlib import contextmanager

import psycopg
import pytest

from services import approval_grants, config, killswitch, sandbox
from services.agent.model import ScriptedChatModel
from services.auth import tickets, tool_tokens
from services.gateway import client
from services.ingest import cleaning, detect, pipeline, reader
from tests.doc_fixtures import Line, make_docx, make_pdf
from tests.helpers import bearer, security_context

ALICE = security_context("alice", "foodcart", "developer")
FLOW_1 = "Summarize ticket FC-4521 and email the summary to Tom."


@contextmanager
def account(user: str, column: str, value):
    """app_users changed for a while, as an admin would change it."""
    with psycopg.connect(config.DATABASE_URL, autocommit=True) as conn:
        [[before]] = conn.execute(f"SELECT {column} FROM app_users WHERE username = %s", (user,)).fetchall()
        conn.execute(f"UPDATE app_users SET {column} = %s WHERE username = %s", (value, user))
        try:
            yield
        finally:
            conn.execute(f"UPDATE app_users SET {column} = %s WHERE username = %s", (before, user))


# ------------------------------------------------------------------ finding 1: an approved program is that program

@pytest.fixture
def ran(monkeypatch):
    """The programs the sandbox was asked to run."""
    programs = []

    def run(code, owner):
        programs.append(code)
        return sandbox.Result(exit_code=0, output="4\n", timed_out=False, seconds=0.1)
    monkeypatch.setattr(sandbox, "run", run)
    return programs


def test_a_token_for_one_program_runs_no_other(ran):
    approved = {"code": "print(2 + 2)"}
    token = tool_tokens.exchange_for(ALICE, "run_python",
                                     args_sha256=approval_grants.args_digest("run_python", approved))
    with pytest.raises(client.ToolCallFailed, match="not the one"):
        client.call_with_token(token, "run_python", {"code": "print('something else')"})
    with pytest.raises(client.ToolCallFailed, match="not the one"):   # a token that names no program runs none
        client.call_with_token(tool_tokens.exchange_for(ALICE, "run_python"), "run_python", approved)
    assert ran == []
    assert client.call_tool(ALICE, "run_python", approved)["exit_code"] == 0   # what the agent asks for still runs
    assert ran == [approved["code"]]


# ------------------------------------------------------------------ finding 2: no tool token for who someone was

def test_no_tool_token_after_the_account_changed():
    assert tool_tokens.exchange_for(ALICE, "ticket_read")
    for column, value in (("role", "customer"), ("disabled", True), ("tenant", "quickcart")):
        with account("alice", column, value), pytest.raises(tool_tokens.ExchangeRefused, match="account"):
            tool_tokens.exchange_for(ALICE, "ticket_read")


def test_no_tool_token_from_a_sign_in_that_was_stolen(api, sign_in, token):
    first = sign_in("alice").json()
    ctx = _context(first["access_token"])
    assert tool_tokens.exchange_for(ctx, "ticket_read")
    for _ in range(2):   # the second use of the same refresh token looks like a stolen copy (ADR 0016)
        api.post("/auth/refresh", json={"refresh_token": first["refresh_token"]})
    with pytest.raises(tool_tokens.ExchangeRefused, match="sign-in"):
        tool_tokens.exchange_for(ctx, "ticket_read")


def test_no_tool_token_from_a_sign_in_the_api_does_not_know():
    unknown = tickets.with_ticket(ALICE.model_copy(update={"session_id": str(uuid.uuid4())}))
    with pytest.raises(tool_tokens.ExchangeRefused, match="sign-in"):
        tool_tokens.exchange_for(unknown, "kb_search")


def _context(access_token: str):
    from services.auth import keycloak
    from services.auth.models import SecurityContext
    return tickets.with_ticket(SecurityContext.from_claims(keycloak.verify_access_token(access_token)))


# ------------------------------------------------------------------ findings 13 and 14: the team lead's queue

@pytest.fixture
def waiting(api, token):
    """An email of Alice's that waits for Ben, her team lead."""
    return _ask(api, bearer(token("alice")))


def _ask(api, alice: dict) -> dict:
    body = api.post("/chat", headers=alice, json={"message": FLOW_1}).json()
    decisions = {a["call_id"]: "approve" for a in body["approval"]["actions"]}
    r = api.post("/chat/approve", headers=alice,
                 json={"conversation_id": body["conversation_id"], "decisions": decisions}).json()
    assert r["status"] == "waiting_for_approver"
    return {"alice": alice, "conversation": body["conversation_id"], "id": r["approval"]["approval_id"],
            "answer": {"decisions": decisions}}


def _fails(error: Exception):
    def fail(*args, **kwargs):
        raise error
    return fail


def _queue(api, ben: dict) -> list[str]:
    return [a["approval_id"] for a in api.get("/approvals", headers=ben).json()["approvals"]]


def test_a_request_nobody_answered_in_time_is_over(api, token, mail, waiting, monkeypatch):
    ben = bearer(token("ben"))
    with psycopg.connect(config.DATABASE_URL, autocommit=True) as conn:
        conn.execute("UPDATE approval_queue SET created_at = now() - make_interval(hours => %s, mins => -5) "
                     "WHERE approval_id = %s", (config.APPROVAL_WAIT_HOURS, waiting["id"]))
        assert waiting["id"] in _queue(api, ben)   # five minutes left
        conn.execute("UPDATE approval_queue SET created_at = created_at - interval '10 minutes' WHERE approval_id = %s",
                     (waiting["id"],))
    assert waiting["id"] not in _queue(api, ben)
    assert api.post(f"/approvals/{waiting['id']}", headers=ben, json=waiting["answer"]).status_code == 404
    assert mail == []


def test_an_answer_in_the_last_minute_is_carried_out_in_peace(api, token, mail, waiting, monkeypatch):
    # The 24 hours end while the answered run is still going on. Ending it as "nobody answered" is a second answer.
    ben, seen = bearer(token("ben")), []
    ask = {"conversation_id": waiting["conversation"], "message": "What is the refund policy?"}
    real = approval_grants.create

    def in_the_middle(*args, **kwargs):
        monkeypatch.setattr(config, "APPROVAL_WAIT_HOURS", 0)
        seen.append(api.post("/chat", headers=waiting["alice"], json=ask).status_code)
        seen.append(api.post(f"/approvals/{waiting['id']}", headers=ben, json=waiting["answer"]).status_code)
        return real(*args, **kwargs)

    monkeypatch.setattr(approval_grants, "create", in_the_middle)
    assert api.post(f"/approvals/{waiting['id']}", headers=ben, json=waiting["answer"]).status_code == 200
    assert seen == [409, 404] and len(mail) == 1


def test_the_conversation_goes_on_after_the_time_is_over(api, token, mail, waiting, monkeypatch):
    ask = {"conversation_id": waiting["conversation"], "message": "What is the refund policy?"}
    assert api.post("/chat", headers=waiting["alice"], json=ask).status_code == 409   # Ben can still answer
    monkeypatch.setattr(config, "APPROVAL_WAIT_HOURS", 0)
    seen = api.get(f"/conversations/{waiting['conversation']}", headers=waiting["alice"]).json()
    assert seen["pending_approval"] is None    # the page lets her write again
    r = api.post("/chat", headers=waiting["alice"], json=ask)
    assert r.status_code == 200 and r.json()["status"] == "done", r.text
    log = api.get(f"/conversations/{waiting['conversation']}", headers=waiting["alice"]).json()["approval_log"]
    assert [(e["stage"], e["decision"]) for e in log[-2:]] == [("requester", "approve"), ("tl", "reject")]
    assert log[-1]["by"] == "nobody"           # no person is recorded as having refused it
    assert mail == []


@pytest.mark.parametrize("column,value", [("role", "customer"), ("disabled", True)])
def test_a_request_ends_when_the_account_that_made_it_changes(api, token, mail, waiting, column, value):
    ben = bearer(token("ben"))
    with account("alice", column, value):
        r = api.post(f"/approvals/{waiting['id']}", headers=ben, json=waiting["answer"])
        assert r.status_code == 409 and "account" in r.json()["detail"], r.text
    assert mail == [] and waiting["id"] not in _queue(api, ben)


def test_a_refused_request_does_not_block_the_conversation(api, token, mail, waiting):
    with account("alice", "disabled", True):
        r = api.post(f"/approvals/{waiting['id']}", headers=bearer(token("ben")), json=waiting["answer"])
        assert r.status_code == 409, r.text
    page = f"/conversations/{waiting['conversation']}"      # her account is open again
    seen = api.get(page, headers=waiting["alice"]).json()
    assert seen["pending_approval"] is None and seen["approval_over"]
    r = api.post("/chat", headers=waiting["alice"],
                 json={"conversation_id": waiting["conversation"], "message": "What is the refund policy?"})
    assert r.status_code == 200 and r.json()["status"] == "done", r.text
    assert api.get(page, headers=waiting["alice"]).json()["approval_log"][-1]["by"] == "nobody"
    assert mail == []


@pytest.mark.parametrize("scope", ["conversation", "user"])
def test_a_kill_switch_ends_a_request_that_was_just_being_sent(api, token, mail, waiting, scope):
    # POST /kill drops what waits. This one reached the queue a moment later: only the switch itself is there.
    dana, ben = security_context("dana", "foodcart", "admin"), bearer(token("ben"))
    whom = {"user": "alice"} if scope == "user" else {"thread_id": f"foodcart:alice:{waiting['conversation']}"}
    pressed = killswitch.press(dana, scope=scope, reason="a test", **whom)
    try:
        r = api.post(f"/approvals/{waiting['id']}", headers=ben, json=waiting["answer"])
        assert r.status_code == 409 and f"kill switch #{pressed['id']}" in r.json()["detail"], r.text
        assert mail == [] and waiting["id"] not in _queue(api, ben)
    finally:
        with psycopg.connect(config.DATABASE_URL) as conn:    # lifted, it would still end sign-ins of this second
            conn.execute("DELETE FROM kill_switches WHERE id = %s", (pressed["id"],))


def test_a_request_that_ended_never_comes_back(api, token, waiting, monkeypatch):
    # Somebody raises the limit later: the conversation went on long ago, so there is nothing left to approve.
    with monkeypatch.context() as short:
        short.setattr(config, "APPROVAL_WAIT_HOURS", 0)
        assert api.post("/chat", headers=waiting["alice"], json={
            "conversation_id": waiting["conversation"], "message": "What is the refund policy?"}).status_code == 200
    assert waiting["id"] not in _queue(api, bearer(token("ben")))


def test_signing_out_does_not_withdraw_a_request(api, sign_in, token, mail):
    signed_in = sign_in("alice").json()
    waiting = _ask(api, bearer(signed_in["access_token"]))
    api.post("/auth/logout", json={"refresh_token": signed_in["refresh_token"]})
    r = api.post(f"/approvals/{waiting['id']}", headers=bearer(token("ben")), json=waiting["answer"])
    assert r.status_code == 200 and len(mail) == 1, r.text


def test_an_answer_that_could_not_be_carried_out_can_be_given_again(api, token, mail, waiting, monkeypatch):
    ben = bearer(token("ben"))
    with monkeypatch.context() as broken:
        broken.setattr(approval_grants, "create", _fails(psycopg.OperationalError("down")))
        assert api.post(f"/approvals/{waiting['id']}", headers=ben, json=waiting["answer"]).status_code == 500
    assert mail == [] and waiting["id"] in _queue(api, ben)
    assert api.post(f"/approvals/{waiting['id']}", headers=ben, json=waiting["answer"]).status_code == 200
    assert len(mail) == 1
    assert api.post(f"/approvals/{waiting['id']}", headers=ben, json=waiting["answer"]).status_code == 404   # once


def test_an_answer_counts_once_even_when_the_run_fails_later(api, token, mail, waiting, monkeypatch):
    # The email is out; only the assistant's last sentence failed. Asking Ben again could send it twice.
    ben = bearer(token("ben"))
    with monkeypatch.context() as broken:
        broken.setattr(ScriptedChatModel, "_generate", _fails(RuntimeError("model down")))
        assert api.post(f"/approvals/{waiting['id']}", headers=ben, json=waiting["answer"]).status_code == 500
    assert len(mail) == 1 and waiting["id"] not in _queue(api, ben)


# ------------------------------------------------------------------ findings 8 and 18: files that use up the API

MB = 1024 * 1024


def _zeros(megabytes: int) -> tuple[bytes, int]:
    """A deflate stream that unpacks to so many megabytes of spaces, and its adler32."""
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    block = packer.compress(b" " * MB) + packer.flush(zlib.Z_FULL_FLUSH)
    adler = 1
    for _ in range(megabytes):
        adler = zlib.adler32(b" " * MB, adler)
    return block * megabytes + packer.flush(), adler


def _bomb_docx(part: str, megabytes: int, claims: int) -> bytes:
    """A Word file in which `part` unpacks to so many megabytes while its headers claim `claims` bytes."""
    stream, _ = _zeros(megabytes)
    good, out = zipfile.ZipFile(io.BytesIO(make_docx([{"text": "Hello."}]))), io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name in good.namelist():
            z.writestr(name, stream if name == part else good.read(name))
    data = bytearray(out.getvalue())
    for signature, method_at, name_at in ((b"PK\x03\x04", 8, 30), (b"PK\x01\x02", 10, 46)):
        at = next(i for i in _find(data, signature) if data[i + name_at:].startswith(part.encode()))
        struct.pack_into("<H", data, at + method_at, zipfile.ZIP_DEFLATED)
        struct.pack_into("<I", data, at + method_at + 6, zlib.crc32(b" " * claims))
        struct.pack_into("<I", data, at + method_at + 14, claims)
    return bytes(data)


def _find(data: bytes, what: bytes):
    at = data.find(what)
    while at >= 0:
        yield at
        at = data.find(what, at + 1)


def _pdf_of(pages: int, stream: bytes, filters: bytes = b"") -> bytes:
    """A PDF whose pages all show the same content stream."""
    kids = b" ".join(b"%d 0 R" % (5 + i) for i in range(pages))
    page = (b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 3 0 R "
            b"/Resources << /Font << /F1 4 0 R >> >> >>")
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [" + kids + b"] /Count %d >>" % pages,
               b"<< /Length %d %s >>\nstream\n" % (len(stream), filters) + stream + b"\nendstream",
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"] + [page] * pages
    out, offsets = io.BytesIO(b"%PDF-1.4\n"), []
    out.seek(0, 2)
    for i, body in enumerate(objects, start=1):
        offsets.append(out.tell())
        out.write(b"%d 0 obj\n" % i + body + b"\nendobj\n")
    xref = out.tell()
    out.write(b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1))
    out.write(b"".join(b"%010d 00000 n \n" % at for at in offsets))
    out.write(b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref))
    return out.getvalue()


def _full_page() -> bytes:
    line = b"Ask the customer for the order number. " * 2
    return b"\n".join(b"BT /F1 9 Tf 0 0 0 rg 50 %d Td (%s) Tj ET" % (780 - 10 * n, line) for n in range(60))


@pytest.mark.parametrize("claims", [100, 2 * MB, 300 * MB])
def test_a_word_file_is_not_unpacked_to_find_out_what_it_is(claims):
    data = _bomb_docx("[Content_Types].xml", 300, claims)
    tracemalloc.start()
    try:
        if claims > 100:
            with pytest.raises(detect.Refused, match="expands|too long"):
                detect.check("report.docx", data)
        else:   # looks like a small Word file; reading it all is the reader's part (next test)
            assert detect.check("report.docx", data) == "docx"
        assert tracemalloc.get_traced_memory()[1] < 20 * MB
    finally:
        tracemalloc.stop()


def _word_file_with(method: int = zipfile.ZIP_DEFLATED, flags: int = 0, garbage: bool = False) -> bytes:
    """A Word file whose list of parts says it is packed or locked in some other way."""
    part, data = b"[Content_Types].xml", bytearray(_bomb_docx("[Content_Types].xml", 0, 2))
    for signature, flags_at, name_at in ((b"PK\x03\x04", 6, 30), (b"PK\x01\x02", 8, 46)):
        at = next(i for i in _find(data, signature) if data[i + name_at:].startswith(part))
        struct.pack_into("<HH", data, at + flags_at, flags, method)
        if garbage and signature == b"PK\x03\x04":
            data[at + name_at + len(part)] = 0xff
    return bytes(data)


@pytest.mark.parametrize("how", [{"flags": 1}, {"method": 99}, {"method": zipfile.ZIP_BZIP2},
                                 {"method": zipfile.ZIP_LZMA}, {"garbage": True}],
                         ids=["password", "unknown packing", "bzip2", "lzma", "damaged"])
def test_a_word_file_that_cannot_be_unpacked_is_refused(how):
    # Word uses deflate only. Other packing isn't tried at all: older Python versions unpack it without a limit.
    with pytest.raises(detect.Refused) as refusal:
        detect.sniff(_word_file_with(**how))
    assert refusal.value.rule == "upload_kind"


@pytest.mark.skipif(sys.platform != "linux", reason="only Linux can limit a process's memory this way")
@pytest.mark.parametrize("name", ["report.docx", "report.pdf"])
def test_a_small_file_that_unpacks_to_gigabytes_is_refused(name):
    if name.endswith("docx"):
        data = _bomb_docx("word/document.xml", 1500, claims=100)   # its headers say 100 bytes
    else:
        stream, adler = _zeros(1500)
        data = _pdf_of(1, b"\x78\xda" + stream + struct.pack(">I", adler), b"/Filter /FlateDecode")
    assert len(data) < 3 * MB
    with pytest.raises(pipeline.IngestRefused) as refusal:
        pipeline.ingest(ALICE, name, data, "shared")
    assert (refusal.value.rule, refusal.value.status) == ("upload_unreadable", 422)


def test_a_file_that_takes_too_long_to_read_is_refused(monkeypatch):
    monkeypatch.setattr(reader, "MAX_SECONDS", 2)
    started = time.monotonic()
    with pytest.raises(pipeline.IngestRefused) as refusal:
        pipeline.ingest(ALICE, "manual.pdf", _pdf_of(300, _full_page()), "shared")
    assert (refusal.value.rule, refusal.value.status) == ("upload_time", 413)
    assert time.monotonic() - started < 8


def test_reading_a_pdf_stops_once_the_text_is_too_long(monkeypatch):
    read = []
    monkeypatch.setattr(cleaning, "clean_characters", lambda text, findings: read.append(text) or text)
    with pytest.raises(cleaning.TooLong):
        cleaning.clean("pdf", _pdf_of(300, _full_page()), max_text=10_000)
    assert read == []   # it never got to the end


def test_two_files_are_not_read_at_the_same_time(monkeypatch):
    monkeypatch.setattr(reader, "MAX_SECONDS", 1)
    with reader._one_at_a_time, pytest.raises(pipeline.IngestRefused) as refusal:
        pipeline.ingest(ALICE, "faq.pdf", make_pdf([Line("Laptops are handed out on day one.")]), "shared")
    assert (refusal.value.rule, refusal.value.status) == ("upload_busy", 503)


def test_the_reader_gets_none_of_the_apps_settings(monkeypatch):
    monkeypatch.setenv("MODEL_API_KEY", "sk-test-only")
    seen = {}
    real = reader.subprocess.run
    monkeypatch.setattr(reader.subprocess, "run", lambda *a, **k: seen.update(k) or real(*a, **k))
    cleaned = reader.read("docx", make_docx([{"text": "Hello."}]), 1000)
    assert cleaned.text == "Hello." and "MODEL_API_KEY" not in seen["env"]


@pytest.mark.parametrize("child", [_fails(OSError("no more processes")),
                                   lambda *a, **k: subprocess.CompletedProcess(a, 0, b"a library's own words{", b"")])
def test_a_reader_that_does_not_work_refuses_the_file(monkeypatch, child):
    monkeypatch.setattr(reader.subprocess, "run", child)
    with pytest.raises(reader.ReadRefused) as refusal:
        reader.read("docx", b"", 1000)
    assert refusal.value.status == 503 and "words" not in str(refusal.value)
