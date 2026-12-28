"""Findings 9, 22, 27 and 28 of the outside audit (docs/security-audit-2026-12-24.md), break-it log B-183 to B-187."""
import json
import re
import time
import tracemalloc

import pytest
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from services import config, killswitch, policy
from services.a2a import researcher
from services.agent.model import ScriptedChatModel
from services.approval_page import main as approval_page
from services.auth import agent_tokens, tool_tokens
from tests.attacks.test_iteration5_gateway import _error, _lift_all, _post
from tests.attacks.test_iteration8_a2a import QUESTION, _delegation
from tests.helpers import bearer, security_context, someone
from tests.test_cloud_backends import handler, needs_linux
from tests.test_plan_mode import _invoke


# ------------------------------------------------------------------ 9: the sandbox on AWS and endless output (B-183)

@needs_linux
def test_a_program_that_prints_a_lot_fills_no_memory_outside_itself():
    program = "import os\nfor _ in range(1600): os.write(1, b'x' * 65536)\nraise SystemExit(3)"   # 100 MB
    tracemalloc.start()
    try:
        out = handler.run(program, timeout=20, max_output=1000)
        _, most = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert out == {"exit_code": 3, "output": "x" * 1000, "timed_out": False}   # it still runs to its own end
    assert most < 5_000_000


@needs_linux
def test_a_program_that_never_stops_printing_ends_at_the_timeout():
    out = handler.run("while True: print('x' * 1000)", timeout=1, max_output=500)
    assert out == {"exit_code": 137, "output": ("x" * 1000)[:500], "timed_out": True}


@needs_linux
def test_a_program_that_closes_its_output_still_has_a_timeout():
    started = time.monotonic()
    out = handler.run("import os, time\nprint('here', flush=True)\nos.close(1); os.close(2)\ntime.sleep(30)", timeout=1)
    assert out == {"exit_code": 137, "output": "here\n", "timed_out": True} and time.monotonic() - started < 10


# ------------------------------------------------------------------ 22: plan mode and its tools (B-184)

class _Asked(ScriptedChatModel):
    """Keeps what the planner is told, and plans nothing."""
    told: list = []

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        self.told.append(str(messages[0].content))
        plan = json.dumps({"steps": [], "answer": "ok"})
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=plan))])


@pytest.mark.parametrize("role", ["customer", "developer", "manager", "admin"])
def test_the_planner_is_offered_only_steps_that_a_plan_can_have(role):
    model = _Asked()
    _invoke(model, "What is 17 percent of 2,340?", user=someone("foodcart", role).user, role=role)
    offered = re.search(r"Tools you may use: (.*?), and summarize\.", model.told[0]).group(1).split(", ")
    can_run = {"kb_search", "ticket_read", "send_email"}
    assert set(offered) == can_run & set(policy.tools_for(role))


# ------------------------------------------------------------------ 27: pressed and lifted in between (B-185)

@pytest.fixture
def pressed_and_lifted(monkeypatch):
    """A kill switch on liam, pressed after an exchange has looked at him and lifted before it makes the token."""
    omar, mint = security_context("omar", "quickcart", "admin"), tool_tokens.mint

    def slow_mint(**kwargs):
        kill = killswitch.press(omar, scope="user", user="liam", reason="test: between two checks")
        killswitch.lift(omar, kill["id"])
        time.sleep(1.1)
        return mint(**kwargs)
    monkeypatch.setattr(tool_tokens, "mint", slow_mint)
    yield
    _lift_all(omar)


def test_a_kill_switch_pressed_and_lifted_within_one_exchange_still_counts(pressed_and_lifted, api, token):
    form = {"grant_type": tool_tokens.GRANT_TYPE, "subject_token": token("liam"),
            "subject_token_type": tool_tokens.ACCESS_TOKEN_TYPE, "scope": "tool:kb_search",
            "client_id": config.AGENT_CLIENT_ID}
    late = api.post("/oauth/token", data=form).json()["access_token"]
    r = _post(late, "kb_search", {"query": "refund"})
    assert r.status_code == 403 and "kill switch" in _error(r)


def test_the_same_for_the_researchers_exchange(pressed_and_lifted):
    liam = security_context("liam", "quickcart", "developer")
    delegated = _delegation(liam)
    late, claims = tool_tokens._for_researcher(delegated, "web_search")
    parent = agent_tokens.verify(delegated, "web-researcher")
    assert claims["parent_iat"] == parent["parent_iat"]
    r = _post(late, "web_search", {"question": QUESTION})
    assert r.status_code == 403 and "kill switch" in _error(r)


# ------------------------------------------------------------------ 28: requests that make no sense (B-186, B-187)

A2A = {"A2A-Version": "1.0", "Content-Type": "application/json"}
GOOD = {"messageId": "m", "role": "ROLE_USER", "parts": [{"text": "hi"}]}


def _call(**changes) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": "1", "method": "SendMessage", "params": {"message": GOOD}} | changes)


NONSENSE = {
    "params are a list": _call(params=[1]),
    "params are a text": _call(params="x"),
    "the message is a text": _call(params={"message": "x"}),
    "the message is a list": _call(params={"message": [1]}),
    "no parts": _call(params={"message": {"parts": None}}),
    "parts are a number": _call(params={"message": {"parts": 3}}),
    "a part is a text": _call(params={"message": {"parts": ["hi"]}}),
    "the text is an object": _call(params={"message": {"parts": [{"text": {"a": 1}}]}}),
    "the text is half a letter": _call(params={"message": {"parts": [{"text": "hi \ud800"}]}}),
}


@pytest.fixture
def outside(api):
    """The API as somebody outside sees it: a crash is a 500, not an exception."""
    return TestClient(api.app, raise_server_exceptions=False)


@pytest.mark.parametrize("body", NONSENSE.values(), ids=NONSENSE)
def test_a_message_that_makes_no_sense_gets_an_answer_that_says_so(outside, token, body):
    r = outside.post("/a2a", content=body, headers=bearer(token("alice")) | A2A)
    assert r.status_code == 400 and r.json()["error"]["code"] == -32602 and r.json()["id"] == "1"


BAD_IDS = {"no number": "NaN", "too large": "1e999", "half a letter": '"\\ud800"', "an object": '{"a": 1}',
           "yes": "true"}


@pytest.mark.parametrize("bad", BAD_IDS.values(), ids=BAD_IDS)
def test_an_id_that_no_answer_can_repeat_is_left_out(outside, token, web, bad):
    body = _call(method="Nothing").replace('"id": "1"', f'"id": {bad}')
    r = outside.post("/a2a", content=body, headers=bearer(token("alice")) | A2A)
    assert r.json()["error"]["code"] == -32601 and r.json()["id"] is None
    r = TestClient(researcher.in_process_app, raise_server_exceptions=False).post(
        "/a2a", content=body, headers=bearer(_delegation()) | A2A)
    assert r.json()["error"]["code"] == -32601 and r.json()["id"] is None


@pytest.mark.parametrize("body", ['{"message": "hi \\ud800"}', '{"message": NaN}', "[" * 5000 + "]" * 5000,
                                  '{"message": "hi", "\\ud800": 1}'],
                         ids=["half a letter", "no number", "brackets", "a field of half a letter"])
def test_a_refused_request_is_not_repeated_in_the_answer(outside, token, body):
    page = TestClient(approval_page.api, raise_server_exceptions=False)
    for r in (outside.post("/chat", content=body, headers=bearer(token("alice")) | A2A),
              page.post("/session", content=body, headers=A2A)):
        assert r.status_code == 422 and all(set(e) == {"type", "loc", "msg"} for e in r.json()["detail"])


@pytest.mark.parametrize("body, status", [("[" * 30_000 + "]" * 30_000, 400), (_call(params="x" * 100_000), 413)],
                         ids=["brackets", "long"])
def test_the_researcher_reads_no_request_that_is_not_a_question(web, body, status):
    r = TestClient(researcher.in_process_app, raise_server_exceptions=False).post(
        "/a2a", content=body, headers=bearer(_delegation()) | A2A)
    assert r.status_code == status and web.requests == []
