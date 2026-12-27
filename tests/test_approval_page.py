"""What the people see when a request for a team lead's approval ends without an answer (services/ui/app.py)."""
import time
import uuid

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from services import config

EMAIL = {"call_id": "c1", "tool": "send_email", "rule": "email", "reason": "", "approvers": ["requester", "tl"],
         "args": {"to": "tom@foodcart.test", "subject": "Summary", "body": "Hello"}, "context": {}}
WAITING = {"type": "approval", "stage": "tl", "requested_by": "alice", "requester_name": "Alice Brown",
           "role": "developer", "tenant": "foodcart", "actions": [EMAIL], "data_read": [], "approved_so_far": []}


def _chat_page():
    """Runs as its own Streamlit script: the chat page of services/ui/app.py, signed in."""
    import streamlit as st
    from services.ui import app
    app.chat_page(st.session_state.auth)


@pytest.fixture
def page(monkeypatch):
    """page(role, {path: (status, body)}, **session state): the chat page with the API's answers canned."""
    def open_as(role: str, answers: dict, **state) -> AppTest:
        def request(method, url, **kwargs):
            code, body = answers.get(httpx.URL(url).path, (200, {}))
            return httpx.Response(code, json=body, request=httpx.Request(method, url))
        monkeypatch.setattr(httpx, "request", request)
        at = AppTest.from_function(_chat_page, default_timeout=30)
        at.session_state.auth = {"user": "ben", "name": "ben", "tenant": "foodcart", "role": role, "token": "t",
                                 "expires_at": time.time() + 600, "claims": {}, "header": {}, "tools": [],
                                 "approves_for_others": role == "tl"}
        for key, value in {"history": {}, "pending": {}, "modes": {}, **state}.items():
            at.session_state[key] = value
        return at.run()
    return open_as


@pytest.mark.parametrize("click", [True, False])
def test_a_request_nobody_answered_makes_room_for_the_next_message(page, click):
    conversation = str(uuid.uuid4())
    url = f"/conversations/{conversation}"
    api = {url: (200, {"pending_approval": WAITING, "messages": []})}
    at = page("developer", api, conversation_id=conversation, pending={conversation: WAITING})
    assert at.chat_input[0].disabled
    api[url] = (200, {"approval_over": True, "pending_approval": None,
                      "messages": [{"role": "ai", "content": "I will send it."}]})
    if click:
        next(b for b in at.button if b.label == "Check again").click()
    at.run()   # without the click: what the page does by itself every few seconds (B-247)
    assert not at.exception and not at.chat_input[0].disabled
    shown = " ".join(m.value for m in at.markdown)
    assert "It was not approved" in shown and "I will send it." not in shown


def test_a_team_lead_reads_why_a_request_no_longer_counts(page):
    why = "This request no longer counts: the account is closed or has changed. Nothing was done."
    at = page("tl", {"/approvals": (200, {"approvals": [WAITING | {"approval_id": "a1", "conversation_id": "x"}]}),
                     "/approvals/a1": (409, {"detail": why})})
    next(b for b in at.button if b.label.startswith("Approve")).click().run()
    assert not at.exception and why in at.success[0].value


@pytest.mark.parametrize("on", [True, False])
@pytest.mark.parametrize("tool", ["send_email", "run_python"])
def test_the_card_of_an_email_says_where_to_sign_it(page, monkeypatch, on, tool):
    monkeypatch.setattr(config, "EMAIL_PASSKEYS", on)
    action = EMAIL | {"tool": tool} | ({} if tool == "send_email" else {"args": {"code": "print(1)"}})
    waiting = WAITING | {"actions": [action], "approval_id": "a1", "conversation_id": "x"}
    at = page("tl", {"/approvals": (200, {"approvals": [waiting]})})
    links = [b.proto.url for b in at.get("link_button")]
    assert not at.exception and links == ([config.APPROVAL_PAGE_URL] if on and tool == "send_email" else [])
