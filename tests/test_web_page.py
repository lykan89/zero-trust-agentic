"""Web research as a person sees it (ADR 0025): the sources panel, the approval card, and the switch.

The panel's text comes from the web and the question from the model, so everything on it must be plain text: Markdown
would turn a title into an image or a link, and an image loads by itself."""
import time
import uuid

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from services import config
from tests.fake_firecrawl import page
from tests.helpers import Steps, bearer

QUESTION = "How does Redis append-only persistence work?"
EVIL_TITLE = "Refunds ![x](https://live.test/p.png?d=1) `[a](https://live.test)`"
SEARCH = {"question": QUESTION, "dropped": 1,
          "sources": [{"n": 1, "title": EVIL_TITLE, "address": "example.org/refunds"},
                      {"n": 2, "title": "Redis persistence", "address": "redis.io/docs/persistence"}]}


def _chat_page():
    """Runs as its own Streamlit script: the chat page of services/ui/app.py, signed in."""
    import streamlit as st
    from services.ui import app
    app.chat_page(st.session_state.auth)


def _page(monkeypatch, answers: dict | None = None, **state) -> tuple[AppTest, list]:
    """The chat page signed in as alice, with the API answered by canned responses."""
    calls = []

    def fake_request(method, url, **kwargs):
        path = httpx.URL(url).path
        calls.append((method, path, kwargs.get("json")))
        return httpx.Response(200, json=(answers or {}).get(path, {}), request=httpx.Request(method, url))

    monkeypatch.setattr(httpx, "request", fake_request)
    at = AppTest.from_function(_chat_page, default_timeout=30)
    at.session_state.auth = {"token": "t", "user": "alice", "name": "Alice", "tenant": "foodcart", "role": "developer",
                             "expires_at": time.time() + 600, "claims": {}, "header": {}, "tools": ["research"],
                             "routes": []}
    at.session_state.conversation_id = "11111111-1111-4111-8111-111111111111"
    for name, value in state.items():
        at.session_state[name] = value
    at.run()
    assert not at.exception
    return at, calls


CONVERSATION = "11111111-1111-4111-8111-111111111111"


def _shown(at) -> tuple[str, str]:
    """(everything shown as Markdown, everything shown as plain text)."""
    return ("\n".join(m.value for kind in ("markdown", "caption", "warning", "info") for m in getattr(at, kind)),
            "\n".join(t.value for t in at.text))


def test_the_panel_is_plain_text_and_says_not_verified(monkeypatch):
    entry = {"role": "assistant", "content": "It appends every write [1].", "web_sources": [SEARCH]}
    at, _ = _page(monkeypatch, history={CONVERSATION: [entry]})
    markdown, text = _shown(at)
    assert "From the web, not verified" in markdown and "1 page was left out by the safety checks." in markdown
    assert f"[1] {EVIL_TITLE}  example.org/refunds" in text and "[2] Redis persistence  redis.io/docs/persistence" in text
    assert "live.test" not in markdown and QUESTION in text and "https://redis.io" not in text


def test_a_search_with_nothing_left_still_shows_a_panel(monkeypatch):
    entries = [{"role": "assistant", "content": "Nothing usable.",
                "web_sources": [{"question": QUESTION, "sources": [], "dropped": 3},
                                {"question": "Anything else?", "sources": [], "dropped": 0}]}]
    at, _ = _page(monkeypatch, history={CONVERSATION: entries})
    markdown, _ = _shown(at)
    assert "3 pages were left out by the safety checks." in markdown and "The search found no page." in markdown


def test_an_answer_without_a_search_has_no_panel(monkeypatch):
    at, _ = _page(monkeypatch, history={CONVERSATION: [{"role": "assistant", "content": "Hello", "trace": []}]})
    assert "From the web" not in _shown(at)[0]


def _approval(tool: str, args: dict) -> dict:
    return {"stage": "requester", "requested_by": "alice", "role": "developer",
            "actions": [{"call_id": "c1", "tool": tool, "args": args, "rule": "r", "reason": "why",
                         "approvers": ["requester"], "labels": {"untrusted": True}}],
            "data_read": [{"id": "web:example.org", "title": EVIL_TITLE, "space": "web", "sensitive": False}]}


@pytest.mark.parametrize("tool, args, heading, button, note", [
    ("research", {"question": f"Is this true? {EVIL_TITLE}"}, "Approve this web search", "Approve and search",
     "_You approved the web search._"),
    ("run_python", {"code": "print(1)"}, "Approve before it runs", "Approve and run", "_You approved the program._"),
    ("send_email", {"to": "tom@foodcart.test", "subject": "Hi", "body": "Hello"}, "Approve before it is sent",
     "Approve and send", "_You approved the email._"),
])
def test_the_card_says_what_is_being_approved(monkeypatch, tool, args, heading, button, note):
    answers = {"/chat/approve": {"status": "done", "answer": "Done.", "trace": [], "web_sources": []}}
    at, calls = _page(monkeypatch, answers, pending={CONVERSATION: _approval(tool, args)})
    markdown, text = _shown(at)
    assert heading in markdown and "live.test" not in markdown
    assert f"web:example.org (public web page) {EVIL_TITLE}" in text
    if tool == "research":
        assert "sent to Firecrawl, an outside company" in markdown and args["question"] in text
    [approve] = [b for b in at.button if b.label == button]
    approve.click().run()
    assert not at.exception
    assert ("POST", "/chat/approve", {"conversation_id": CONVERSATION, "decisions": {"c1": "approve"}}) in calls
    assert note in _shown(at)[0]


# ---------------------------------------------------------------- what the API says

def _chat(api, token, monkeypatch, steps, user="alice", message=QUESTION):
    from langgraph.checkpoint.memory import InMemorySaver

    from services.agent.graph import build_graph
    from services.api import main
    monkeypatch.setitem(main.GRAPHS, "react", build_graph(model=Steps(steps=steps, answer="Done."),
                                                         checkpointer=InMemorySaver()))
    monkeypatch.setattr(config, "CHECKPOINTER", "memory")
    headers = bearer(token(user))
    conversation = str(uuid.uuid4())
    r = api.post("/chat", json={"message": message, "conversation_id": conversation, "mode": "react"}, headers=headers)
    assert r.status_code == 200, r.text
    return r.json(), api.get(f"/conversations/{conversation}", headers=headers).json()


def test_two_searches_in_one_turn_keep_their_own_lists(web, api, token, monkeypatch):
    # The person's own words ask for both: the second question is theirs too, so it needs no approval.
    other = "How do online shops handle refunds?"
    web.pages = [page(url="https://redis.io/docs", title="Redis persistence")]
    answer, stored = _chat(api, token, monkeypatch, [[("research", {"question": QUESTION}),
                                                     ("research", {"question": other})]],
                           message=f"{QUESTION} {other}")
    assert [s["question"] for s in answer["web_sources"]] == [QUESTION, other]
    assert all(s["sources"] == [{"n": 1, "title": "Redis persistence", "address": "redis.io/docs"}]
               for s in answer["web_sources"])
    assert stored["web_sources"] == answer["web_sources"]


def test_a_refused_search_has_no_entry(web, api, token, monkeypatch):
    answer, _ = _chat(api, token, monkeypatch, [("research", {"question": "What does ticket FC-4521 say?"})])
    assert answer["web_sources"] == [] and web.requests == []


# ---------------------------------------------------------------- the switch

def test_switched_off_nothing_is_offered_and_a_call_is_refused(web, api, token, run_steps, monkeypatch):
    headers = bearer(token("alice"))
    assert "research" in api.get("/auth/me", headers=headers).json()["tools"]
    monkeypatch.setattr(config, "WEB_RESEARCH", False)
    assert "research" not in api.get("/auth/me", headers=headers).json()["tools"]
    result = run_steps([("research", {"question": QUESTION})], QUESTION)
    [refused] = [m for m in result["messages"] if getattr(m, "name", "") == "research"]
    assert refused.status == "error" and "switched_off" in refused.content and web.requests == []


def test_both_agents_publish_their_client_metadata(api):
    for name in ("support-assistant", "web-researcher"):
        document = api.get(f"/.well-known/oauth-client/{name}.json").json()
        assert document["client_id"].endswith(f"/.well-known/oauth-client/{name}.json")
    assert document["scope"] == "tool:web_search"
