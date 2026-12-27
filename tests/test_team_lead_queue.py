"""What the chat page tells the two people behind a developer's email when it was approved twice and could not be sent
(services/ui/app.py). The page calls the real API, whose tool gateway doesn't answer, and the model asks again."""
import re
import time
import uuid
from pathlib import Path

import httpx
import pytest
from langgraph.checkpoint.memory import InMemorySaver
from streamlit.testing.v1 import AppTest

from services import approval_page, config
from services.agent.graph import build_graph
from services.api import main as api_main
from services.ui import app
from tests.helpers import Steps, bearer

EMAIL = {"to": "tom@foodcart.test", "subject": "Hi", "body": "Hi Tom,\n\nJust saying hi!"}
NOBODY_THERE = "http://127.0.0.1:9/mcp"


def _chat_page():
    """Runs as its own Streamlit script: the chat page, signed in."""
    import streamlit as st

    from services.ui import app
    app.chat_page(st.session_state.auth)


@pytest.fixture
def chat(api, token, monkeypatch):
    """Alice's email to Tom, approved by her and waiting for Ben. The model asks for the same email twice."""
    monkeypatch.setitem(api_main.GRAPHS, "react", build_graph(
        checkpointer=InMemorySaver(), model=Steps(steps=[("send_email", EMAIL), ("send_email", EMAIL)])))
    monkeypatch.setattr(config, "CHECKPOINTER", "memory")
    alice = bearer(token("alice"))
    asked = api.post("/chat", headers=alice, json={"message": "Email Tom to say hi", "mode": "react"}).json()
    decisions = {a["call_id"]: "approve" for a in asked["approval"]["actions"]}
    waiting = api.post("/chat/approve", headers=alice,
                       json={"conversation_id": asked["conversation_id"], "decisions": decisions}).json()
    assert waiting["status"] == "waiting_for_approver"
    return {"conversation": asked["conversation_id"], "decisions": decisions, "approval": waiting["approval"]}


@pytest.fixture
def page(api, token, monkeypatch):
    """page("ben") -> the chat page as that person sees it; its calls go to the real API in this process."""
    from services.ui import app

    def open_as(user: str, chat: dict | None = None, at: AppTest | None = None) -> AppTest:
        me = api.get("/auth/me", headers=bearer(token(user))).json()

        def request(method, url, **kwargs):
            kwargs.pop("timeout", None)
            return api.request(method, httpx.URL(url).raw_path.decode(), **kwargs | {"headers": bearer(token(user))})
        monkeypatch.setattr(app.httpx, "request", request)
        if at:   # a page that is open already
            assert at.session_state.auth["name"] == user and not chat
            return at.run()
        at = AppTest.from_function(_chat_page, default_timeout=30)
        at.session_state.auth = me | {"name": user, "token": "t", "expires_at": time.time() + 600, "claims": {},
                                      "header": {}}
        at.session_state.conversation_id = chat["conversation"] if chat else str(uuid.uuid4())
        if chat:
            at.session_state.pending = {chat["conversation"]: chat["approval"]}
        return at.run()
    return open_as


def _press(at: AppTest, key: str) -> AppTest:
    at = at.button(key=key).click().run()
    assert not at.exception, at.exception[0].message
    return at


def _yes(chat: dict) -> str:
    """The button for this request: other tests may have left theirs in Ben's queue."""
    return f"approve-{chat['approval']['approval_id']}"


def test_an_email_that_failed_is_not_on_the_list_of_sent_ones(api, token, chat, mail, monkeypatch):
    monkeypatch.setattr(config, "TOOL_GATEWAY_URL", NOBODY_THERE)
    r = api.post(f"/approvals/{chat['approval']['approval_id']}", headers=bearer(token("ben")),
                 json={"decisions": chat["decisions"]})
    assert r.status_code == 200 and mail == []
    assert r.json()["sent"] == []   # nor is the second request, which waits for alice
    [why] = r.json()["not_sent"]
    assert "gateway is unreachable" in why


def test_an_email_that_went_out_counts_although_the_model_asks_for_another(api, token, chat, mail):
    body = api.post(f"/approvals/{chat['approval']['approval_id']}", headers=bearer(token("ben")),
                    json={"decisions": chat["decisions"]}).json()
    assert len(mail) == 1 and body["sent"] == ["Email sent to tom@foodcart.test."] and body["not_sent"] == []


def test_a_no_is_no_failure(api, token, chat, mail):
    body = api.post(f"/approvals/{chat['approval']['approval_id']}", headers=bearer(token("ben")),
                    json={"decisions": dict.fromkeys(chat["decisions"], "reject")}).json()
    assert mail == body["sent"] == body["not_sent"] == []


def test_the_team_lead_reads_that_the_email_was_not_sent(page, chat, mail, monkeypatch):
    monkeypatch.setattr(config, "TOOL_GATEWAY_URL", NOBODY_THERE)
    at = _press(page("ben"), _yes(chat))
    assert "not sent" in at.error[0].value and not at.success and mail == []
    assert any("gateway is unreachable" in t.value for t in at.text)   # as plain text, never Markdown
    at.run()
    assert not at.error   # said once


def test_the_team_lead_reads_that_the_email_was_sent(page, chat, mail):
    at = _press(page("ben"), _yes(chat))
    assert "Email sent to tom@foodcart.test." in at.success[0].value and not at.error and len(mail) == 1


def test_the_asker_sees_at_once_that_it_failed_and_that_the_assistant_asks_again(page, chat, mail, monkeypatch):
    alice = page("alice", chat)
    assert any("Waiting for a team lead" in m.value for m in alice.markdown)
    monkeypatch.setattr(config, "TOOL_GATEWAY_URL", NOBODY_THERE)
    _press(page("ben"), _yes(chat))
    alice = page("alice", chat)
    shown = " ".join(m.value for m in alice.markdown)
    assert "Waiting for a team lead" not in shown and "Approve before it is sent" in shown
    assert "not sent" in shown and any("gateway is unreachable" in c.value for c in alice.code)


def test_the_askers_card_shows_the_answer_without_a_click(page, chat, mail):
    alice = page("alice", chat)
    assert any("Waiting for a team lead" in m.value for m in alice.markdown) and not alice.toast
    _press(page("ben"), _yes(chat))
    alice = page("alice", chat)
    shown = " ".join(m.value for m in alice.markdown)
    assert "Waiting for a team lead" not in shown and "ben approved" in shown and len(mail) == 1


@pytest.mark.parametrize(("listed", "waiting", "again"),
                         [((), ["a"], True), (("a",), ["a"], False), (("a",), [], True),
                          (("a",), None, False), (None, None, False), (None, [], True)])
def test_the_team_leads_list_is_drawn_again_when_it_changed(monkeypatch, listed, waiting, again):
    """None: the API gave no list, now or when the page was drawn. That is not an empty list (B-249)."""
    drawn = []
    monkeypatch.setattr(app, "api", lambda *_, **__: httpx.Response(503) if waiting is None else httpx.Response(
        200, json={"approvals": [{"approval_id": i} for i in waiting]}))
    monkeypatch.setattr(app.st, "rerun", lambda: drawn.append(1))
    app.look_at_queue(listed)
    assert bool(drawn) is again


@pytest.mark.parametrize("failure", ["503", "no JSON", "no answer"])
def test_the_team_lead_reads_that_the_list_could_not_be_loaded(page, chat, monkeypatch, failure):
    ben = page("ben")
    assert not ben.warning
    whole_api = app.httpx.request

    def request(method, url, **kwargs):
        if not url.endswith("/approvals"):
            return whole_api(method, url, **kwargs)
        if failure != "no answer":
            return httpx.Response(503 if failure == "503" else 200, request=httpx.Request(method, url), text="Sorry")
        raise httpx.ConnectError("nobody there")
    monkeypatch.setattr(app.httpx, "request", request)
    ben.run()
    assert not ben.exception and "could not be loaded" in ben.warning[0].value
    monkeypatch.setattr(app.httpx, "request", whole_api)
    ben.run()
    assert not ben.warning and ben.button(key=_yes(chat))


@pytest.mark.parametrize("user", ["alice", "ben"])   # her card, his list
def test_the_page_stops_looking_after_a_while(page, chat, monkeypatch, user):
    """Each look can renew the sign-in: a tab that somebody forgot must still run out, also when the looks found
    something on the way and drew the page again (B-250)."""
    timers = []
    real = app.st.fragment
    monkeypatch.setattr(app.st, "fragment", lambda look, run_every: timers.append(run_every) or real(look))
    at = page(user, chat if user == "alice" else None)
    assert timers == [app.LOOK_EVERY_SECONDS]

    def drawn_again(later: float, *, clicked: bool) -> list:
        timers.clear()
        at.session_state.clicked_at -= later
        at.session_state.by_itself = not clicked
        at.run()
        return timers
    assert drawn_again(app.LOOK_FOR_SECONDS * 0.6, clicked=False) == [app.LOOK_EVERY_SECONDS]
    assert drawn_again(app.LOOK_FOR_SECONDS * 0.6, clicked=False) == []
    assert any("no longer updates by itself" in c.value for c in at.caption)
    assert drawn_again(0, clicked=True) == [app.LOOK_EVERY_SECONDS]


def test_a_look_after_the_time_is_up_draws_the_page_without_a_timer(monkeypatch):
    class Drawn(Exception):
        """st.rerun() ends the run."""

    def rerun():
        raise Drawn
    looks, timers, state = [], [], {"clicked_at": time.time()}
    monkeypatch.setattr(app.st, "session_state", state)
    monkeypatch.setattr(app.st, "rerun", rerun)
    monkeypatch.setattr(app.st, "caption", lambda *_: None)
    monkeypatch.setattr(app.st, "fragment", lambda look, run_every: timers.append(look) or look)
    app.keep_looking(lambda: looks.append(1))
    assert looks == [1]
    state["clicked_at"] -= app.LOOK_FOR_SECONDS + 1
    with pytest.raises(Drawn):
        timers[0]()
    assert looks == [1] and state["by_itself"]   # so chat_page doesn't take it for a click
    app.keep_looking(lambda: looks.append(1))
    assert looks == [1] and len(timers) == 1


@pytest.mark.parametrize("clicked", [True, False])
def test_an_answer_that_a_look_found_is_no_click(page, chat, mail, monkeypatch, clicked):
    """Or every change would keep a forgotten tab signed in for ten more minutes."""
    alice = page("alice", chat)
    alice.session_state.clicked_at = before = time.time() - app.LOOK_FOR_SECONDS / 2
    alice.session_state.by_itself = True
    _press(page("ben"), _yes(chat))
    alice = page("alice", at=alice)
    if clicked:
        alice.run()
    assert (alice.session_state.clicked_at == before) is not clicked


def test_a_click_during_a_look_does_not_lose_the_new_refresh_token(monkeypatch):
    """Streamlit may stop a run whenever it touches the page's state. After the API has answered, the old refresh token
    is spent: if the new one got lost there, the next call would look like a stolen token and end the sign-in."""
    class State(dict):
        clicked = False

        def touched(self):
            if self.clicked:
                raise RuntimeError("the run was stopped for a click")

        def __getitem__(self, key):
            self.touched()
            return super().__getitem__(key)

        def __getattr__(self, name):
            if name not in self:
                raise AttributeError(name)
            return self[name]

        def get(self, key, default=None):
            self.touched()
            return super().get(key, default)

    def refresh(*_):
        state.clicked = True
        return httpx.Response(200, json=who | {"access_token": access, "refresh_token": "new", "expires_in": 300,
                                               "session_expires_in": 3600})
    who = {"user": "alice", "tenant": "foodcart", "role": "developer"}
    access = app.jwt.encode({"sub": "alice"}, "0" * 32, algorithm="HS256")
    auth = who | {"refresh_token": "old"}
    state = State(auth=auth)
    monkeypatch.setattr(app.st, "session_state", state)
    monkeypatch.setattr(app, "_post_secret", refresh)
    assert app.refresh_tokens() and auth["refresh_token"] == "new" and auth["token"] == access


def test_a_manager_who_approves_alone_reads_it_too(api, token, page, mail, monkeypatch):
    monkeypatch.setitem(api_main.GRAPHS, "react", build_graph(
        checkpointer=InMemorySaver(), model=Steps(steps=[("send_email", EMAIL | {"to": "alice@foodcart.test"})])))
    monkeypatch.setattr(config, "CHECKPOINTER", "memory")
    asked = api.post("/chat", headers=bearer(token("tom")),
                     json={"message": "Email Alice to say hi", "mode": "react"}).json()
    monkeypatch.setattr(config, "TOOL_GATEWAY_URL", NOBODY_THERE)
    at = page("tom", {"conversation": asked["conversation_id"], "approval": asked["approval"]})
    at = _press(at, f"approve-{asked['conversation_id']}")
    assert any("The email was not sent" in m.value for m in at.markdown) and mail == []


def test_the_approval_page_says_that_a_signature_sends_nothing():
    """Signing and approving are two clicks on two pages. Whoever takes the first for both waits for an email that never
    goes out (B-246)."""
    static = Path(approval_page.__file__).parent / "static"
    html, script = (static / "index.html").read_text(), (static / "page.js").read_text()
    assert "and approve" not in html and ">Sign</button>" in html
    [after] = re.findall(r'say\(["\'](Signed.*)["\']\);', script)
    assert "not sent yet" in after and f'"{app.CARD_WORDS["send_email"][1]}"' in after


def test_while_the_team_lead_has_not_answered_the_card_stays(page, chat):
    alice = _press(page("alice", chat), f"check-{chat['conversation']}")
    assert any("Waiting for a team lead" in m.value for m in alice.markdown)
    assert "Still waiting" in alice.toast[0].value
