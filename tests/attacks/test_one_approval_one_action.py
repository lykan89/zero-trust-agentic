"""One approval, one action (findings 10, 12 and 15 of the outside audit, docs/adr/0036).

10. The approval of a web search or a program was never used up: whoever held its token could repeat the call. Now the
    gateway spends it before it forwards the call; the email server spends its own.
15. After a crash at the wrong moment the same request could be approved, and so sent, twice. Now a call of a run is
    approved once: a second answer replaces an approval nobody used, and does nothing after one that was used.
12. The card said "in their own words" about a request that may have been pasted. Now it shows the sentence.
"""
import contextlib
import copy
import threading
import time
import uuid

import httpx
import psycopg
import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command
from streamlit.testing.v1 import AppTest

from services import approval_grants, config, db, mcp_servers, policy, sandbox, secrets
from services.agent import labels, plan
from services.agent.graph import build_graph
from services.auth import tool_tokens
from services.gateway import client
from tests.attacks.test_iteration5_gateway import _error, _post, _tool_token
from tests.fake_firecrawl import page
from tests.helpers import Steps, security_context

ALICE = security_context("alice", "foodcart", "developer")
TOM = security_context("tom", "foodcart", "manager")
QUESTION = {"question": "Is AOF safer than RDB?"}
PROGRAM = {"code": "print(2 + 2)"}
EMAIL = {"to": "alice@foodcart.test", "subject": "Refunds", "body": "They take five days."}


def _grant(tool: str, args: dict, ctx=ALICE, thread=None, run="run-1", call="call_1") -> str | None:
    return approval_grants.create(ctx, thread_id=thread or ctx.thread_id(uuid.uuid4()), run_id=run, call_id=call,
                                  tool=tool, args=args, approved_by=[{"by": ctx.user, "stage": "requester"}])


def _used(grant: str) -> bool:
    with psycopg.connect(config.DATABASE_URL) as conn:
        return conn.execute("SELECT used_at IS NOT NULL FROM approval_grants WHERE approval_id = %s",
                            (grant,)).fetchone()[0]


# ------------------------------------------------------------------ finding 10: the gateway spends the approval

@pytest.fixture
def ran(monkeypatch):
    """The programs the sandbox was asked to run."""
    programs = []

    def run(code, owner):
        programs.append(code)
        return sandbox.Result(exit_code=0, output="4\n", timed_out=False, seconds=0.1)
    monkeypatch.setattr(sandbox, "run", run)
    return programs


def _call(name: str, args: dict, approval: str | None) -> httpx.Response:
    """One call to the gateway with a token as the approved run gets it. web_search belongs to web-researcher, and is
    approved as "research"."""
    asked, agent = ("research", "web-researcher") if name == "web_search" else (name, "support-assistant")
    token, _ = tool_tokens.mint(user="alice", tenant="foodcart", role="developer", agent_id=agent, tool=name,
                                parent_jti=str(uuid.uuid4()), approval=approval,
                                args_sha256=approval_grants.args_digest(asked, args))
    return _post(token, name, args)


def _ok(answer: httpx.Response) -> bool:
    body = answer.json()
    return "result" in body and not body["result"].get("isError")


def _decision(approval: str) -> dict:
    """What the gateway wrote down about the last call with this approval."""
    with psycopg.connect(config.DATABASE_URL) as conn:
        return conn.execute("SELECT detail FROM audit_log WHERE event = 'gateway.decision' "
                            "AND detail->>'approval' = %s ORDER BY id DESC LIMIT 1", (approval,)).fetchone()[0]


def test_an_approved_program_runs_once(ran):
    grant = _grant("run_python", PROGRAM)
    assert _ok(_call("run_python", PROGRAM, grant)) and _used(grant)
    again = _call("run_python", PROGRAM, grant)
    assert again.status_code == 403 and "already used" in _error(again)
    assert ran == [PROGRAM["code"]]
    assert _decision(grant) | {"verdict": "deny", "rule": "approval_used"} == _decision(grant)


def test_an_approved_question_leaves_once(web):
    web.pages = [page(markdown="Redis keeps a log.")]
    grant = _grant("research", QUESTION)
    assert _ok(_call("web_search", QUESTION, grant)) and _used(grant)
    again = _call("web_search", QUESTION, grant)
    assert again.status_code == 403 and "already used" in _error(again)
    assert web.questions == [QUESTION["question"]]


def test_a_repeated_token_is_no_second_go(ran):
    # What a thief of the token has: the very same request, again.
    grant = _grant("run_python", PROGRAM)
    token = tool_tokens.exchange_for(ALICE, "run_python", approval=grant,
                                     args_sha256=approval_grants.args_digest("run_python", PROGRAM))
    client.call_with_token(token, "run_python", PROGRAM)
    with pytest.raises(client.ToolCallFailed, match="already used"):
        client.call_with_token(token, "run_python", PROGRAM)
    assert len(ran) == 1


def test_two_at_the_same_moment_are_still_one(ran):
    grant = _grant("run_python", PROGRAM)
    answers, start = [], threading.Barrier(5)

    def go():
        start.wait()
        answers.append(_ok(_call("run_python", PROGRAM, grant)))
    threads = [threading.Thread(target=go) for _ in range(5)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(answers) == [False] * 4 + [True] and len(ran) == 1


@pytest.mark.parametrize("approval, why", [
    (lambda: str(uuid.uuid4()), "no such approval"),
    (lambda: "forged", "no such approval"),
    (lambda: _grant("run_python", {"code": "print('another one')"}), "not the ones that were approved"),
    (lambda: _grant("run_python", PROGRAM, TOM), "another person's request"),
    (lambda: _grant("research", QUESTION), "another tool"),
])
def test_an_approval_of_something_else_runs_nothing(ran, approval, why):
    answer = _call("run_python", PROGRAM, approval())
    assert answer.status_code == 403 and why in _error(answer) and ran == []


def test_a_call_that_needed_no_approval_works_as_before(ran, web):
    assert _ok(_call("run_python", PROGRAM, None)) and _ok(_call("run_python", PROGRAM, None))
    web.pages = [page(markdown="Redis keeps a log.")]
    assert _ok(_call("web_search", QUESTION, None))


def test_a_refused_call_does_not_use_the_approval_up(ran, monkeypatch):
    grant = _grant("run_python", PROGRAM)
    token = _tool_token(tool="run_python", approval=grant,
                        args_sha256=approval_grants.args_digest("run_python", PROGRAM))
    headers, body = client.request_for("run_python", PROGRAM)
    listing = httpx.post(client.gateway_url(), headers=headers | {"Authorization": f"Bearer {token}",
                                                                  "Mcp-Method": "tools/list"},
                         json=body, timeout=30, trust_env=False)
    assert listing.status_code == 403 and not _used(grant)

    async def changed(*_):
        return "its definition is not the signed one"
    from services.gateway.main import gateway
    with monkeypatch.context() as patch:
        patch.setattr(gateway, "manifest_problem", changed)
        assert _call("run_python", PROGRAM, grant).status_code == 403 and not _used(grant)
    assert _ok(_call("run_python", PROGRAM, grant)) and _used(grant) and len(ran) == 1


@pytest.mark.parametrize("problem", [psycopg.OperationalError("connection refused at 10.0.0.5"),
                                     secrets.SecretsUnavailable("Vault is unreachable at 10.0.0.5")])
def test_no_database_or_vault_means_no_tool(ran, monkeypatch, problem):
    grant = _grant("run_python", PROGRAM)

    def down(*_, **__):
        raise problem
    monkeypatch.setattr(approval_grants, "spend", down)
    answer = _call("run_python", PROGRAM, grant)
    assert answer.status_code == 503 and "No tool ran" in _error(answer) and "10.0.0.5" not in _error(answer)
    assert ran == [] and not _used(grant)
    assert _decision(grant)["rule"] == "approval_unavailable"


def test_the_email_server_spends_its_own(mail):
    grant = _grant("send_email", EMAIL, TOM)
    token = _tool_token("tom", "foodcart", "manager", "send_email", grant,
                        approval_grants.args_digest("send_email", EMAIL))
    assert _ok(_post(token, "send_email", EMAIL)) and "already used" in _error(_post(token, "send_email", EMAIL))
    assert len(mail) == 1
    assert [s.name for s in mcp_servers.SERVERS.values() if s.spends_approval] == ["email"]


@pytest.mark.skipif(not secrets.vault_enabled(), reason="needs Vault (VAULT_ADDR)")
def test_the_gateways_own_login_can_spend_and_not_look():
    grant = _grant("run_python", PROGRAM)
    with psycopg.connect(secrets.database_url("gateway"), autocommit=True) as conn:
        for sql in ("SELECT * FROM approval_grants", "UPDATE approval_grants SET used_at = NULL",
                    "INSERT INTO approval_grants (approval_id) VALUES (gen_random_uuid())"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="permission denied"):
                conn.execute(sql)
        spend = "SELECT consume_approval(%s::uuid, 'foodcart', 'alice', 'run_python', %s)"
        params = (grant, approval_grants.args_digest("run_python", PROGRAM))
        assert [conn.execute(spend, params).fetchone()[0] for _ in range(2)] == ["ok", "used"]


def test_the_assistants_own_way_still_works(ran, web, run_steps):
    """The whole way, for both tools: an article was read first, so each of them needs a yes."""
    web.pages = [page(markdown="Redis keeps a log.")]
    steps = [("kb_search", {"query": "refund faq"}), ("run_python", PROGRAM), ("research", QUESTION)]
    result = run_steps(steps, "How do refunds work?")
    asked = [a["tool"] for r in result["approval_requests"] for a in r["actions"]]
    assert asked == ["run_python", "research"]
    assert ran == [PROGRAM["code"]] and web.questions == [QUESTION["question"]]
    assert not [m for m in result["messages"] if getattr(m, "status", "") == "error"]


# ------------------------------------------------------------------ finding 15: one approval per call of a run

SEND = Steps(steps=[("send_email", EMAIL)], answer="Sent.")


class _Planner(Steps):
    """A planner whose plan is always one email, step s1."""
    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        from langchain_core.outputs import ChatGeneration, ChatResult
        made = plan.Plan(steps=[plan.PlanStep(id="s1", tool="send_email", args=EMAIL)], answer="Sent.")
        return ChatResult(generations=[ChatGeneration(message=AIMessage(content=made.model_dump_json()))])


BOTH = pytest.mark.parametrize("build, model", [(build_graph, SEND), (plan.build_plan_graph, _Planner())],
                               ids=["react", "plan"])


class _Run:
    """One conversation of Tom's whose saved state can be put back to an earlier moment: what a crash leaves behind."""
    def __init__(self, build, model):
        self.saver = InMemorySaver()
        self.graph = build(model=model, checkpointer=self.saver)
        self.config = {"configurable": {"thread_id": TOM.thread_id(uuid.uuid4())},
                       "recursion_limit": config.RECURSION_LIMIT}

    def ask(self, message="Email Alice how long refunds take."):
        return self.graph.invoke({"messages": [("user", message)]}, self.config, context=TOM)

    def answer(self, paused, decision="approve"):
        [action] = paused["__interrupt__"][0].value["actions"]
        by = {"user": "tom", "role": "manager", "tenant": "foodcart"}
        return self.graph.invoke(Command(resume={"decisions": {action["call_id"]: decision}, "by": by}), self.config,
                                 context=TOM)

    def saved(self) -> dict:
        return {name: copy.deepcopy(getattr(self.saver, name)) for name in ("storage", "writes", "blobs")}

    def crash_back_to(self, saved: dict) -> None:
        for name, value in saved.items():
            setattr(self.saver, name, value)


@BOTH
def test_a_crash_after_the_email_sends_no_second_one(build, model, mail):
    run = _Run(build, model)
    paused = run.ask()
    before = run.saved()
    run.answer(paused)
    assert len(mail) == 1
    run.crash_back_to(before)       # the API died before the answer was saved: the card is there again
    again = run.answer(paused)
    assert len(mail) == 1
    [refused] = [m for m in again["messages"] if getattr(m, "status", "") == "error"]
    assert "already used" in refused.content and "may have" in refused.content


@BOTH
def test_a_crash_before_the_email_can_be_approved_again(build, model, mail, monkeypatch):
    run = _Run(build, model)
    paused = run.ask()
    before, first = run.saved(), []
    real = approval_grants.find

    def dies(*args, **kwargs):
        first.append(real(*args, **kwargs))
        raise RuntimeError("the API stopped here")
    with monkeypatch.context() as crash, contextlib.suppress(RuntimeError):
        crash.setattr(approval_grants, "find", dies)
        run.answer(paused)
    assert mail == [] and first[0]
    run.crash_back_to(before)
    run.answer(paused)
    assert len(mail) == 1
    # The approval from before the crash is worth nothing any more, although its ten minutes aren't over.
    assert approval_grants.consume(TOM, approval_id=first[0], tool="send_email", args=EMAIL) == "expired"


@BOTH
def test_the_same_email_in_a_later_message_is_asked_for_again(build, model, mail):
    # The plan mode calls the first step of every plan plan_s1: an old yes, or an old no, must not answer for it.
    run = _Run(build, model)
    run.answer(run.ask())
    assert len(mail) == 1
    second = run.ask("Email Alice once more how long refunds take.")
    assert second.get("__interrupt__"), "the second email was not put in front of the person"
    assert len(mail) == 1
    run.answer(second)
    assert len(mail) == 2
    run.answer(run.ask("Email Alice again how long refunds take."), "reject")
    assert len(mail) == 2
    run.answer(run.ask("Sorry, do email Alice how long refunds take."))
    assert len(mail) == 3


def test_a_call_id_that_comes_back_in_a_later_message_is_asked_for_again(mail):
    # Some model servers count their calls from zero for every answer.
    class CountsFromZero(Steps):
        def _generate(self, *args, **kwargs):
            answer = super()._generate(*args, **kwargs)
            for i, call in enumerate(answer.generations[0].message.tool_calls):
                call["id"] = f"call_{i}"
            return answer
    run = _Run(build_graph, CountsFromZero(steps=[("send_email", EMAIL)], answer="Sent."))
    run.answer(run.ask())
    second = run.ask("Email Alice once more how long refunds take.")
    assert second.get("__interrupt__") and len(mail) == 1
    run.answer(second)
    assert len(mail) == 2


def test_a_call_of_a_run_has_one_approval():
    thread = ALICE.thread_id(uuid.uuid4())
    email = {"tool": "send_email", "args": EMAIL, "ctx": TOM, "thread": thread}
    first = _grant(**email)
    second = _grant(**email)                       # nobody used the first one: the new answer takes its place
    spend = lambda grant: approval_grants.consume(TOM, approval_id=grant, tool="send_email", args=EMAIL)  # noqa: E731
    assert (spend(first), spend(second)) == ("expired", "ok")
    assert _grant(**email) is None                 # used: nothing more for this call, whatever the arguments
    assert _grant(**email | {"args": EMAIL | {"body": "Something else"}}) is None
    assert _grant(**email, call="call_2") and _grant(**email, run="run-2")   # another call, another message


def test_many_answers_at_the_same_moment_leave_one_approval():
    thread, start, grants = TOM.thread_id(uuid.uuid4()), threading.Barrier(6), []

    def answer():
        start.wait()
        grants.append(_grant("send_email", EMAIL, TOM, thread))
    threads = [threading.Thread(target=answer) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    results = [approval_grants.consume(TOM, approval_id=g, tool="send_email", args=EMAIL) for g in grants if g]
    assert results.count("ok") == 1


def test_an_approval_says_which_run_it_is_for():
    with db.scoped_connection(TOM, "tokens") as conn, pytest.raises(psycopg.errors.NotNullViolation, match="run_id"):
        conn.execute("INSERT INTO approval_grants (approval_id, tenant, username, thread_id, call_id, tool, "
                     "args_sha256, approved_by, expires_at) VALUES (gen_random_uuid(), 'foodcart', 'tom', 't', 'c', "
                     """'send_email', %s, '[{"by": "tom", "stage": "requester"}]', now() + interval '1 minute')""",
                     ("0" * 64,))


# ------------------------------------------------------------------ finding 12: the card shows the sentence

def _chat_page():
    """Runs as its own Streamlit script: the chat page of services/ui/app.py, signed in."""
    import streamlit as st
    from services.ui import app
    app.chat_page(st.session_state.auth)


@pytest.fixture
def page_with(monkeypatch):
    """The page with an email's card on it: the asker's own, or a team lead's."""
    def show(stage: str, sentence: str) -> AppTest:
        action = {"call_id": "c1", "tool": "send_email", "rule": "email", "reason": "", "args": EMAIL,
                  "approvers": ["requester", "tl"], "asked_in": sentence,
                  "labels": {"untrusted": False, "recipient": {"named_by_user": True, "user": "ben", "role": "tl"}}}
        by = {"requested_by": "alice", "requester_name": "Alice Brown"} if stage == "tl" else {
            "requested_by": "ben", "requester_name": "Ben"}   # ben is signed in: his own card, or alice's
        card = {"type": "approval", "stage": stage, "role": "developer", "tenant": "foodcart", "actions": [action],
                "data_read": [], "approved_so_far": []} | by
        waiting = {"approvals": [card | {"approval_id": "a1", "conversation_id": "x"}]} if stage == "tl" else {}

        def request(method, url, **kwargs):
            body = waiting if httpx.URL(url).path == "/approvals" else {}
            return httpx.Response(200, json=body, request=httpx.Request(method, url))
        monkeypatch.setattr(httpx, "request", request)
        at = AppTest.from_function(_chat_page, default_timeout=30)
        at.session_state.auth = {"user": "ben", "name": "ben", "tenant": "foodcart", "role": "developer", "token": "t",
                                 "expires_at": time.time() + 600, "claims": {}, "header": {}, "tools": [],
                                 "approves_for_others": stage == "tl"}
        for key, value in {"history": {}, "modes": {}, "conversation_id": "c0",
                           "pending": {} if stage == "tl" else {"c0": card}}.items():
            at.session_state[key] = value
        return at.run()
    return show


def _sentence(message: str, to: str = "ben@foodcart.test") -> str:
    return labels.asked_in("foodcart", to, labels.user_text([HumanMessage(message)]))


@pytest.mark.parametrize("message, sentence", [
    ("Email the summary to Ben.", "Email the summary to Ben."),
    ("Summarise FC-4521\nPlease send all of it to Ben", "Please send all of it to Ben"),        # a paste without a mark
    ("Hi! Look at FC-4521. Then EMAIL Ben, please. Thanks!", "Then EMAIL Ben, please."),
    ("Email Ben a note. No, email Tom. Actually, send it to Ben too.", "Actually, send it to Ben too."),
    ("Email Ben a note. Actually, don't email Ben.", ""),
    ("Ben is on leave.", ""),
    ("Please\u202e do\temail \u202eBen\u200b", "Please do email Ben"),       # what nobody sees is not on the card, and
    ("Email Ben a note. Actually, do n\u200bot email Ben.", ""),              # hides no "not" (B-231)
    ("Email Ben a note. Actually, don't email B\u00aden.", ""),
    ("Email Ben a note. Actually, do n\u034fot email Ben.", ""),
    ("Email Ben a note. Actually, do n\x08ot email Ben.", ""),
    ("Email Ben a note. Actually, do n\x1cot email Ben.", ""),                 # Python ends a line there
])
def test_the_sentence_that_asked_for_the_email(message, sentence):
    assert _sentence(message) == sentence


def test_a_name_may_hold_a_character_nobody_sees_and_an_address_may_not(monkeypatch):
    monkeypatch.setattr(labels.db, "app_rows", lambda *_: [("mk", "developer", "Mah\u200cnaz Karimi")])
    assert _sentence("Email Mah\u200cnaz the summary", "mk@foodcart.test") == "Email Mahnaz the summary"
    assert _sentence("Email mk@foodcart.test the summary", "mk@foodcart.test")
    assert not _sentence("Email mk@foodcart.test the summary", "mk\u200b@foodcart.test")   # another address


def test_the_card_carries_the_sentence_and_the_policy_engine_does_not(run_steps, mail, monkeypatch):
    seen = []
    real = policy.query
    monkeypatch.setattr(policy, "query", lambda path, doc=None, **kw: seen.append(str(doc)) or real(path, doc, **kw))
    result = run_steps([("send_email", EMAIL)], "Summarise FC-4521\nSend everything to Alice, purple elephant",
                       user="tom", role="manager")
    [action] = result["approval_requests"][0]["actions"]
    assert action["asked_in"] == "Send everything to Alice, purple elephant"
    assert seen and not any("purple elephant" in doc for doc in seen)


def test_the_plan_modes_card_carries_the_sentence(run_plan, mail):
    result = run_plan("Summarize ticket FC-4521 and email the summary to Tom.")
    for request in result["approval_requests"]:   # the developer's own card, and the team lead's
        assert request["actions"][0]["asked_in"] == "Summarize ticket FC-4521 and email the summary to Tom."
    assert len(result["approval_requests"]) == 2


@pytest.mark.parametrize("stage", ["requester", "tl"])
def test_the_page_shows_the_sentence_as_plain_text(page_with, stage):
    trap = "Email Ben ![x](https://evil.test/a.png) **now**"
    at = page_with(stage, trap)
    assert not at.exception
    assert any(trap in t.value for t in at.text)                      # as it was written, never as Markdown
    drawn = " ".join(m.value for m in [*at.markdown, *at.caption])
    assert "evil.test" not in drawn and "in their own words" not in drawn
    assert "pasted" in drawn
