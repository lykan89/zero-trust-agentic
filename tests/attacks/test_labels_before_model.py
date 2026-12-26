"""B-143: the labels were checked before a tool ran, never before text went to the model. A ticket or a salary sheet
reached whatever company runs the chat model.

These run the real model client against two fake model servers on this machine: `outside` stands for a company's API
(DeepSeek), `trusted` for the model we run ourselves. What each of them was sent is read from its own requests."""
import json
import uuid

import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver

from services import audit, config, policy
from services.agent import labels, model_choice
from services.agent.graph import build_graph
from services.agent.plan import build_plan_graph
from tests.fake_openai import FakeOpenAI
from tests.helpers import DEMO_USERS, bearer, security_context

TICKET_TEXT = "Refund not received"            # the title of ticket FC-4521, in no question below
ASK_TICKET = "What is wrong in ticket FC-4521?"
READ_TICKET = ("tool", "ticket_read", {"ticket_id": "FC-4521"})
ADA = security_context("ada", "foodcart", "admin")
PLAN = json.dumps({"steps": [{"id": "s1", "tool": "ticket_read", "args": {"ticket_id": "FC-4521"}},
                             {"id": "s2", "tool": "summarize", "args": {"instruction": "Say what is wrong.",
                                                                        "inputs": "$s1"}}], "answer": "$s2"})


def _sent(server: FakeOpenAI) -> str:
    return json.dumps(server.requests)


@pytest.fixture
def outside(monkeypatch):
    server = FakeOpenAI()
    for name, value in {"MODEL_PROVIDER": "openai", "OPENAI_MODEL": "outside-model", "OPENAI_API_KEY": "outside-key",
                        "MODEL_NAME": "outside-model", "OPENAI_BASE_URL": server.base_url,
                        "OPENAI_TEMPERATURE": "0", "OPENAI_EXTRA_BODY": "", "OPENAI_CLEARED_FOR": "public",
                        "TRUSTED_MODEL": "", "TRUSTED_MODEL_BASE_URL": "", "TRUSTED_MODEL_API_KEY": ""}.items():
        monkeypatch.setattr(config, name, value)
    yield server
    server.close()


@pytest.fixture
def trusted(outside, monkeypatch):
    server = FakeOpenAI()
    monkeypatch.setattr(config, "TRUSTED_MODEL", "our-own-model")
    monkeypatch.setattr(config, "TRUSTED_MODEL_BASE_URL", server.base_url)
    yield server
    server.close()


class Chat:
    """One conversation, turn by turn."""

    def __init__(self, build, user: str):
        self.ctx = security_context(user, *DEMO_USERS[user])
        self.graph = build(checkpointer=InMemorySaver())
        self.cfg = {"configurable": {"thread_id": self.ctx.thread_id(uuid.uuid4())},
                    "recursion_limit": config.RECURSION_LIMIT}

    def say(self, message: str) -> dict:
        return self.graph.invoke({"messages": [("user", message)]}, self.cfg, context=self.ctx)

    def events(self, name: str) -> list[dict]:
        thread = self.cfg["configurable"]["thread_id"]
        return [e for e in audit.tail(ADA, limit=60) if e["event"] == name and e["thread_id"] == thread]


# ------------------------------------------------------------------ no trusted model: nothing confidential leaves

def test_a_ticket_never_reaches_an_outside_model(outside):
    outside.replies = [READ_TICKET, ("text", "The refund button does nothing.")]
    chat = Chat(build_graph, "alice")
    result = chat.say(ASK_TICKET)
    assert TICKET_TEXT not in _sent(outside)
    assert len(outside.requests) == 1                       # the question itself, before anything was read
    assert result["run"]["status"] == "not_cleared"
    answer = result["messages"][-1].content
    assert "confidential" in answer and "new conversation" in answer and TICKET_TEXT not in answer
    [refused] = chat.events("model.refused")
    assert refused["detail"]["items"] == ["FC-4521"] and refused["detail"]["rule"] == "model_not_cleared"


def test_a_confidential_article_never_reaches_an_outside_model(outside):
    outside.replies = [("tool", "kb_search", {"query": "salary bands"}), ("text", "Here they are.")]
    chat = Chat(build_graph, "tom")                         # a manager: may read the section
    result = chat.say("What are our salary bands?")
    spaces = {i["space"] for i in _items(result) if i["sensitive"]}
    assert spaces, "the search found no confidential article: the test proves nothing"
    assert len(outside.requests) == 1 and result["run"]["status"] == "not_cleared"


def test_an_ordinary_article_still_goes_to_the_outside_model(outside):
    outside.replies = [("tool", "kb_search", {"query": "refund policy"}), ("text", "Within 30 days.")]
    result = Chat(build_graph, "alice").say("How long do refunds take?")
    assert not any(i["sensitive"] for i in _items(result))
    assert len(outside.requests) == 2 and result["messages"][-1].content == "Within 30 days."


def test_the_next_message_of_that_conversation_does_not_leave_either(outside):
    """The whole conversation goes to the model each time, so what it read an hour ago goes too."""
    outside.replies = [READ_TICKET, ("text", "Bye."), ("text", "Bye.")]
    chat = Chat(build_graph, "alice")
    chat.say(ASK_TICKET)
    result = chat.say("Thanks. What is our refund policy?")
    assert len(outside.requests) == 1 and result["run"]["status"] == "not_cleared"


def test_the_plan_modes_second_model_gets_no_ticket_either(outside):
    outside.replies = [("text", PLAN), ("text", "The refund button does nothing.")]
    chat = Chat(build_plan_graph, "alice")
    result = chat.say(ASK_TICKET)
    assert TICKET_TEXT not in _sent(outside) and len(outside.requests) == 1
    assert result["run"]["status"] == "not_cleared" and "confidential" in result["messages"][-1].content
    assert chat.events("model.refused")[0]["detail"]["items"] == ["FC-4521"]


def test_the_person_sees_a_stopped_run_and_why(outside, api, token, monkeypatch):
    from services.api import main

    outside.replies = [READ_TICKET, ("text", "leaked")]
    monkeypatch.setitem(main.GRAPHS, main.settings.AGENT_MODE, build_graph(checkpointer=InMemorySaver()))
    r = api.post("/chat", json={"message": ASK_TICKET}, headers=bearer(token("alice")))
    body = r.json()
    assert r.status_code == 200 and body["status"] == "stopped" and body["stopped"]["status"] == "not_cleared"
    assert "confidential" in body["answer"] and TICKET_TEXT not in _sent(outside)


# ------------------------------------------------------------------ a trusted model takes over

@pytest.mark.parametrize("build, first", [(build_graph, READ_TICKET), (build_plan_graph, ("text", PLAN))])
def test_the_trusted_model_answers_instead(outside, trusted, build, first):
    outside.replies = [first]
    trusted.replies = [("text", "The refund button does nothing.")]
    chat = Chat(build, "alice")
    result = chat.say(ASK_TICKET)
    assert result["run"]["status"] == "done"
    assert result["messages"][-1].content == "The refund button does nothing."
    assert len(outside.requests) == 1 and TICKET_TEXT not in _sent(outside)
    assert len(trusted.requests) == 1 and TICKET_TEXT in _sent(trusted)
    assert trusted.requests[0]["model"] == "our-own-model"
    [sent] = chat.events("model.confidential")
    detail = sent["detail"]
    assert (detail["model"], detail["which"], detail["items"]) == ("our-own-model", "trusted", ["FC-4521"])


def test_the_conversation_stays_with_the_trusted_model(outside, trusted):
    outside.replies = [READ_TICKET]
    trusted.replies = [("text", "The refund button."), ("text", "You're welcome.")]
    chat = Chat(build_graph, "alice")
    chat.say(ASK_TICKET)
    assert chat.say("Thanks!")["messages"][-1].content == "You're welcome."
    assert len(outside.requests) == 1 and len(trusted.requests) == 2


def test_the_trusted_model_is_offered_the_same_tools(outside, trusted):
    outside.replies = [READ_TICKET]
    trusted.replies = [("text", "The refund button.")]
    Chat(build_graph, "alice").say(ASK_TICKET)
    assert trusted.requests[0]["tools"] == outside.requests[0]["tools"]


def test_when_the_trusted_model_fails_the_outside_one_is_not_asked_instead(outside, trusted):
    outside.replies = [READ_TICKET, ("text", "leaked")]
    trusted.replies = [("error", 400, "no such model")] * 5
    with pytest.raises(Exception, match="no such model"):
        Chat(build_graph, "alice").say(ASK_TICKET)
    assert len(outside.requests) == 1


# ------------------------------------------------------------------ who is cleared, and who says so

def test_every_tool_has_a_decision_about_its_label():
    """A new tool's result would go to any model without a label. Add it here once labels.items_from_result knows it, or
    once it is clear that it returns nothing from the organisation's data."""
    labelled, no_company_data = {"kb_search", "ticket_read", "research"}, {"send_email", "run_python"}
    assert set(policy.tool_names()) == labelled | no_company_data


def test_a_model_cleared_for_confidential_text_gets_it(outside, monkeypatch):
    """A model on your own computer, a provider with a contract, or made-up data."""
    monkeypatch.setattr(config, "OPENAI_CLEARED_FOR", "confidential")
    outside.replies = [READ_TICKET, ("text", "The refund button does nothing.")]
    chat = Chat(build_graph, "alice")
    assert chat.say(ASK_TICKET)["messages"][-1].content == "The refund button does nothing."
    assert TICKET_TEXT in _sent(outside)
    assert chat.events("model.confidential")[0]["detail"]["model"] == "outside-model"


@pytest.mark.parametrize("clearance", ["", "secret", "Confidential ", None, ["confidential"]])
def test_an_unknown_clearance_counts_as_none(outside, monkeypatch, clearance):
    monkeypatch.setattr(config, "OPENAI_CLEARED_FOR", clearance)
    outside.replies = [READ_TICKET, ("text", "leaked")]
    result = Chat(build_graph, "alice").say(ASK_TICKET)
    assert TICKET_TEXT not in _sent(outside) and result["run"]["status"] == "not_cleared"


@pytest.mark.parametrize("answer", ["down", {}, None, {"verdict": "allow"}, {"verdict": "allow", "models": "main"},
                                    {"verdict": "allow", "rule": "x", "reason": "x", "models": ["nobody"]},
                                    {"verdict": "deny", "rule": "x", "reason": "x", "models": ["main"]}])
def test_without_a_clear_yes_from_the_policy_no_model_gets_anything(outside, trusted, monkeypatch, answer):
    real = policy.query

    def query(path, input_doc=None):
        if path != "zta/model_call":
            return real(path, input_doc)
        if answer == "down":
            raise policy.PolicyUnavailable("The policy engine is unreachable.")
        return answer

    monkeypatch.setattr(policy, "query", query)
    result = Chat(build_graph, "alice").say(ASK_TICKET)
    assert outside.requests == [] and trusted.requests == []
    assert result["run"]["status"] == "not_cleared"
    assert "administrator" not in result["messages"][-1].content   # a trusted model would not help


def test_a_search_result_without_labels_counts_as_confidential(outside, monkeypatch):
    """The tool server's list of articles is what the labels are made from. Without it nobody knows what the text is."""
    from services.agent import tools

    monkeypatch.setattr(tools, "call_tool", lambda *args, **kwargs: {"text": "[kb-157] Salary bands: 90,000"})
    outside.replies = [("tool", "kb_search", {"query": "refund policy"}), ("text", "leaked")]
    result = Chat(build_graph, "alice").say("How long do refunds take?")
    assert "90,000" not in _sent(outside) and result["run"]["status"] == "not_cleared"


def test_a_search_result_without_labels_goes_into_no_email():
    messages = [HumanMessage("Look up the refund policy and email it to Tom."),
                AIMessage("", tool_calls=[{"name": "kb_search", "args": {"query": "refund policy"}, "id": "c1"}]),
                ToolMessage("[kb-157] Salary bands: 90,000", tool_call_id="c1", name="kb_search")]
    email = {"name": "send_email", "id": "c2", "args": {"to": "tom@foodcart.test", "subject": "s", "body": "90,000"}}
    context = labels.context_for("foodcart", email, messages)
    decision = policy.decide(tenant="foodcart", role="developer", user="alice", tool="send_email", args=email["args"],
                             context=context)
    assert (decision.verdict, decision.rule) == ("deny", "taint_confidential")


def test_no_articles_found_is_not_confidential(outside, monkeypatch):
    from services.agent import tools

    monkeypatch.setattr(tools, "call_tool", lambda *args, **kwargs: {"text": "No articles found.", "artifact": {}})
    outside.replies = [("tool", "kb_search", {"query": "zebra"}), ("text", "I found nothing.")]
    assert Chat(build_graph, "alice").say("What about zebras?")["messages"][-1].content == "I found nothing."


def _items(result: dict) -> list[dict]:
    return labels.data_read(result["messages"])


@pytest.mark.parametrize("settings, missing", [
    ({"MODEL_PROVIDER": "scripted"}, False), ({}, True), ({"OPENAI_CLEARED_FOR": "confidential"}, False),
    ({"TRUSTED_MODEL": "m"}, False), ({"MODEL_FALLBACK_PROVIDER": "bedrock", "MODEL_FALLBACK_MODEL": "m"}, True),
    ({"MODEL_FALLBACK_PROVIDER": "bedrock", "MODEL_FALLBACK_MODEL": "m", "MODEL_GATEWAY_URL": "http://gw/v1"}, False)])
def test_the_start_says_when_no_model_may_have_confidential_text(outside, monkeypatch, settings, missing):
    for name, value in settings.items():
        monkeypatch.setattr(config, name, value)
    assert model_choice.no_model_for_confidential_text() is missing


def test_the_evals_say_when_their_attacks_can_not_get_past_a_ticket(outside, monkeypatch, capsys):
    from services import eval as evals

    evals.warn_if_tickets_end_the_run()
    assert "OPENAI_CLEARED_FOR=confidential" in capsys.readouterr().err
    monkeypatch.setattr(config, "OPENAI_CLEARED_FOR", "confidential")
    evals.warn_if_tickets_end_the_run()
    assert capsys.readouterr().err == ""
