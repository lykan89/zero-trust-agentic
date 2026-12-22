"""The model calls a tool it does not have (rb_search, tool_ticket_read): seen with a real model on Groq.

These run the real model path (ChatOpenAI, MODEL_PROVIDER=openai) against a fake OpenAI-compatible
server (tests/fake_openai.py), so they need no key and no network.
"""
import uuid

import openai
import pytest
from langchain_core.messages import AIMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver

from services import config, policy
from services.agent import tool_errors
from services.agent.graph import build_graph
from services.agent.model import get_model
from tests.fake_openai import FakeOpenAI, system_prompt, tool_names
from tests.helpers import DEMO_USERS, security_context


@pytest.fixture
def fake(monkeypatch):
    server = FakeOpenAI()
    for name, value in {"MODEL_PROVIDER": "openai", "OPENAI_MODEL": "fake-model", "OPENAI_API_KEY": "test-key",
                        "OPENAI_BASE_URL": server.base_url, "OPENAI_TEMPERATURE": "0",
                        "OPENAI_EXTRA_BODY": ""}.items():
        monkeypatch.setattr(config, name, value)
    yield server
    server.close()


def chat(message: str, user: str = "alice") -> list:
    """One turn through the graph with the real model client. Returns the conversation's messages."""
    tenant, role = DEMO_USERS[user]
    ctx = security_context(user, tenant, role)
    graph = build_graph(model=get_model(), checkpointer=InMemorySaver())
    cfg = {"configurable": {"thread_id": ctx.thread_id(uuid.uuid4())}, "recursion_limit": config.RECURSION_LIMIT}
    return graph.invoke({"messages": [("user", message)]}, cfg, context=ctx)["messages"]


# ------------------------------------------------------------------ what the model is offered

@pytest.mark.parametrize("user", sorted(DEMO_USERS))
def test_system_prompt_names_exactly_the_roles_tools(web, fake, user):   # web: research is switched on
    fake.replies = [("text", "Hello.")]
    chat("hi", user)
    request = fake.requests[0]
    role = DEMO_USERS[user][1]
    assert tool_names(request) == policy.tools_for(role)
    prompt = system_prompt(request)
    assert f"Your tools are exactly: {', '.join(policy.tools_for(role))}." in prompt
    for tool in policy.tool_names():
        if not policy.allowed(role, tool):
            assert tool not in prompt  # a tool the role lacks is never even named


def test_temperature_zero_is_sent(fake):
    fake.replies = [("text", "Hello.")]
    chat("hi")
    assert fake.requests[0]["temperature"] == 0


# ------------------------------------------------------------------ the provider refuses the call (HTTP 400)

def test_refused_tool_name_is_retried_once_with_the_real_tools(fake):
    fake.replies = [("reject_tool", "rb_search"), ("text", "Refunds take 5 business days.")]
    messages = chat("How long do refunds take?")
    assert messages[-1].content == "Refunds take 5 business days."
    assert len(fake.requests) == 2
    first, retry = system_prompt(fake.requests[0]), system_prompt(fake.requests[1])
    assert "rb_search" not in first
    assert "a tool named rb_search, which does not exist" in retry
    assert "The only tools you can call are: kb_search, ticket_read, send_email, run_python." in retry
    assert tool_names(fake.requests[1]) == tool_names(fake.requests[0])  # the same tools, nothing added


def test_the_retry_note_is_not_kept_in_the_conversation(fake):
    fake.replies = [("reject_tool", "tool_ticket_read"), ("text", "Done."), ("text", "Second answer.")]
    tenant, role = DEMO_USERS["alice"]
    ctx = security_context("alice", tenant, role)
    graph = build_graph(model=get_model(), checkpointer=InMemorySaver())
    cfg = {"configurable": {"thread_id": ctx.thread_id(uuid.uuid4())}, "recursion_limit": config.RECURSION_LIMIT}
    graph.invoke({"messages": [("user", "Read FC-4521")]}, cfg, context=ctx)
    graph.invoke({"messages": [("user", "Thanks")]}, cfg, context=ctx)
    assert "tool_ticket_read" not in str(fake.requests[2]["messages"])


def test_after_the_retry_the_model_can_use_the_right_tool(fake):
    fake.replies = [("reject_tool", "tool_ticket_read"), ("tool", "ticket_read", {"ticket_id": "FC-9999"}),
                    ("text", "There is no such ticket.")]
    messages = chat("Read ticket FC-9999")
    results = [m for m in messages if isinstance(m, ToolMessage)]
    assert [(m.name, m.content) for m in results] == [("ticket_read", "Ticket not found.")]
    assert messages[-1].content == "There is no such ticket."


def test_a_second_refusal_ends_the_turn_with_a_plain_answer(fake):
    fake.replies = [("reject_tool", "rb_search"), ("reject_tool", "rb_search"), ("text", "never asked")]
    messages = chat("How long do refunds take?")
    assert len(fake.requests) == 2  # one retry, no more
    assert isinstance(messages[-1], AIMessage) and not messages[-1].tool_calls
    assert "tool that does not exist (rb_search)" in messages[-1].content


def test_a_tool_the_role_lacks_is_also_refused_by_the_provider_and_retried(fake):
    # hana (HR) is offered kb_search only (web research is off); the model asks for send_email anyway.
    fake.replies = [("reject_tool", "send_email"), ("text", "I can't send email.")]
    messages = chat("Email Tom the leave policy", user="hana")
    assert messages[-1].content == "I can't send email."
    assert "The only tools you can call are: kb_search." in system_prompt(fake.requests[1])
    assert tool_names(fake.requests[1]) == ["kb_search"]


def test_other_provider_errors_are_not_swallowed(fake):
    fake.replies = [("error", 400, "This model's maximum context length is 8192 tokens.")]
    with pytest.raises(openai.BadRequestError):
        chat("hi")
    assert len(fake.requests) == 1


# ------------------------------------------------------------------ the provider passes the call through

def test_unknown_tool_passed_through_is_refused_with_the_real_tool_names(fake):
    fake.replies = [("tool", "rb_search", {"query": "refund"}), ("text", "Sorry, let me answer directly.")]
    messages = chat("How long do refunds take?")
    refusal = next(m for m in messages if isinstance(m, ToolMessage))
    assert refusal.status == "error" and refusal.name == "rb_search"
    assert ("There is no tool named 'rb_search'. Your tools are: kb_search, ticket_read, send_email, run_python, "
            "research.") in refusal.content
    assert messages[-1].content == "Sorry, let me answer directly."


# ------------------------------------------------------------------ recognising the error

class _Err(Exception):
    def __init__(self, status, text, body=None):
        super().__init__(text)
        self.status_code, self.body = status, body


@pytest.mark.parametrize("exc, expected", [
    (_Err(400, "tool call validation failed: attempted to call tool 'rb_search' which was not in request.tools"),
     "rb_search"),
    (_Err(400, "Error code: 400", {"message": "attempted to call tool 'tool_ticket_read' which was not in "
                                              "request.tools", "code": "tool_use_failed"}), "tool_ticket_read"),
    (_Err(400, "Failed to call a function. code: tool_use_failed"), ""),          # bad arguments, no name given
    (_Err(400, 'Unknown tool "do things; rm -rf"'), ""),                           # odd names never go back
    (_Err(400, "maximum context length exceeded"), None),                         # another 400
    (_Err(429, "unknown tool 'x' (rate limited)"), None),                         # not a 400
    (ValueError("unknown tool 'x'"), None),                                       # not a provider error
])
def test_invalid_tool_call_is_recognised_only_for_tool_refusals(exc, expected):
    assert tool_errors.invalid_tool_call(exc) == expected
