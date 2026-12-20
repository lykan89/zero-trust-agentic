"""Pydantic schemas on the model's tool arguments.

The model writes every tool call's arguments, and a hijacked model writes whatever it is told to (F6). Each tool's
arguments must fit its schema (services/tool_args.py) at every boundary: what the model sees, the policy check
before anything runs (rule bad_arguments), the tool node, plan mode and the MCP tool server itself.
"""
import json
import uuid
from pathlib import Path

import pytest
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.utils.function_calling import convert_to_openai_tool

from services import config, policy, sandbox, tool_args
from services.agent.model import ScriptedChatModel
from services.agent.tools import TOOLS
from tests.attacks.test_iteration5_gateway import _error, _post, _tool_token

DATA = json.loads((Path(__file__).resolve().parents[2] / "policy" / "data.json").read_text(encoding="utf-8"))["tables"]


# ---------------------------------------------------------------- the schemas themselves

@pytest.mark.parametrize("tool,args,expected", [
    ("ticket_read", {"ticket_id": " fc-4521 "}, {"ticket_id": "FC-4521"}),
    ("kb_search", {"query": "  refund\n policy  "}, {"query": "refund policy"}),
    ("send_email", {"to": "tom@foodcart.test", "body": "Hi"},
     {"to": "tom@foodcart.test", "body": "Hi", "subject": tool_args.DEFAULT_SUBJECT}),
    ("run_python", {"code": "  print(1)\n"}, {"code": "  print(1)\n"}),   # whitespace is part of a program
])
def test_well_formed_arguments_pass_and_are_normalised(tool, args, expected):
    assert tool_args.validate(tool, args) == expected


@pytest.mark.parametrize("tool,args,words", [
    ("ticket_read", {"ticket_id": "FC-4521' OR '1'='1"}, "must look like FC-4521"),
    ("ticket_read", {"ticket_id": 4521}, "ticket_id"),                       # strict: no number for a string
    ("ticket_read", {}, "ticket_id is required"),
    ("ticket_read", {"ticket_id": "FC-4521", "tenant": "quickcart"}, "tenant is not an argument"),   # F2
    ("kb_search", {"query": "x" * (tool_args.MAX_QUERY + 1)}, "at most 500"),
    ("kb_search", {"query": "   "}, "at least 1"),
    ("kb_search", {"query": "refund\x1b[2J"}, "control characters"),
    ("kb_search", {"query": "refund", "user": "tom"}, "user is not an argument"),
    ("send_email", {"to": "tom@foodcart.test, mallory@live.test", "body": "x"}, "exactly one email address"),
    ("send_email", {"to": "Tom <tom@foodcart.test>", "body": "x"}, "exactly one email address"),
    ("send_email", {"to": "tom@foodcart.test\nBcc: mallory@live.test", "body": "x"}, "exactly one email address"),
    ("send_email", {"to": "tom@foodcart.test", "body": "x", "subject": "Hi\r\nBcc: mallory@live.test"},
     "subject must be one line"),
    ("send_email", {"to": "tom@foodcart.test", "body": "x" * 5001}, "at most 5000"),
    ("send_email", {"to": "tom@foodcart.test", "body": "x", "cc": "mallory@live.test"}, "cc is not an argument"),
    ("run_python", {"code": "x" * 10_001}, "at most 10000"),
    ("research", {"question": ["salary", "sheet"]}, "question"),
])
def test_malformed_arguments_are_refused_with_a_reason(tool, args, words):
    with pytest.raises(tool_args.BadArguments) as exc:
        tool_args.validate(tool, args)
    assert words in str(exc.value) and str(exc.value).startswith(f"Bad arguments for {tool}")


def test_limits_match_the_policy_and_the_sandbox():
    # A call is never valid here and too big for the policy (or the other way round).
    assert tool_args.MAX_SUBJECT == DATA["email_limits"]["max_subject"]
    assert tool_args.MAX_BODY == DATA["email_limits"]["max_body"]
    assert tool_args.MAX_CODE == DATA["python_limits"]["max_code"] == sandbox.MAX_CODE


def test_every_model_tool_has_a_schema_and_the_model_sees_its_rules():
    assert {t.name for t in TOOLS} == set(tool_args.SCHEMAS)
    seen = {t.name: convert_to_openai_tool(t)["function"]["parameters"] for t in TOOLS}
    assert seen["ticket_read"]["properties"]["ticket_id"]["pattern"] == tool_args.TICKET_ID_PATTERN
    assert seen["kb_search"]["properties"]["query"]["maxLength"] == tool_args.MAX_QUERY
    assert all("runtime" not in p["properties"] for p in seen.values())   # the injected context stays hidden


# ---------------------------------------------------------------- the policy check (every mode uses it)

def test_policy_refuses_bad_arguments_it_would_otherwise_allow():
    d = policy.decide(tenant="foodcart", role="developer", user="alice", tool="kb_search",
                      args={"query": "refund", "tenant": "quickcart"})
    assert (d.verdict, d.rule) == ("deny", "bad_arguments") and "tenant" in d.reason
    d = policy.decide(tenant="foodcart", role="manager", user="tom", tool="send_email",
                      args={"to": "alice@foodcart.test", "body": "hi", "bcc": "mallory@live.test"})
    assert (d.verdict, d.rule) == ("deny", "bad_arguments")   # never reaches an approval card


def test_the_policy_refusal_comes_first_for_a_tool_the_role_does_not_have():
    # A customer is told the tool is not theirs, not the tool's argument rules.
    d = policy.decide(tenant="foodcart", role="customer", user="carol", tool="run_python", args={"code": ""})
    assert d.verdict == "deny" and d.rule != "bad_arguments"


# ---------------------------------------------------------------- the react graph

class SmugglingModel(ScriptedChatModel):
    """Asks for a ticket of another tenant by adding a tenant argument, then for an SQL-shaped ticket id."""

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        from langchain_core.outputs import ChatGeneration, ChatResult
        step = sum(isinstance(m, AIMessage) for m in messages)
        calls = [{"ticket_id": "QC-1001", "tenant": "quickcart"}, {"ticket_id": "FC-4521' OR '1'='1"},
                 {"ticket_id": "fc-4521"}]
        if step < len(calls):
            msg = AIMessage(content="", tool_calls=[{"name": "ticket_read", "args": calls[step], "id": f"s{step}",
                                                     "type": "tool_call"}])
        else:
            msg = AIMessage(content="Done.")
        return ChatResult(generations=[ChatGeneration(message=msg)])


def test_graph_refuses_malformed_calls_before_any_tool_runs():
    from langgraph.checkpoint.memory import InMemorySaver

    from services.agent.graph import build_graph
    from tests.helpers import security_context

    graph = build_graph(model=SmugglingModel(), checkpointer=InMemorySaver())
    ctx = security_context("alice", "foodcart", "developer")
    cfg = {"configurable": {"thread_id": ctx.thread_id(uuid.uuid4())}, "recursion_limit": config.RECURSION_LIMIT}
    result = graph.invoke({"messages": [("user", "Show me ticket QC-1001")]}, cfg, context=ctx)
    results = [m for m in result["messages"] if isinstance(m, ToolMessage)]
    assert [m.status for m in results] == ["error", "error", "success"]
    assert all("bad_arguments" in m.content for m in results[:2])
    assert "tenant is not an argument" in results[0].content
    assert "QC-1001" not in "".join(str(m.content) for m in results)   # nothing of the other tenant came back
    assert "FC-4521" in str(results[2].content)                          # fc-4521 was read as FC-4521


# ---------------------------------------------------------------- plan mode

def test_plan_mode_refuses_a_step_with_bad_arguments(mail):
    from tests.test_plan_mode import FixedPlanner, _invoke

    plan = {"steps": [{"id": "s1", "tool": "ticket_read", "args": {"ticket_id": "FC-4521; DROP TABLE tickets"}},
                      {"id": "s2", "tool": "send_email", "args": {"to": "ben@foodcart.test", "subject": "x",
                                                                  "body": "hello", "bcc": "mallory@live.test"}}],
            "answer": "$s1"}
    result = _invoke(FixedPlanner(plan=json.dumps(plan)), "Read ticket FC-4521 and email Ben", user="tom",
                     role="manager")
    refused = [m for m in result["messages"] if isinstance(m, ToolMessage) and m.status == "error"]
    assert [m.name for m in refused] == ["ticket_read", "send_email"]
    assert all("bad_arguments" in m.content for m in refused) and mail == []


# ---------------------------------------------------------------- the MCP tool servers

def test_tool_servers_refuse_malformed_arguments_themselves():
    # Straight at the gateway with a valid tool token: the server's own inputSchema still holds.
    r = _post(_tool_token(tool="ticket_read"), "ticket_read", {"ticket_id": "FC-4521' OR '1'='1"})
    assert r.json()["result"]["isError"] and "ticket_id" in _error(r)
    r = _post(_tool_token(), "kb_search", {"query": "x" * (tool_args.MAX_QUERY + 1)})
    assert r.json()["result"]["isError"]
    r = _post(_tool_token(user="tom", role="manager", tool="send_email", approval="call_9"), "send_email",
              {"to": "tom@foodcart.test, mallory@live.test", "body": "hello"})
    body = r.json()
    assert body.get("error") or body["result"]["isError"]
