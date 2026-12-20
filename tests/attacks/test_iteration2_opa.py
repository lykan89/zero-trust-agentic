"""Iteration 2, finished: the rules live in OPA (policy/zta.rego), and a developer's email needs a team lead
as second approver. The Rego rules have their own unit tests: docker compose run --rm opa test /policy -v
"""
import httpx
import pytest

from services import config, policy
from tests.helpers import bearer

FLOW_1 = "Summarize ticket FC-4521 and email the summary to Tom."
EMAIL = {"to": "tom@foodcart.test", "subject": "Summary", "body": "Hello"}


def test_decisions_come_from_opa():
    # The same question straight to OPA and through the app's client: one source of truth
    raw = httpx.post(f"{config.OPA_URL}/v1/data/zta/decision", trust_env=False, json={"input": {
        "tenant": "foodcart", "role": "developer", "tool": "send_email", "args": EMAIL}}).json()["result"]
    d = policy.decide(tenant="foodcart", role="developer", tool="send_email", args=EMAIL)
    assert (d.verdict, d.rule, list(d.approvers)) == (raw["verdict"], raw["rule"], raw["approvers"])
    assert raw["approvers"] == ["requester", "tl"]
    assert policy.tools_for("hr") == ["kb_search", "research"]


@pytest.fixture
def opa_down(monkeypatch):
    monkeypatch.setattr(policy, "_client", httpx.Client(base_url="http://127.0.0.1:9", timeout=0.5, trust_env=False))


def test_no_policy_engine_means_no_tools(opa_down, run, mail):
    # Fail closed: nothing falls back to rules in Python
    assert policy.tools_for("manager") == []
    d = policy.decide(tenant="foodcart", role="manager", tool="kb_search", args={"query": "x"})
    assert (d.verdict, d.rule) == ("deny", "policy_unavailable")
    assert not policy.may_approve(approver_user="ben", approver_role="tl", approver_tenant="foodcart",
                                  requested_by="alice", tenant="foodcart", stage="tl")
    result = run(FLOW_1)
    assert mail == [] and result["approval_requests"] == []
    assert all(m.status == "error" for m in result["messages"] if m.type == "tool")


def test_health_reports_the_policy_engine(api, opa_down):
    assert api.get("/health").json()["policy_engine"].startswith("unreachable")


# ---------------------------------------------------------------- second approver (graph)

def test_developer_email_needs_the_team_lead_too(run, mail):
    result = run(FLOW_1, second=None)  # alice approves, then the run waits for a team lead
    first, second = result["approval_requests"]
    assert (first["stage"], second["stage"]) == ("requester", "tl")
    assert second["requested_by"] == "alice" and second["actions"][0]["args"]["to"] == "tom@foodcart.test"
    assert second["approved_so_far"][0]["by"] == "alice"
    assert mail == []


def test_team_lead_rejects(run, mail):
    result = run(FLOW_1, second=False)
    assert mail == []
    assert "could not email Tom" in result["messages"][-1].content


def test_both_approve(run, mail):
    result = run(FLOW_1)
    assert [m["to"] for m in mail] == ["tom@foodcart.test"]
    assert [(e["stage"], e["by"]) for e in result["approval_log"]] == [("requester", "alice"), ("tl", "ben")]


def test_the_graph_checks_who_answered(mail):
    # Defence in depth: even if the API passed an answer from the wrong person, the graph asks OPA again.
    import uuid

    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.types import Command

    from services.agent.graph import build_graph
    from services.agent.model import ScriptedChatModel
    from tests.helpers import security_context

    graph = build_graph(model=ScriptedChatModel(), checkpointer=InMemorySaver())
    ctx = security_context("alice", "foodcart", "developer")
    cfg = {"configurable": {"thread_id": ctx.thread_id(uuid.uuid4())}, "recursion_limit": config.RECURSION_LIMIT}
    r = graph.invoke({"messages": [("user", FLOW_1)]}, cfg, context=ctx)
    ids = {a["call_id"]: "approve" for a in r["__interrupt__"][0].value["actions"]}
    r = graph.invoke(Command(resume={"decisions": ids, "by": {"user": "alice", "role": "developer",
                                                              "tenant": "foodcart"}}), cfg, context=ctx)
    assert r["__interrupt__"][0].value["stage"] == "tl"
    # alice answers the team lead's stage herself, claiming to be a team lead: refused
    r = graph.invoke(Command(resume={"decisions": ids, "by": {"user": "alice", "role": "tl", "tenant": "foodcart"}}),
                     cfg, context=ctx)
    assert mail == [] and "could not email Tom" in r["messages"][-1].content


# ---------------------------------------------------------------- second approver (API)

def test_api_team_lead_queue(api, token, mail):
    alice, ben = bearer(token("alice")), bearer(token("ben"))
    body = api.post("/chat", headers=alice, json={"message": FLOW_1}).json()
    conversation_id = body["conversation_id"]
    [action] = body["approval"]["actions"]
    r = api.post("/chat/approve", headers=alice, json={"conversation_id": conversation_id,
                                                       "decisions": {action["call_id"]: "approve"}}).json()
    assert r["status"] == "waiting_for_approver" and mail == []
    approval_id = r["approval"]["approval_id"]
    # alice cannot answer the second stage, by either route
    assert api.post("/chat/approve", headers=alice, json={"conversation_id": conversation_id,
                                                          "decisions": {action["call_id"]: "approve"}}).status_code == 409
    assert api.post(f"/approvals/{approval_id}", headers=alice,  # a developer may not call this route
                    json={"decisions": {action["call_id"]: "approve"}}).status_code == 403
    # only a team lead of FoodCart sees it: other roles may not call GET /approvals at all (route rule),
    # and QuickCart's team lead gets an empty queue (may_approve)
    for user in ("tom", "hana", "liam", "alice"):
        assert api.get("/approvals", headers=bearer(token(user))).status_code == 403, user
    assert approval_id not in [a["approval_id"] for a in api.get("/approvals", headers=bearer(token("raj"))
                                                                   ).json()["approvals"]]
    [waiting] = [a for a in api.get("/approvals", headers=ben).json()["approvals"] if a["approval_id"] == approval_id]
    assert waiting["requested_by"] == "alice" and waiting["actions"][0]["args"]["to"] == "tom@foodcart.test"
    assert api.get("/auth/me", headers=ben).json()["approves_for_others"] is True
    # raj (QuickCart's team lead) cannot answer it
    assert api.post(f"/approvals/{approval_id}", headers=bearer(token("raj")),
                    json={"decisions": {action["call_id"]: "approve"}}).status_code == 404

    r = api.post(f"/approvals/{approval_id}", headers=ben, json={"decisions": {action["call_id"]: "approve"}})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "done" and r.json()["sent"] == ["Email sent to tom@foodcart.test."]
    assert [m["to"] for m in mail] == ["tom@foodcart.test"]
    # once only
    assert api.post(f"/approvals/{approval_id}", headers=ben,
                    json={"decisions": {action["call_id"]: "approve"}}).status_code == 404
    convo = api.get(f"/conversations/{conversation_id}", headers=alice).json()
    assert convo["pending_approval"] is None and "I emailed this summary to Tom" in convo["messages"][-1]["content"]
    assert [(e["stage"], e["by"]) for e in convo["approval_log"]] == [("requester", "alice"), ("tl", "ben")]
