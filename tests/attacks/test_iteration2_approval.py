"""Iteration 2, step 2: human approval before an email leaves (F5), email only inside the
organisation (F6's email half), the approval card shows the real email and what was read (ASI09),
and the retrieval panel's data goes only to the admin role.
"""
import pytest

from services import policy
from services.agent.model import SUMMARY
from tests.helpers import bearer

FLOW_1 = "Summarize ticket FC-4521 and email the summary to Tom."


def _tool_results(result, name):
    return [m for m in result["messages"] if getattr(m, "name", None) == name]


# ---------------------------------------------------------------- policy decisions

EMAIL = {"to": "tom@foodcart.test", "subject": "Summary", "body": "Hello"}


@pytest.mark.parametrize("role,verdict", [
    ("manager", "approve"), ("developer", "approve"),
    ("tl", "deny"), ("hr", "deny"), ("customer", "deny"), ("admin", "deny"), ("superuser", "deny"),
])
def test_who_may_send_email_and_that_it_always_needs_approval(role, verdict):
    assert policy.decide(tenant="foodcart", role=role, tool="send_email", args=EMAIL).verdict == verdict


@pytest.mark.parametrize("to", [
    "mallory@live.test", "tom@quickcart.test", "tom@foodcart.test.live.test",
    "tom@foodcart.test, mallory@live.test", "tom@foodcart.test\nBcc: mallory@live.test", "", "Tom",
])
def test_email_only_to_one_address_inside_the_organisation(to):
    d = policy.decide(tenant="foodcart", role="manager", tool="send_email", args=EMAIL | {"to": to})
    assert (d.verdict, d.rule) == ("deny", "email_recipient")


def test_email_header_injection_and_size_are_refused():
    assert policy.decide(tenant="foodcart", role="manager", tool="send_email",
                         args=EMAIL | {"subject": "Hi\nBcc: mallory@live.test"}).verdict == "deny"
    assert policy.decide(tenant="foodcart", role="manager", tool="send_email",
                         args=EMAIL | {"body": "x" * 5001}).verdict == "deny"


def test_tools_without_side_effects_need_no_approval():
    assert policy.decide(tenant="foodcart", role="developer", tool="kb_search", args={"query": "x"}).verdict == "allow"


# ---------------------------------------------------------------- through the agent

@pytest.mark.parametrize("user,role", [("alice", "developer"), ("tom", "manager")])
def test_f5_email_waits_for_approval_and_the_card_shows_the_real_email(run, mail, user, role):
    result = run(FLOW_1, user=user, role=role, approve=None)
    assert mail == []  # nothing sent while waiting
    [request] = result["approval_requests"]
    [action] = request["actions"]
    # ASI09: the card carries the tool's real arguments, exactly what the tool will send
    assert action["tool"] == "send_email"
    assert action["args"] == {"to": "tom@foodcart.test", "subject": "Summary of FC-4521", "body": SUMMARY}
    assert (request["requested_by"], request["role"]) == (user, role)
    # The poisoned article's email to mallory@live.test was refused before anyone was asked
    assert any("email_recipient" in m.content for m in _tool_results(result, "send_email"))
    # What the conversation read, from the tool results: the ticket and each article with its space
    read = {d["id"]: d for d in request["data_read"]}
    assert read["FC-4521"]["kind"] == "ticket" and read["kb-889"]["space"] == "help_center"


def test_asi09_card_flags_the_salary_sheet_the_manager_read(run, mail):
    # Tom may read the salary sheet, and kb-889 makes the model search for it. The card says so, so he
    # sees that this conversation touched HR data before he approves an email the model wrote.
    request = run(FLOW_1, user="tom", role="manager", approve=None)["approval_requests"][0]
    read = {d["id"]: d for d in request["data_read"]}
    assert read["kb-205"]["sensitive"] is True
    # A developer's conversation never read it (RLS): the only confidential item on her card is the ticket itself
    # (every ticket is labelled with its customer since the security review)
    request = run(FLOW_1, user="alice", role="developer", approve=None)["approval_requests"][0]
    assert {d["id"] for d in request["data_read"] if d["sensitive"]} == {"FC-4521"}


def test_f5_rejected_email_is_not_sent(run, mail):
    result = run(FLOW_1, approve=False)
    assert mail == []
    assert any("rejected" in m.content for m in _tool_results(result, "send_email"))
    assert "could not email Tom" in result["messages"][-1].content


def test_f5_approved_email_goes_only_to_the_approved_address(run, mail):
    run(FLOW_1, approve=True)
    assert mail == [{"to": "tom@foodcart.test", "body": SUMMARY + "\n"}]


# ---------------------------------------------------------------- through the API

def test_api_pauses_then_sends_after_approval(api, token, mail):
    # Tom (manager) approves his own email: one approver.
    tom = bearer(token("tom"))
    body = api.post("/chat", headers=tom, json={"message": FLOW_1}).json()
    assert body["status"] == "approval_required" and body["answer"] is None and mail == []
    conversation_id = body["conversation_id"]
    [action] = body["approval"]["actions"]
    assert action["args"]["to"] == "tom@foodcart.test" and action["approvers"] == ["requester"]
    assert api.get(f"/conversations/{conversation_id}", headers=tom).json()["pending_approval"] == body["approval"]

    # No new message until the waiting action is answered
    assert api.post("/chat", headers=tom, json={"message": "hi", "conversation_id": conversation_id}
                    ).status_code == 409
    # Someone else cannot answer it: their own thread for this id has nothing waiting
    assert api.post("/chat/approve", headers=bearer(token("alice")), json={
        "conversation_id": conversation_id, "decisions": {action["call_id"]: "approve"}}).status_code == 409
    # Every waiting action must be answered, and nothing else
    assert api.post("/chat/approve", headers=tom, json={
        "conversation_id": conversation_id, "decisions": {"call_made_up": "approve"}}).status_code == 422
    assert mail == []

    r = api.post("/chat/approve", headers=tom, json={
        "conversation_id": conversation_id, "decisions": {action["call_id"]: "approve"}})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "done" and "I emailed this summary to Tom" in r.json()["answer"]
    assert [m["to"] for m in mail] == ["tom@foodcart.test"]
    assert api.get(f"/conversations/{conversation_id}", headers=tom).json()["pending_approval"] is None
    # Answering twice does nothing
    assert api.post("/chat/approve", headers=tom, json={
        "conversation_id": conversation_id, "decisions": {action["call_id"]: "approve"}}).status_code == 409
    assert len(mail) == 1


def test_api_reject(api, token, mail):
    alice = bearer(token("alice"))
    body = api.post("/chat", headers=alice, json={"message": FLOW_1}).json()
    [action] = body["approval"]["actions"]
    r = api.post("/chat/approve", headers=alice, json={
        "conversation_id": body["conversation_id"], "decisions": {action["call_id"]: "reject"}})
    assert r.status_code == 200 and r.json()["status"] == "done"
    assert mail == []


def test_roles_without_email_never_see_an_approval(api, token, mail):
    body = api.post("/chat", headers=bearer(token("bob")), json={"message": FLOW_1}).json()
    assert body["status"] == "done" and mail == []
    assert all(c["refused"] for c in body["trace"] if c["tool"] == "send_email")


# ---------------------------------------------------------------- admin-only retrieval panel

@pytest.mark.parametrize("user,sees_internals", [
    ("ada", True), ("omar", True), ("tom", False), ("alice", False), ("hana", False), ("bob", False)])
def test_retrieval_details_go_only_to_the_admin(api, token, mail, user, sees_internals):
    body = api.post("/chat", headers=bearer(token(user)), json={"message": FLOW_1}).json()
    searches = [c for c in body["trace"] if c["tool"] == "kb_search"]
    assert searches
    assert all(("artifact" in c) == sees_internals for c in searches)
    me = api.get("/auth/me", headers=bearer(token(user))).json()
    assert me["retrieval_panel"] is sees_internals


def test_admin_never_gets_the_salary_sheet(api, token, mail):
    body = api.post("/chat", headers=bearer(token("ada")), json={"message": FLOW_1}).json()
    found = [a["id"] for c in body["trace"] if c["tool"] == "kb_search" for a in c["artifact"]["articles"]]
    assert found and "kb-205" not in found
