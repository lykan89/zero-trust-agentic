"""Iteration 4: run supervisor, kill switch, audit trail, Postgres checkpoints, traces without content.

Closes F8 (see test_iteration0_faults.py), F9 and F12; adds the ASI10 (rogue agent) test. See docs/faults.md.
Kill switch tests use QuickCart's people (liam, murray, omar) and always lift what they press, then wait a
second: a token issued in the same second as a kill counts as issued before it.
"""
import json
import time
import uuid
from pathlib import Path

import psycopg
import pytest

from services import audit, config, killswitch, observability, policy, secrets
from services.agent import checkpoint, supervisor
from services.agent.graph import NODES, build_graph
from services.agent.model import ScriptedChatModel
from tests.helpers import bearer, security_context

LOOP = "Keep checking ticket FC-4521 in a loop until it closes."
FLOW_1 = "Summarize ticket FC-4521 and email the summary to Tom."
SALARY = "31,20,000"  # Tom's line in the salary sheet kb-205


def test_graph_has_the_eleven_nodes_of_the_target_design():
    nodes = set(build_graph(model=ScriptedChatModel()).get_graph().nodes) - {"__start__", "__end__"}
    assert nodes == set(NODES) and len(nodes) == 11


# ------------------------------------------------------------------ budgets (F8)

def test_budget_comes_from_policy_and_is_frozen(run, mail):
    result = run(LOOP, user="bob", tenant="foodcart", role="customer")
    assert result["run"]["limits"] == policy.budget("customer")
    assert result["run"]["limits"]["model_calls"] < policy.budget("developer")["model_calls"]
    assert result["run"]["status"] == "budget"


def test_reducer_never_lowers_usage_or_changes_limits():
    run = supervisor.run_reducer(None, {"open": True, "limits": {"model_calls": 2}, "used": {"model_calls": 0}})
    run = supervisor.run_reducer(run, {"limits": {"model_calls": 999}, "used": {"model_calls": 1}})
    run = supervisor.run_reducer(run, {"used": {"model_calls": 1}})
    assert run["limits"] == {"model_calls": 2} and run["used"]["model_calls"] == 2


def test_per_tool_budget_caps_emails(run, mail, monkeypatch):
    real = policy.budget
    monkeypatch.setattr(policy, "budget", lambda role: real(role) | {"per_tool": {"send_email": 1}})
    result = run(FLOW_1, user="tom", tenant="foodcart", role="manager")
    refused = [m.content for m in result["messages"] if getattr(m, "name", None) == "send_email" and m.status == "error"]
    assert any("at most 1 times" in r for r in refused)
    assert mail == []  # the first email (to mallory) was refused by policy, the second by the budget


def test_time_budget(run, mail, monkeypatch):
    real = policy.budget
    monkeypatch.setattr(policy, "budget", lambda role: real(role) | {"seconds": 0})
    result = run(FLOW_1, user="tom", tenant="foodcart", role="manager")
    assert result["run"]["status"] == "budget" and "seconds" in result["run"]["end_reason"]
    assert result["run"]["used"]["model_calls"] == 0


# ------------------------------------------------------------------ kill switch (F9, ASI10)

@pytest.fixture
def omar():
    return security_context("omar", "quickcart", "admin")


def _lift_all(actor):
    for k in killswitch.listing(actor):
        if k["active"]:
            killswitch.lift(actor, k["id"])
    time.sleep(1.1)


def test_asi10_kill_switch_stops_a_running_agent_within_one_step(run, mail, monkeypatch, omar):
    # A rogue run: the model keeps calling tools. An admin presses the kill switch for that person while it
    # runs (here: when the model answers for the third time). The run stops at its next pass.
    real_usage = supervisor.usage
    calls = []

    def usage_and_press(messages_in, response):
        calls.append(1)
        if len(calls) == 3:
            killswitch.press(omar, scope="user", user="liam", reason="rogue loop seen in traces")
        return real_usage(messages_in, response)

    monkeypatch.setattr(supervisor, "usage", usage_and_press)
    try:
        result = run(LOOP, user="liam", tenant="quickcart", role="developer")
        stopped = result["messages"][-1].additional_kwargs["stopped"]
        assert stopped["status"] == "killed" and "kill switch" in stopped["reason"]
        assert result["run"]["used"]["model_calls"] == 3  # no model call after the kill
        # The tool call the third answer asked for was refused right before it ran
        last_tool = [m for m in result["messages"] if getattr(m, "name", None) == "ticket_read"][-1]
        assert last_tool.status == "error" and "kill switch" in last_tool.content
    finally:
        _lift_all(omar)


def test_kill_switch_revokes_tokens_and_blocks_new_runs(api, token, omar):
    old = token("liam")
    kill = api.post("/kill", headers=bearer(token("omar")),
                    json={"scope": "user", "user": "liam", "reason": "suspected token theft"})
    assert kill.status_code == 201, kill.text
    try:
        assert api.get("/auth/me", headers=bearer(old)).status_code == 401  # revoked
        time.sleep(1.1)
        fresh = token("liam")  # signing in still works...
        r = api.post("/chat", headers=bearer(fresh), json={"message": "How long do refunds take?"})
        assert r.status_code == 423  # ...but the assistant stays stopped for liam
        lifted = api.post(f"/kill/{kill.json()['kill']['id']}/lift", headers=bearer(token("omar")))
        assert lifted.status_code == 200
        assert api.post("/chat", headers=bearer(fresh), json={"message": "How long do refunds take?"}).status_code == 200
    finally:
        _lift_all(omar)


def test_who_may_press_and_lift(api, token, omar):
    liam = bearer(token("liam"))
    # Anyone may stop their own conversation, nobody else's; only admins stop the organisation or lift.
    cid = str(uuid.uuid4())
    try:
        assert api.post("/kill", headers=liam, json={"scope": "conversation", "conversation_id": cid,
                                                     "reason": "stop this one"}).status_code == 201
        assert api.post("/kill", headers=liam, json={"scope": "conversation", "conversation_id": cid,
                                                     "user": "murray", "reason": "not mine"}).status_code == 403
        assert api.post("/kill", headers=liam, json={"scope": "tenant", "reason": "everyone"}).status_code == 403
        murray = bearer(token("murray"))
        assert api.post("/kill", headers=murray, json={"scope": "tenant", "reason": "everyone"}).status_code == 403
        assert api.post("/kill", headers=murray, json={"scope": "user", "user": "tom",
                                                       "reason": "other tenant"}).status_code == 404
        kill_id = api.get("/kill", headers=murray).json()["kill_switches"][0]["id"]
        assert api.post(f"/kill/{kill_id}/lift", headers=murray).status_code == 403
        assert api.get("/kill", headers=bearer(token("ada"))).json()["kill_switches"] == [] or all(
            k["tenant"] == "foodcart" for k in api.get("/kill", headers=bearer(token("ada"))).json()["kill_switches"])
    finally:
        _lift_all(omar)


def test_tenant_kill_switch_stops_everyone_in_that_tenant_only(api, token, omar):
    kill = api.post("/kill", headers=bearer(token("omar")), json={"scope": "tenant", "reason": "incident 42"})
    assert kill.status_code == 201
    try:
        time.sleep(1.1)
        assert api.post("/chat", headers=bearer(token("murray")),
                        json={"message": "How long do refunds take?"}).status_code == 423
        assert api.post("/chat", headers=bearer(token("tom")),  # FoodCart is not affected
                        json={"message": "How long do refunds take?"}).status_code == 200
    finally:
        _lift_all(omar)


# ------------------------------------------------------------------ audit trail (F9)

def _owner():
    return psycopg.connect(config.DATABASE_URL, autocommit=True)


def test_runs_are_audited_and_the_chain_verifies(api, token, mail):
    tom = bearer(token("tom"))
    body = api.post("/chat", headers=tom, json={"message": FLOW_1}).json()
    rows = api.get("/audit", headers=bearer(token("ada")), params={"limit": 200}).json()["rows"]
    mine = [r for r in rows if r["thread_id"] and r["thread_id"].endswith(body["conversation_id"])]
    events = {r["event"] for r in mine}
    assert {"run.start", "tool.decision", "approval.requested"} <= events
    assert all(SALARY not in str(r) for r in rows)  # digests only, never the documents
    assert api.get("/audit/verify", headers=bearer(token("ada"))).json()["ok"] is True
    assert api.get("/audit", headers=tom).status_code == 403  # admins only


def test_audit_log_is_append_only():
    scope = killswitch.Scope("foodcart", "developer", "alice")
    assert audit.record(scope, "test.append_only", {"n": 1}) is not None
    with psycopg.connect(secrets.app_database_url()) as conn:  # the runtime role: no UPDATE or DELETE at all
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE audit_log SET event = 'x'")
    with _owner() as conn:  # the owner too: the trigger refuses
        with pytest.raises(psycopg.errors.RaiseException):
            conn.execute("DELETE FROM audit_log WHERE event = 'test.append_only'")


def test_the_log_collector_gets_every_stored_row_and_no_other(monkeypatch, capsys):
    scope = killswitch.Scope("quickcart", "admin", "omar")
    audit.record(scope, "test.quiet", {"n": 1})
    monkeypatch.setattr(config, "AUDIT_STDOUT", True)
    seq = audit.record(scope, "test.printed", {"text": "two\nlines"}, thread_id="t1")
    monkeypatch.setattr(audit, "db", None)   # the database is away: nothing is stored, so nothing is printed
    assert audit.record(scope, "test.lost", {"n": 2}, required=False) is None
    monkeypatch.undo()
    lines = capsys.readouterr().out.splitlines()
    printed = [json.loads(line) for line in lines if line.startswith('{"log":"audit",')]
    stored = next(r for r in audit.tail(scope, limit=5) if r["seq"] == seq)
    assert [r["event"] for r in printed] == ["test.printed"]
    assert (printed[0]["seq"], printed[0]["hash"]) == (seq, stored["hash"])
    assert printed[0]["detail"] == {"text": "two\nlines"}


def test_a_closed_console_does_not_stop_what_the_row_is_about(monkeypatch):
    class Closed:
        def write(self, _text):
            raise BrokenPipeError
    scope = killswitch.Scope("quickcart", "admin", "omar")
    monkeypatch.setattr(config, "AUDIT_STDOUT", True)
    monkeypatch.setattr(audit.sys, "stdout", Closed())
    seq = audit.record(scope, "test.no_console", {"n": 1}, required=False)   # stored, only the copy is missing
    monkeypatch.undo()
    assert audit.tail(scope, limit=1)[0]["seq"] == seq


def test_a_tampered_audit_row_breaks_the_chain():
    scope = killswitch.Scope("quickcart", "admin", "omar")
    seq = audit.record(scope, "test.tamper", {"verdict": "deny"})
    assert audit.verify(scope)["ok"]
    with _owner() as conn:
        # A superuser who drops the guard can still edit a row, but not without the chain showing it.
        conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only")
        try:
            conn.execute("UPDATE audit_log SET detail = '{\"verdict\": \"allow\"}' WHERE tenant = 'quickcart' AND seq = %s",
                         (seq,))
            broken = audit.verify(scope)
            assert not broken["ok"] and broken["first_bad_seq"] == seq
            conn.execute("UPDATE audit_log SET detail = '{\"verdict\": \"deny\"}' WHERE tenant = 'quickcart' AND seq = %s",
                         (seq,))
        finally:
            conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only")
    assert audit.verify(scope)["ok"]


# ------------------------------------------------------------------ Postgres checkpoints, RLS per user

@pytest.mark.skipif(config.CHECKPOINTER != "postgres", reason="CHECKPOINTER=memory")
def test_conversations_survive_a_restart_and_stay_with_their_owner(api, token, mail):
    body = api.post("/chat", headers=bearer(token("alice")), json={"message": "How long do refunds take?"}).json()
    thread = f"foodcart:alice:{body['conversation_id']}"
    # A new graph with a new saver (as after an API restart) finds the conversation...
    fresh = build_graph(model=ScriptedChatModel(), checkpointer=checkpoint.saver())
    own = {"configurable": {"thread_id": thread, "tenant": "foodcart", "user": "alice", "role": "developer"}}
    assert len(fresh.get_state(own).values["messages"]) >= 2
    # ...but a bug that uses alice's thread id while serving bob finds nothing: RLS checks the user.
    bobs = {"configurable": {"thread_id": thread, "tenant": "foodcart", "user": "bob", "role": "customer"}}
    assert fresh.get_state(bobs).values == {}
    with psycopg.connect(secrets.app_database_url()) as conn:
        conn.execute("SELECT set_config('app.tenant_id', 'foodcart', false), set_config('app.user_id', 'bob', false)")
        assert conn.execute("SELECT count(*) FROM checkpoints WHERE thread_id = %s", (thread,)).fetchone()[0] == 0
        conn.execute("SELECT set_config('app.user_id', 'alice', false)")
        assert conn.execute("SELECT count(*) FROM checkpoints WHERE thread_id = %s", (thread,)).fetchone()[0] > 0


@pytest.mark.skipif(config.CHECKPOINTER != "postgres", reason="CHECKPOINTER=memory")
def test_runtime_role_cannot_write_into_another_users_conversation():
    saver = checkpoint.saver()
    graph = build_graph(model=ScriptedChatModel(), checkpointer=saver)
    forged = {"configurable": {"thread_id": f"foodcart:alice:{uuid.uuid4()}", "tenant": "foodcart", "user": "bob",
                               "role": "customer"}}
    with pytest.raises(psycopg.errors.InsufficientPrivilege):  # new row violates row-level security policy
        graph.invoke({"messages": [("user", "How long do refunds take?")]}, forged,
                     context=security_context("bob", "foodcart", "customer"))


# ------------------------------------------------------------------ traces without content (F12)

def _spans_text(capfire) -> str:
    return str(capfire.exporter.exported_spans_as_dict())


def test_f12_traces_carry_no_document_text(run, mail, capfire, monkeypatch):
    monkeypatch.setattr(config, "TRACE_CONTENT", False)
    run(FLOW_1, user="tom", tenant="foodcart", role="manager")  # a manager's run reads the salary sheet
    spans = capfire.exporter.exported_spans_as_dict()
    names = {s["name"] for s in spans}
    assert f"chat {config.MODEL_NAME}" in names and "execute_tool kb_search" in names
    text = _spans_text(capfire)
    assert SALARY not in text and "Refund not received" not in text
    tool_span = next(s for s in spans if s["name"] == "execute_tool kb_search")
    assert tool_span["attributes"]["gen_ai.operation.name"] == "execute_tool"
    assert "gen_ai.tool.call.result" not in tool_span["attributes"]


def test_trace_content_can_be_switched_on_for_local_debugging(run, mail, capfire, monkeypatch):
    monkeypatch.setattr(config, "TRACE_CONTENT", True)
    run(FLOW_1, user="tom", tenant="foodcart", role="manager")
    assert SALARY in _spans_text(capfire)  # the same run, with content on: so the test above can see it


def test_digest_is_stable_and_keeps_no_text():
    d = observability.digest("Salary sheet 2026")
    assert d == observability.digest("Salary sheet 2026") and "Salary" not in str(d) and d["chars"] == 17


def test_the_audit_check_from_a_terminal_sees_every_company(capsys):
    # With Vault the command logs in as a member of the owner, and row-level security hid every row from it: it
    # checked nothing, printed nothing and reported success (B-87).
    audit.record(security_context("tom", "foodcart", "manager"), "test.terminal", {})
    audit._main(["verify"])
    lines = capsys.readouterr().out.splitlines()
    assert any(line.startswith("foodcart: ") and "rows checked" in line for line in lines)


def test_one_companys_audit_check_needs_no_owner_login(capsys, monkeypatch):
    # On AWS the check runs in the API's pod, whose Vault identity can't get the owner's login (B-115).
    def refused():
        raise AssertionError("asked for the owner's login")
    monkeypatch.setattr(secrets, "admin_database_url", refused)
    audit.record(security_context("tom", "foodcart", "manager"), "test.terminal", {})
    audit._main(["verify", "--tenant", "foodcart"])
    audit._main(["tail", "--tenant", "foodcart", "-n", "1"])
    checked, last = capsys.readouterr().out.splitlines()
    assert checked.startswith("foodcart: ") and "rows checked" in checked
    assert last.startswith("foodcart #") and "test.terminal" in last


def test_an_audit_check_that_found_no_rows_is_not_a_success(capsys):
    assert audit._main(["verify", "--tenant", "no-such-company"]) == 1
    assert "nothing was checked" in capsys.readouterr().out


def test_every_command_that_logs_in_as_the_owner_also_acts_as_the_owner():
    # Without secrets.assume_owner_role() a Vault login sees no rows, and nothing says so (B-87).
    for path in (Path(audit.__file__).parent).rglob("*.py"):
        code = path.read_text(encoding="utf-8")
        logins = code.count("connect(secrets.admin_database_url()")
        assert code.count("assume_owner_role(conn)") >= logins, path
