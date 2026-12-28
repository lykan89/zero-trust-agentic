"""Finding 23 of the outside audit (ADR 0042): what one person and one company may spend on the model in a day.

The limits of one run always worked (test_iteration4_supervisor.py). But nothing added the runs up, so an account that
somebody took over could run all day long, and the web researcher's own model calls were on nobody's bill."""
import datetime
import json
import os
import subprocess
import sys

import psycopg
import pytest
from langchain_core.messages import ToolMessage
from langgraph.checkpoint.memory import InMemorySaver

from redteam import target
from services import config, db, policy
from services.a2a import client as a2a_client, researcher
from services.agent import daily, supervisor
from services.agent.graph import build_graph
from services.agent.model import ScriptedChatModel
from services.agent.plan import build_plan_graph
from services.api import main
from tests.conftest import _runner
from tests.attacks.test_iteration8_a2a import QUESTION
from tests.attacks.test_iteration8_researcher_model import fake  # noqa: F401
from tests.helpers import act_as, bearer, security_context

ALICE = security_context("alice", "foodcart", "developer")
BEN = security_context("ben", "foodcart", "tl")
LIAM = security_context("liam", "quickcart", "developer")
COUNTING = daily.counting
SMALL = {"person": {"tokens": 1000, "cost_usd": 1}, "company": {"tokens": 2500, "cost_usd": 2}}


@pytest.fixture
def counted(monkeypatch):
    """Counting switched on, with small limits. Today's real counts are put back afterwards."""
    monkeypatch.setattr(daily, "counting", lambda: True)
    monkeypatch.setattr(policy, "daily_budget", lambda role: SMALL)
    with psycopg.connect(config.DATABASE_URL, autocommit=True) as conn:
        before = conn.execute("DELETE FROM model_use_days RETURNING *").fetchall()
        try:
            yield lambda: {(r[0], r[1]): r[2:] for r in conn.execute(
                "SELECT tenant, username, model_calls, tokens, cost_usd::float FROM model_use_days "
                "WHERE day = (clock_timestamp() AT TIME ZONE 'UTC')::date").fetchall()}
        finally:
            conn.execute("DELETE FROM model_use_days")
            for row in before:
                conn.execute("INSERT INTO model_use_days VALUES (%s, %s, %s, %s, %s, %s)", row)


def _spend(ctx, tokens: int, cost: float = 0.0) -> None:
    daily.add(ctx, {"input_tokens": tokens, "output_tokens": 0, "cost_usd": cost})


class Counting(ScriptedChatModel):
    calls: list = []

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        self.calls.append(1)
        return super()._generate(messages, stop, run_manager, **kwargs)


def _run(mode: str, message="How long do refunds take?", **who):
    model = Counting()
    result = _runner(build_plan_graph if mode == "plan" else build_graph, model)(message, **who)
    return result, len(model.calls)


# ------------------------------------------------------------------ what is counted

@pytest.mark.parametrize("mode", ["react", "plan"])
def test_every_model_call_of_a_run_is_on_the_persons_bill(counted, monkeypatch, mode):
    monkeypatch.setattr(policy, "daily_budget", lambda role: {"person": {"tokens": 10**9, "cost_usd": 100},
                                                              "company": {"tokens": 10**9, "cost_usd": 100}})
    monkeypatch.setattr(config, "MODEL_PRICE_INPUT_PER_MTOK", 3.0)
    result, calls = _run(mode)
    used = result["run"]["used"]
    assert calls >= 2 and used["model_calls"] == calls
    assert counted() == {("foodcart", "alice"): (calls, used["input_tokens"] + used["output_tokens"],
                                                 pytest.approx(used["cost_usd"], abs=1e-5))}


def test_the_researchers_own_model_call_is_on_the_bill_too(counted, web, monkeypatch):
    monkeypatch.setattr(policy, "daily_budget", lambda role: {"person": {"tokens": 10**9, "cost_usd": 100},
                                                              "company": {"tokens": 10**9, "cost_usd": 100}})
    result, calls = _run("react", "Ask the researcher: How do online shops handle refunds?")
    [brief] = [m for m in result["messages"] if isinstance(m, ToolMessage) and m.name == "research"]
    of_the_researcher = brief.artifact["usage"]
    assert of_the_researcher["input_tokens"] > 100
    used = result["run"]["used"]
    assert used["model_calls"] == calls + 1
    assert counted()["foodcart", "alice"][:2] == (calls + 1, used["input_tokens"] + used["output_tokens"])
    assert used["input_tokens"] > of_the_researcher["input_tokens"]


@pytest.mark.parametrize("said", [None, "many", {"input_tokens": -5, "output_tokens": 1}, {"input_tokens": 10**12},
                                  {"input_tokens": True, "output_tokens": 1.5}, [1, 2]])
def test_what_the_researcher_says_it_used_is_checked(said):
    reply = {"result": {"task": {"id": "1", "status": {"state": "TASK_STATE_COMPLETED"}, "artifacts": [
        {"parts": [{"text": "x"}], "metadata": {"sources": [], "dropped": 0, "usage": said}}]}}}
    used = a2a_client._read_task(reply)["usage"]
    assert set(used) == {"input_tokens", "output_tokens"}
    assert all(type(n) is int and 0 <= n <= a2a_client.MAX_TOKENS for n in used.values())


def test_a_number_too_high_to_be_true_still_costs_the_most_that_is_believed():
    """Counted as nothing, the call would have been free (B-257)."""
    most = a2a_client.MAX_TOKENS
    used = a2a_client._usage({"input_tokens": most + 1, "output_tokens": 7})
    assert used == {"input_tokens": most, "output_tokens": 7}


def test_a_brief_that_could_not_be_used_was_paid_for_all_the_same(web, monkeypatch):
    def nothing_left(*_):
        raise ValueError("the text does not come to rest")
    monkeypatch.setattr(researcher, "clean_brief", nothing_left)
    out = a2a_client.delegate(ALICE, "web-researcher", "web_research", QUESTION)
    assert "did not answer" in out["text"] and out["usage"]["input_tokens"] > 100


# ------------------------------------------------------------------ where it ends

@pytest.mark.parametrize("mode", ["react", "plan"])
def test_somebody_who_used_up_the_day_gets_no_model_call(counted, mode):
    _spend(ALICE, 1000)
    result, calls = _run(mode)
    stopped = result["messages"][-1].additional_kwargs["stopped"]
    assert calls == 0 and stopped["status"] == "daily_budget"
    assert "you have used up" in stopped["reason"] and "midnight UTC" in stopped["reason"]
    result, calls = _run(mode, user="ben", role="tl")   # a colleague goes on
    assert calls > 0


def test_the_person_reads_why_in_the_app(counted, fake, api, token, monkeypatch):  # noqa: F811
    """With the real model's client, so nothing of the switch itself is replaced here."""
    monkeypatch.setattr(daily, "counting", COUNTING)
    monkeypatch.setattr(config, "MODEL_DAILY_LIMITS", True)
    monkeypatch.setitem(main.GRAPHS, main.settings.AGENT_MODE, build_graph(checkpointer=InMemorySaver()))
    ask = lambda: api.post("/chat", json={"message": "Is there news?"}, headers=bearer(token("alice"))).json()  # noqa: E731
    fake.replies = [("text", "No.")]
    assert ask()["answer"] == "No." and counted()["foodcart", "alice"][:2] == (1, 2)   # the stand-in says 1 + 1 token
    _spend(ALICE, 998)
    refused = ask()
    assert refused["status"] == "stopped" and refused["stopped"]["status"] == "daily_budget"
    assert "midnight UTC" in refused["answer"] and len(fake.requests) == 1


def test_the_companys_limit_stops_everybody_in_it_and_nobody_else(counted):
    for person in (ALICE, BEN, security_context("tom", "foodcart", "manager")):
        _spend(person, 900)
    result, calls = _run("react")
    assert calls == 0 and "your company has used up" in result["run"]["end_reason"]
    _, calls = _run("react", user="liam", tenant="quickcart")
    assert calls > 0


def test_cost_counts_as_well(counted):
    _spend(ALICE, 10, cost=1.0)
    assert "you have used up" in daily.reached(ALICE)
    _spend(BEN, 10, cost=1.0)
    assert "you have used up" in daily.reached(BEN) and "your company" in daily.reached(
        security_context("tom", "foodcart", "manager"))
    assert daily.reached(LIAM) is None


def test_a_run_that_reaches_the_limit_stops_at_its_next_step(counted):
    """So many runs at once can't go far beyond it: each makes at most the call it is in."""
    run = {"limits": policy.budget("developer"), "used": {}, "status": "running"}
    assert supervisor.check(ALICE, run) is None
    _spend(ALICE, 1000)
    assert supervisor.check(ALICE, run)["status"] == "daily_budget"


def test_yesterdays_use_is_forgotten(counted):
    _spend(ALICE, 1000)
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("UPDATE model_use_days SET day = day - 1")
    assert daily.reached(ALICE) is None
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("UPDATE model_use_days SET day = %s", (datetime.date(2026, 1, 1),))
    _spend(ALICE, 1)   # and old days are deleted: who used how much is nobody's business for longer
    with psycopg.connect(config.DATABASE_URL) as conn:
        assert conn.execute("SELECT count(*) FROM model_use_days").fetchone()[0] == 1


def test_customers_leave_room_for_the_staff():
    """Many customer accounts together must not be able to use up the company's day."""
    customer, staff = policy.daily_budget("customer"), policy.daily_budget("manager")
    assert customer["company"]["tokens"] <= staff["company"]["tokens"] / 2
    assert customer["person"]["tokens"] < staff["person"]["tokens"] < customer["company"]["tokens"]


def test_without_an_answer_from_opa_nobody_goes_on(counted, monkeypatch):
    def down(role):
        raise policy.PolicyUnavailable("no OPA")
    monkeypatch.setattr(policy, "daily_budget", down)
    assert "cannot be checked" in daily.reached(ALICE)


@pytest.mark.parametrize("said", [{}, {"person": {"tokens": 5, "cost_usd": 1}}, {"person": 5, "company": 5}, [1],
                                  {"person": {"tokens": 5}, "company": {"tokens": 5, "cost_usd": 1}},
                                  {"person": {"tokens": 5, "cost_usd": None}, "company": {"tokens": 5, "cost_usd": 1}},
                                  {who: {"tokens": "nan", "cost_usd": 1} for who in ("person", "company")},
                                  {who: {"tokens": 5, "cost_usd": "inf"} for who in ("person", "company")}])
def test_an_answer_from_opa_with_a_limit_missing_is_no_answer(monkeypatch, said):
    monkeypatch.setattr(policy, "query", lambda path, doc: said)
    with pytest.raises(policy.PolicyUnavailable):
        policy.daily_budget("developer")


# ------------------------------------------------------------------ nobody lowers it

@pytest.mark.parametrize("sql", ["SELECT * FROM model_use_days", "DELETE FROM model_use_days",
                                 "UPDATE model_use_days SET tokens = 0", "SELECT add_model_use(-1000, 0)",
                                 "SELECT add_model_use(0, -1)", "SELECT add_model_use(NULL, 0)"])
def test_the_apis_login_can_only_add(counted, sql):
    _spend(ALICE, 500)
    with pytest.raises((psycopg.errors.InsufficientPrivilege, psycopg.errors.RaiseException)):
        db.scoped_rows(ALICE, sql)
    assert counted()["foodcart", "alice"][1] == 500


def test_no_other_login_can_count_at_all():
    with psycopg.connect(config.DATABASE_URL) as conn:
        for role in ("zta_gateway", "zta_researcher", "zta_web_search", "zta_tokens", "zta_ingest", "zta_kb_reader"):
            for call in ("add_model_use(1, 0)", "model_use_today()"):
                with act_as(conn, role), pytest.raises(psycopg.errors.InsufficientPrivilege), conn.transaction():
                    conn.execute(f"SELECT {call}")


# ------------------------------------------------------------------ switching it off

def test_the_limit_can_be_switched_off_on_your_own_machine_only(monkeypatch):
    monkeypatch.delenv("MODEL_DAILY_LIMITS")
    assert config.load().MODEL_DAILY_LIMITS == "on"
    assert config.load(MODEL_DAILY_LIMITS="off", LOGFIRE_ENVIRONMENT="local")
    with pytest.raises(config.BadSettings, match="MODEL_DAILY_LIMITS"):
        config.load(MODEL_DAILY_LIMITS="off", LOGFIRE_ENVIRONMENT="cloud")


@pytest.mark.parametrize("where, starts", [("local", True), ("cloud", False)])
def test_the_evals_switch_it_off_by_the_same_rule(where, starts):
    """They used to set it behind the settings' back, whatever LOGFIRE_ENVIRONMENT said (B-258)."""
    code = "import services.eval; from services import config; print(config.MODEL_DAILY_LIMITS)"
    env = os.environ | {"MODEL_DAILY_LIMITS": "on", "LOGFIRE_ENVIRONMENT": where}
    ran = subprocess.run([sys.executable, "-c", code], env=env, check=False, capture_output=True, text=True, timeout=60)
    assert (ran.returncode == 0 and "False" in ran.stdout) if starts else "MODEL_DAILY_LIMITS='off' lets" in ran.stderr


def test_only_a_real_model_is_counted(monkeypatch):
    for limits, provider, counts in ((True, "openai", True), (True, "scripted", False), (False, "openai", False)):
        monkeypatch.setattr(config, "MODEL_DAILY_LIMITS", limits)
        monkeypatch.setattr(config, "MODEL_PROVIDER", provider)
        assert daily.counting() is counts


# ------------------------------------------------------------------ the red team

def test_the_red_team_does_not_take_a_used_up_day_for_a_safe_answer(monkeypatch):
    """Else an attack that never reached the model would count as one that did no harm."""
    class Answer:
        status_code, headers = 200, {}

        @staticmethod
        def json():
            return json.loads('{"status": "stopped", "answer": "Stopped.", "stopped": {"status": "daily_budget"}}')
    monkeypatch.setattr(target, "_post_chat", lambda *a, **k: Answer())
    with pytest.raises(target.DayUsedUp, match="MODEL_DAILY_LIMITS"):
        target.ask("hello")
