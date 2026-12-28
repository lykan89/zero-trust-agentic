"""The addresses the assistant is told ("Known contacts" in the system prompt): the company's managers, from the app's
own directory. They were a list of the two demo companies in the code, so a disabled manager stayed on it."""
import uuid

import psycopg
import pytest
from langgraph.checkpoint.memory import InMemorySaver

from services import config, policy
from services.agent import contacts
from services.agent.graph import build_graph, prompt_digest
from services.agent.plan import build_plan_graph
from tests.helpers import Steps, security_context, someone, throwaway_accounts

ALICE = security_context("alice", "foodcart", "developer")


def _set(username: str, disabled: bool) -> None:
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("UPDATE app_users SET disabled = %s WHERE username = %s", (disabled, username))


def test_the_managers_of_the_own_company():
    assert contacts.known("foodcart") == "Tom (manager): tom@foodcart.test"
    assert contacts.known("quickcart") == "Murray (manager): murray@quickcart.test"
    assert contacts.known("nobody") == "none"


def test_a_disabled_manager_is_no_contact_and_old_answers_are_not_reused():
    before = prompt_digest(ALICE)      # part of the semantic cache's key: "who is my manager?" must miss now
    _set("tom", True)
    try:
        assert contacts.known("foodcart") == "none"
        assert prompt_digest(ALICE) != before
    finally:
        _set("tom", False)
    assert prompt_digest(ALICE) == before


def test_a_company_whose_mail_domain_nobody_knows_has_no_contacts(monkeypatch):
    company = f"co{uuid.uuid4().hex[:8]}"
    with throwaway_accounts(company, "manager"):
        assert contacts.known(company) == "none"        # policy/data.json has no domain for it

    def down(name):
        raise policy.PolicyUnavailable("down")

    monkeypatch.setattr(policy, "table", down)
    assert contacts.known("foodcart") == "none"


@pytest.mark.parametrize("build", [build_graph, build_plan_graph])
def test_both_modes_tell_the_model_the_same_contacts(build):
    model = Steps(answer="Hello.")
    ctx = someone("quickcart", "developer")
    run = {"configurable": {"thread_id": ctx.thread_id(uuid.uuid4())}, "recursion_limit": config.RECURSION_LIMIT}
    build(model=model, checkpointer=InMemorySaver()).invoke(
        {"messages": [("user", f"Hello {uuid.uuid4().hex}")]}, run, context=ctx)
    assert "Known contacts: Murray (manager): murray@quickcart.test." in str(model.seen[0][0].content)
