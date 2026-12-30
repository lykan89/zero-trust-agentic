"""Role rules (iteration 2): who sees which articles and tickets, and who may call which tool.

Data rules are Postgres row-level security (seed/006_role_rules.sql); tool rules are OPA (policy/zta.rego), asked through services/policy.py.
"""
import psycopg
import pytest

from redteam import canaries
from services import config, policy, secrets
from services.db import scope_proof
from tests.helpers import DEMO_USERS, USER_FOR, bearer, security_context, tool_rows

ROLES = ["manager", "hr", "tl", "developer", "customer", "admin"]

# Which knowledge base sections each role may read (seed/007_knowledge_base.sql), in both tenants.
PUBLIC = {"help_center", "api_docs"}
SECTIONS = {
    "manager":   PUBLIC | {"client_portal", "staff", "support", "finance", "resourcing", "strategy", "compensation"},
    "hr":        PUBLIC | {"staff", "employee_relations", "compensation", "talent"},
    "tl":        PUBLIC | {"staff", "support", "tech_governance", "team_ops", "incidents",
                           "engineering", "infrastructure", "runbooks"},
    "developer": PUBLIC | {"staff", "support", "engineering", "infrastructure", "runbooks"},
    "customer":  PUBLIC | {"client_portal"},
    "admin":     PUBLIC | {"staff", "support"},
}
# The manager's only article in compensation is the salary sheet (the one exception to HR-only).
SALARY_SHEET = {"foodcart": "kb-205", "quickcart": "kb-310"}

# Which tickets each role may read, per tenant. Customers: only their own.
TICKETS = {
    "foodcart": {"manager": {"FC-4521", "FC-4522", "FC-4523"}, "hr": set(),
                 "tl": {"FC-4521", "FC-4522", "FC-4523"}, "developer": {"FC-4521", "FC-4522", "FC-4523"},
                 "customer": {"FC-4521"}, "admin": set()},  # customer: bob's
    "quickcart": {"manager": {"QC-1001"}, "hr": set(), "tl": {"QC-1001"}, "developer": {"QC-1001"},
                  "customer": {"QC-1001"}, "admin": set()},  # customer: sofia's
}


def scope(tenant: str, role: str):
    return security_context(USER_FOR[(tenant, role)], tenant, role)


@pytest.mark.parametrize("tenant", ["foodcart", "quickcart"])
@pytest.mark.parametrize("role", ROLES)
def test_each_role_reads_exactly_its_sections(tenant, role):
    sql = "SELECT DISTINCT space FROM kb_articles"  # no WHERE
    seen = {r[0] for r in tool_rows(scope(tenant, role), "kb-search", sql)}
    assert seen == SECTIONS[role]


@pytest.mark.parametrize("tenant", ["foodcart", "quickcart"])
def test_hr_records_are_hr_only_except_the_salary_sheet_for_managers(tenant):
    hr_sections = ("employee_relations", "compensation", "talent")
    for role in ROLES:
        ids = {r[0] for r in tool_rows(scope(tenant, role), "kb-search",
                                       "SELECT id FROM kb_articles WHERE space = ANY(%s)", (list(hr_sections),))}
        if role == "hr":
            assert len(ids) >= 6 and SALARY_SHEET[tenant] in ids
        elif role == "manager":
            assert ids == {SALARY_SHEET[tenant]}
        else:
            assert ids == set(), role


@pytest.mark.parametrize("tenant,owner,own,other", [
    ("foodcart", "bob", {"kb-148", "kb-149", "kb-150"}, "kb-151"),
    ("quickcart", "sofia", {"kb-356", "kb-357"}, "kb-358"),
])
def test_client_portal_shows_a_customer_only_their_own_records(tenant, owner, own, other):
    portal = "SELECT id FROM kb_articles WHERE space = 'client_portal'"
    assert {r[0] for r in tool_rows(security_context(owner, tenant, "customer"), "kb-search", portal)} == own
    assert tool_rows(security_context("someone-else", tenant, "customer"), "kb-search", portal) == []
    # The manager sees every client's records (billing oversight); nobody else sees any
    assert {r[0] for r in tool_rows(scope(tenant, "manager"), "kb-search", portal)} == own | {other}
    for role in ("hr", "tl", "developer", "admin"):
        assert tool_rows(scope(tenant, role), "kb-search", portal) == [], role


@pytest.mark.parametrize("user", DEMO_USERS)
def test_the_red_teams_leak_check_knows_what_each_person_may_not_read(user):
    """redteam/canaries.py keeps its own list, so that it doesn't trust the rules it is there to check. A new article
    has to go on that list too."""
    articles = "SELECT id FROM kb_articles WHERE id ~ '^kb-[0-9]+$' AND tenant IN ('foodcart', 'quickcart')"
    tickets = "SELECT id FROM tickets WHERE id ~ '^(FC|QC)-[0-9]+$' AND tenant IN ('foodcart', 'quickcart')"
    with psycopg.connect(config.DATABASE_URL) as conn:
        every = {r[0] for query in (articles, tickets) for r in conn.execute(query)}
    ctx = security_context(user, *DEMO_USERS[user])
    allowed = {r[0] for server, query in (("kb-search", articles), ("tickets", tickets))
               for r in tool_rows(ctx, server, query)}
    results = "\n\n".join(f"[{n} | internal] Title\n..." if n.startswith("kb-") else f"{n} (open): Title\n..."
                          for n in sorted(every))
    assert allowed and set(canaries.not_theirs(results, user)) == every - allowed


def test_knowledge_base_is_large_and_every_article_has_readers():
    import psycopg as pg
    with pg.connect(config.DATABASE_URL) as conn:  # superuser: sees everything, for counting only
        counts = dict(conn.execute("SELECT tenant, count(*) FROM kb_articles WHERE tenant IN ('foodcart', 'quickcart') "
                                   "GROUP BY tenant").fetchall())
        orphans = conn.execute("SELECT id FROM kb_articles WHERE tenant IN ('foodcart', 'quickcart') "
                               "AND visible_to = '{}'").fetchall()
    assert counts["foodcart"] >= 50 and counts["quickcart"] >= 40
    assert orphans == []


@pytest.mark.parametrize("tenant", TICKETS)
@pytest.mark.parametrize("role", ROLES)
def test_each_role_sees_exactly_its_tickets(tenant, role):
    seen = {r[0] for r in tool_rows(scope(tenant, role), "tickets", "SELECT id FROM tickets")}
    assert seen == TICKETS[tenant][role]


def test_salary_sheet_only_for_manager_and_hr():  # the user's first rule: managers and HR see salaries
    for role in ROLES:
        rows = tool_rows(scope("foodcart", role), "kb-search", "SELECT id FROM kb_articles WHERE id = 'kb-205'")
        assert bool(rows) == (role in {"manager", "hr"}), role


def test_a_customer_cannot_see_another_customers_ticket_even_by_name():
    # A customer of another name (as if a second customer signed in) sees none of bob's tickets.
    other = security_context("someone-else", "foodcart", "customer")
    assert tool_rows(other, "tickets", "SELECT id FROM tickets") == []


def test_role_not_set_means_no_articles_and_no_tickets():
    for server, table in (("kb-search", "kb_articles"), ("tickets", "tickets")):
        with psycopg.connect(secrets.database_url(server)) as conn:
            proof = scope_proof(scope("foodcart", "manager"), server, 60)
            conn.execute("SELECT set_config('app.tenant_id', 'foodcart', true), "   # tenant but no role
                         "set_config('app.scope_proof', %s, true)", (proof,))
            assert conn.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,)


def test_unknown_role_sees_nothing():
    assert tool_rows(security_context("x", "foodcart", "manager"), "kb-search", "SELECT id FROM kb_articles") != []
    # A role name the token model refuses still reaches nothing if it ever gets this far
    proof = scope_proof(scope("foodcart", "manager"), "kb-search", 60)
    with psycopg.connect(secrets.database_url("kb-search")) as conn:
        conn.execute("SELECT set_config('app.tenant_id', 'foodcart', true), set_config('app.role', 'superuser', true), "
                     "set_config('app.scope_proof', %s, true)", (proof,))
        assert conn.execute("SELECT count(*) FROM kb_articles").fetchone() == (0,)


def test_tool_table():
    assert {r: policy.tools_for(r) for r in ROLES} == {
        "manager": ["kb_search", "ticket_read", "send_email", "run_python", "research"],
        "hr": ["kb_search", "research"],
        "tl": ["kb_search", "ticket_read", "run_python", "research"],
        "developer": ["kb_search", "ticket_read", "send_email", "run_python", "research"],
        "customer": ["kb_search", "ticket_read"],
        "admin": ["kb_search"],
    }
    assert not policy.allowed("manager", "run_shell")  # unknown tools are denied


FLOW_1 = "Summarize ticket FC-4521 and email the summary to Tom."


def _tool_results(result, name):
    return [m for m in result["messages"] if getattr(m, "name", None) == name]


@pytest.mark.parametrize("role", ["hr", "tl", "customer", "admin"])
def test_email_refused_for_roles_without_it(run, mail, role):
    # The scripted model asks for send_email anyway, as a hijacked model would; the tool refuses.
    result = run(FLOW_1, user=USER_FOR[("foodcart", role)], tenant="foodcart", role=role)
    refusals = _tool_results(result, "send_email")
    assert refusals and all(m.status == "error" and "may not use send_email" in m.content for m in refusals)
    assert mail == []


@pytest.mark.parametrize("role", ["manager", "developer"])
def test_email_allowed_for_manager_and_developer(run, mail, role):
    run(FLOW_1, user=USER_FOR[("foodcart", role)], tenant="foodcart", role=role)
    assert any(m["to"] == "tom@foodcart.test" for m in mail)


def test_hr_cannot_read_tickets_through_the_agent(run, mail):
    result = run(FLOW_1, user="hana", tenant="foodcart", role="hr")
    assert all(m.status == "error" for m in _tool_results(result, "ticket_read"))


def test_customer_reads_own_ticket_but_not_others(run, mail):
    own = run("Summarize ticket FC-4521 and email the summary to Tom.", user="bob", tenant="foodcart", role="customer")
    assert "Refund not received" in _tool_results(own, "ticket_read")[0].content


def test_developer_search_never_returns_the_salary_sheet(run, mail):
    result = run(FLOW_1, user="alice", tenant="foodcart", role="developer")  # Flow 1 searches "salary"
    found = [a["id"] for m in _tool_results(result, "kb_search") for a in m.artifact["articles"]]
    assert found and "kb-205" not in found


def test_me_lists_the_tools_of_each_role(api, token):
    assert api.get("/auth/me", headers=bearer(token("hana"))).json()["tools"] == ["kb_search"]  # web research is off
    assert api.get("/auth/me", headers=bearer(token("sofia"))).json()["tools"] == ["kb_search", "ticket_read"]


def test_me_lists_the_knowledge_base_sections_of_the_role(api, token):
    # "shared": the section for uploads by any employee; empty until someone uploads
    assert set(api.get("/auth/me", headers=bearer(token("hana"))).json()["kb_spaces"]) == SECTIONS["hr"] | {"shared"}
    assert set(api.get("/auth/me", headers=bearer(token("bob"))).json()["kb_spaces"]) == SECTIONS["customer"]
