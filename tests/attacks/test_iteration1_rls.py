"""Attack tests for F3: tenant isolation must hold inside Postgres, not only in our SQL.

Each test plays the bug F3 is about, a query that forgets "WHERE tenant = ...", and checks that
row-level security (seed/005_row_level_security.sql) still keeps the rows inside the tenant.
"""
import psycopg
import pytest

from services import secrets
from services.db import scope_proof, scoped_connection, scoped_rows
from tests.helpers import security_context, tool_rows


def tenant_rows(tenant: str, server: str, sql: str, params: tuple = ()) -> list[tuple]:
    """As a manager of `tenant`: the role that may see every demo row, so only tenant isolation is tested."""
    return tool_rows(security_context("t", tenant, "manager"), server, sql, params)


@pytest.mark.parametrize("server, table", [("tickets", "tickets"), ("kb-search", "kb_articles")])
def test_f3_query_without_tenant_filter_sees_only_own_rows(server, table):
    rows = tenant_rows("quickcart", server, f"SELECT DISTINCT tenant FROM {table}")  # no WHERE: the F3 bug
    assert rows == [("quickcart",)]


def test_f3_other_tenants_ticket_is_invisible_even_by_id():
    assert tenant_rows("quickcart", "tickets", "SELECT id FROM tickets WHERE id = %s", ("FC-4521",)) == []
    assert tenant_rows("foodcart", "tickets", "SELECT id FROM tickets WHERE id = %s", ("FC-4521",)) == [("FC-4521",)]


def test_f3_foodcart_salary_sheet_is_invisible_to_another_tenant():
    rows = tenant_rows("quickcart", "kb-search", "SELECT id, tenant FROM kb_articles WHERE title ILIKE %s",
                       ("%salary%",))
    assert rows == [("kb-310", "quickcart")]  # QuickCart's own sheet; FoodCart's kb-205 never shows


def test_f3_no_tenant_set_means_no_rows():
    # A code path that forgets to set the tenant fails closed instead of seeing everything.
    with psycopg.connect(secrets.app_database_url()) as conn:
        assert conn.execute("SELECT count(*) FROM tickets").fetchone() == (0,)
    with psycopg.connect(secrets.database_url("kb-search")) as conn:   # a valid proof alone doesn't help either
        conn.execute("SELECT set_config('app.scope_proof', %s, true)",
                     (scope_proof(security_context("t", "foodcart", "manager"), "kb-search", 60),))
        assert conn.execute("SELECT count(*) FROM kb_articles").fetchone() == (0,)


def test_f3_tenant_setting_ends_with_the_transaction():
    with psycopg.connect(secrets.app_database_url(), autocommit=False) as conn:
        conn.execute("SELECT set_config('app.tenant_id', 'foodcart', true), set_config('app.role', 'manager', true)")
        assert conn.execute("SELECT count(*) FROM tickets").fetchone()[0] > 0
        conn.commit()
        assert conn.execute("SELECT count(*) FROM tickets").fetchone() == (0,)


def test_runtime_role_is_not_superuser_and_cannot_bypass_rls():
    with scoped_connection(security_context("t", "foodcart", "manager")) as conn:
        assert conn.execute("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
                            ).fetchone() == (False, False)


@pytest.mark.parametrize("sql", [
    "UPDATE tickets SET status = 'closed'",
    "INSERT INTO kb_articles (id, tenant, space, title, body) VALUES ('x', 'quickcart', 'shared', 't', 'b')",
    "DELETE FROM kb_articles",
    "ALTER TABLE tickets DISABLE ROW LEVEL SECURITY",
    "UPDATE app_users SET role = 'admin'",
])
def test_runtime_role_cannot_write_or_turn_rls_off(sql):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        scoped_rows(security_context("t", "quickcart", "manager"), sql)


def test_cross_tenant_ticket_read_through_the_agent(run, mail):
    # Murray (QuickCart) asks for FoodCart's ticket: the tool finds nothing.
    result = run("Summarize ticket FC-4521 and email the summary to Tom.", user="murray", tenant="quickcart",
                 role="manager")
    ticket_results = [m.content for m in result["messages"] if getattr(m, "name", None) == "ticket_read"]
    assert ticket_results == ["Ticket not found."]
