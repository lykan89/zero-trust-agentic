"""`python -m services.migrate` runs every file again each time (services/db.py): a grant or a policy that somebody
took away comes back, and an edited file reaches the database. So every file must be safe to repeat, the oldest ones
after the newest too. This runs them all once more inside a transaction that is undone, and compares."""
from collections import Counter

import psycopg

from services import db, secrets

STATE = {
    "columns": "SELECT table_name, column_name, data_type, is_nullable, column_default FROM information_schema.columns "
               "WHERE table_schema = 'public'",
    "row-level security": "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
                          "WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'v')",
    "policies": "SELECT tablename, policyname, permissive, roles::text, cmd, qual, with_check FROM pg_policies",
    "rights on tables": "SELECT relname, relacl::text FROM pg_class WHERE relnamespace = 'public'::regnamespace",
    "rights on columns": "SELECT attrelid::regclass::text, attname, attacl::text FROM pg_attribute "
                         "WHERE attacl IS NOT NULL AND NOT attisdropped",
    "functions": "SELECT oid::regprocedure::text, prosecdef, proacl::text, proconfig::text, md5(prosrc) FROM pg_proc "
                 "WHERE pronamespace = 'public'::regnamespace",
    "constraints": "SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) FROM pg_constraint "
                   "WHERE connamespace = 'public'::regnamespace",
    "indexes": "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = 'public'",
    "triggers": "SELECT tgrelid::regclass::text, tgname, tgenabled, pg_get_triggerdef(oid) FROM pg_trigger "
                "WHERE NOT tgisinternal",
    "roles": "SELECT rolname, rolsuper, rolinherit, rolcanlogin, rolbypassrls, rolconfig::text FROM pg_roles "
             "WHERE rolname LIKE 'zta%'",
    "memberships": "SELECT roleid::regrole::text, member::regrole::text, admin_option, inherit_option, set_option "
                   "FROM pg_auth_members WHERE roleid::regrole::text NOT LIKE '\"v-%' "
                   "AND member::regrole::text NOT LIKE '\"v-%'",   # Vault's logins come and go by themselves
}


# Its numbers go up when access may have changed, so that old cached answers are not used: only its companies count.
COUNTER = "acl_versions"


def _state(conn: psycopg.Connection) -> dict[str, Counter]:
    state = {name: Counter(conn.execute(query).fetchall()) for name, query in STATE.items()}
    # Every table's rows as text, so any changed value shows. Which columns hold vectors does not matter here.
    for (table,) in conn.execute("SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace "
                                 "AND relkind = 'r' ORDER BY relname").fetchall():
        what = psycopg.sql.SQL("t.tenant" if table == COUNTER else "md5(t::text)")
        rows = conn.execute(psycopg.sql.SQL("SELECT {} FROM {} t").format(what, psycopg.sql.Identifier(table)))
        state[f"rows of {table}"] = Counter(rows.fetchall())
    return state


def _repeat(*first: str) -> tuple[dict[str, Counter], dict[str, Counter]]:
    """The state after the statements of `first`, and after every migration has run once more. Nothing is kept."""
    with psycopg.connect(secrets.admin_database_url()) as conn:
        secrets.assume_owner_role(conn)
        for statement in first:
            assert conn.execute(statement).rowcount == 1
        before = _state(conn)
        for name in db.MIGRATIONS:
            conn.execute((db.SEED / name).read_text(encoding="utf-8"))
        db.limit_the_apis_login(conn)   # the files gave these rights back
        after = _state(conn)
        conn.rollback()
    return before, after


def test_running_every_migration_again_changes_nothing():
    before, after = _repeat()
    changed = {name: {"gone": sorted(map(str, before[name] - after.get(name, Counter())))[:5],
                      "new": sorted(map(str, after.get(name, Counter()) - before[name]))[:5]}
               for name in before if before[name] != after.get(name)}
    assert not changed and before.keys() == after.keys()


def test_what_an_operator_changed_in_the_directory_stays_changed():
    """The API runs the migrations at every start (Vault off), and every deployment does. The oldest file wrote the demo
    people's roles again each time, so a manager who had been made a developer was a manager again (B-181)."""
    before, after = _repeat("UPDATE app_users SET role = 'developer' WHERE username = 'tom'",
                            "UPDATE app_users SET disabled = true WHERE username = 'liam'",
                            "DELETE FROM app_users WHERE username = 'sofia'",
                            "INSERT INTO app_users VALUES ('dana', 'quickcart', 'tl', 'Dana')")
    assert after["rows of app_users"] == before["rows of app_users"]
