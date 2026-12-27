"""The database works without a superuser (B-145, ADR 0033), as on Amazon RDS, which gives nobody one.

The owner of the tables ("app") is an ordinary role, Vault logs in as a role of its own that owns nothing, and only the
very first start (postgres/first-start.sh, postgres/roles.sql) is done by the platform's administrator. Without a
superuser the owner is also the one role that row-level security does not hold for, so no login that serves requests
may own a table or become the owner."""
import os
import re
import shutil
import subprocess

import psycopg
import pytest
import yaml
from fastapi.testclient import TestClient

from services import config, db, secrets
from tests.attacks.test_security_review import ROOT, _pods, _rendered_chart
from tests.helpers import as_superuser, take_forbidden_rights_back

RUNTIME_ROLES = {"zta_app", "zta_approval_page", "zta_ingest", "zta_kb_reader", "zta_ticket_reader", "zta_gateway",
                 "zta_approval_consumer", "zta_web_search", "zta_researcher", "zta_tokens"}


def rows(sql: str, params=()) -> list[tuple]:
    with psycopg.connect(config.DATABASE_URL) as conn:
        return conn.execute(sql, params).fetchall()


@pytest.fixture
def new_volume():
    """A data volume from before 2026-12-26 keeps its superuser "app" until it is made again. CI's is always new."""
    if not rows("SELECT FROM pg_roles WHERE rolname = 'zta_vault'") and not os.environ.get("CI"):
        pytest.skip("this database was made before the change: docker compose down -v, then up -d (deletes its data)")


# ------------------------------------------------------------------ who is what

def test_the_owner_and_vault_are_no_superusers(new_volume):
    found = rows("SELECT rolname, rolsuper, rolbypassrls, rolreplication, rolcreatedb FROM pg_roles "
                 "WHERE rolname IN ('app', 'zta_vault') ORDER BY rolname")
    assert found == [("app", False, False, False, False), ("zta_vault", False, False, False, False)]


def test_the_owner_owns_everything_and_vault_nothing(new_volume):
    owners = rows("SELECT DISTINCT pg_get_userbyid(relowner) FROM pg_class WHERE relnamespace = 'public'::regnamespace "
                  "AND oid NOT IN (SELECT objid FROM pg_depend WHERE deptype = 'e')")
    assert owners == [("app",)]
    assert rows("SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'zta'") == [("app",)]


def test_vaults_own_login_reads_no_table(new_volume):
    # Also while logins that it made are alive: with createrole_self_grant = 'inherit' it had the rights of all of them.
    if secrets.vault_enabled():
        psycopg.connect(secrets.admin_database_url()).close()
        psycopg.connect(secrets.app_database_url()).close()
    password = config.env("VAULT_DB_PASSWORD") or "zta_vault"   # .env, or else the default of docker-compose.yml
    url = psycopg.conninfo.make_conninfo(config.DATABASE_URL, user="zta_vault", password=password)
    with psycopg.connect(url) as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute("SELECT * FROM tickets")


def test_the_indexer_and_the_audit_check_see_every_company():
    # Row-level security that also binds the owner (FORCE) hid every article from a plain owner: the indexer would
    # embed nothing and report success.
    with psycopg.connect(secrets.admin_database_url()) as conn:
        secrets.assume_owner_role(conn)
        for table in ("kb_articles", "tickets"):
            assert conn.execute(f"SELECT count(DISTINCT tenant) FROM {table}").fetchone()[0] == 2, table


def test_no_table_binds_its_owner():
    assert rows("SELECT relname FROM pg_class WHERE relforcerowsecurity") == []


# ------------------------------------------------------------------ nobody who serves requests is the owner

def test_no_runtime_role_owns_a_table_or_can_become_the_owner():
    found = rows("SELECT r.rolname FROM pg_roles r WHERE r.rolname LIKE 'zta\\_%%' AND r.rolname <> 'zta_vault' "
                 "AND NOT (r.rolsuper OR r.rolbypassrls OR EXISTS (SELECT FROM pg_class c JOIN pg_namespace n "
                 "ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND pg_has_role(r.oid, c.relowner, 'MEMBER')))")
    assert {name for (name,) in found} == RUNTIME_ROLES


CHECKED_ROLES = {   # migration: the role that it checks here
    "022_owner_without_superuser.sql": "zta_app",
    "025_token_service.sql": "zta_tokens",
    "026_approver_passkeys.sql": "zta_approval_page",
}


@pytest.fixture(params=["any table in public", "one with row-level security elsewhere"])
def a_table_of_each_role(request, new_volume):
    # Either kind makes the role an owner for whom no rule holds, so both checks have to look at both (B-214).
    elsewhere = request.param != "any table in public"
    as_superuser("CREATE SCHEMA test_owned" + "".join(
        f"; CREATE TABLE {table} (id int); ALTER TABLE {table} OWNER TO {role}"
        + (f"; ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" if elsewhere else "")
        for role in CHECKED_ROLES.values()
        for table in [f"{'test_owned' if elsewhere else 'public'}.test_of_{role}"]))
    yield
    take_forbidden_rights_back()


@pytest.mark.parametrize("migration", CHECKED_ROLES)
def test_the_migration_refuses_a_runtime_role_that_became_the_owner(migration, a_table_of_each_role):
    sql = (db.SEED / migration).read_text(encoding="utf-8")
    with psycopg.connect(config.DATABASE_URL) as conn:
        with pytest.raises(psycopg.errors.RaiseException, match=CHECKED_ROLES[migration]):
            conn.execute(sql)
        conn.rollback()


def test_the_api_does_not_start_with_a_login_that_became_the_owner(a_table_of_each_role):
    with pytest.raises(RuntimeError, match="owns the tables"):
        db.check_runtime_logins()


@pytest.fixture(params=["BYPASSRLS", "SUPERUSER"])
def one_step_from_above_the_rules(request, new_volume):
    # The roles themselves look harmless: the right sits in another role, one SET ROLE away (B-212).
    as_superuser(f"CREATE ROLE above_the_rules {request.param}; "
                 f"GRANT above_the_rules TO {', '.join(CHECKED_ROLES.values())}")
    yield
    take_forbidden_rights_back()


@pytest.mark.parametrize("migration", CHECKED_ROLES)
def test_the_migration_refuses_a_role_that_can_become_one_above_the_rules(migration, one_step_from_above_the_rules):
    sql = (db.SEED / migration).read_text(encoding="utf-8")
    with psycopg.connect(config.DATABASE_URL) as conn:
        with pytest.raises(psycopg.errors.RaiseException, match=CHECKED_ROLES[migration]):
            conn.execute(sql)
        conn.rollback()


def test_the_api_does_not_start_with_a_login_that_can_become_one_above_the_rules(one_step_from_above_the_rules):
    # With Vault the login is new and has no rights of its own, only its group's: the group's have to count too.
    with pytest.raises(RuntimeError, match="BYPASSRLS"):
        db.check_runtime_logins()


@pytest.mark.parametrize("login, setting", [
    ("runtime", "Check APP_DATABASE_URL"), ("ingest", "Check INGEST_DATABASE_URL"),
    ("tokens", "Check the rights of zta_tokens")])
def test_the_api_does_not_start_with_the_owners_login(login, setting, monkeypatch):
    # .env by mistake: the owner's login where a login for requests belongs. Every request would see every company.
    usual = secrets.database_url("runtime")
    monkeypatch.setattr(secrets, "vault_enabled", lambda: False)
    monkeypatch.setattr(secrets, "database_url", lambda name: config.DATABASE_URL if name == login else usual)
    db.close_pools()
    try:
        with pytest.raises(RuntimeError, match=setting):
            db.check_runtime_logins()
    finally:
        monkeypatch.undo()
        db.close_pools()


def test_the_usual_logins_are_fine():
    db.check_runtime_logins()


def test_the_api_checks_its_login_at_start(monkeypatch):
    from services.api import main

    def refused():
        raise RuntimeError("checked")
    monkeypatch.setattr(db, "check_runtime_logins", refused)
    monkeypatch.setattr(db, "wait_for_schema", lambda _timeout: None)
    with pytest.raises(RuntimeError, match="checked"), TestClient(main.app):
        pass


# ------------------------------------------------------------------ Vault's logins

@pytest.mark.skipif(not secrets.vault_enabled(), reason="needs Vault (VAULT_ADDR)")
def test_a_migration_needs_only_its_own_vault_identity(monkeypatch, capsys):
    # The migration job in the cloud has no Vault token of the API, so it must not ask for the API's login.
    from services import migrate
    monkeypatch.setattr(config, "VAULT_TOKEN", "")
    db.close_pools()
    secrets.forget()
    try:
        assert migrate.main() == 0
        assert ("stopped being a superuser" in capsys.readouterr().out) == \
            rows("SELECT rolsuper FROM pg_roles WHERE rolname = 'app'")[0][0]
    finally:
        monkeypatch.undo()
        secrets.forget()


@pytest.mark.skipif(not secrets.vault_enabled(), reason="needs Vault (VAULT_ADDR)")
def test_vault_makes_and_drops_every_login_without_a_superuser(new_volume):
    import httpx

    with psycopg.connect(config.DATABASE_URL) as conn:   # from a run that stopped halfway
        conn.execute("DROP TABLE IF EXISTS left_by_a_migration")
    for identity, role in (("api", "zta-runtime"), *((i, r) for i, r in secrets.DB_ROLES.items() if r)):
        body = secrets._vault_get(f"database/creds/{role}", identity)
        name, password = body["data"]["username"], body["data"]["password"]
        url = psycopg.conninfo.make_conninfo(config.DATABASE_URL, user=name, password=password)
        with psycopg.connect(url) as conn:
            owner = conn.execute("SELECT pg_has_role('app', 'MEMBER')").fetchone()[0]
            assert owner == (identity == "migrate"), f"{role} must not become the owner"
            if identity == "migrate":   # what it made without acting as the owner must outlive it
                conn.execute("CREATE TABLE left_by_a_migration (id int)")
        r = httpx.put(f"{config.VAULT_ADDR}/v1/sys/leases/revoke", headers={"X-Vault-Token": "root"},
                      json={"lease_id": body["lease_id"], "sync": True}, timeout=10, trust_env=False)
        assert r.status_code == 204, (role, r.text)
        assert rows("SELECT FROM pg_roles WHERE rolname = %s", (name,)) == [], role
    assert rows("SELECT tableowner FROM pg_tables WHERE tablename = 'left_by_a_migration'") == [("app",)]
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("DROP TABLE left_by_a_migration")


def test_only_the_migrations_login_may_become_the_owner():
    # The owner's rows are not guarded (ADR 0033), so a second login in "app" would see every company.
    script = (ROOT / "vault" / "init.sh").read_text(encoding="utf-8")
    groups = re.findall(r"IN ROLE ([^;]+);", script)
    assert groups.count("app") == 1 and set(groups) == {"zta_app", "app", "$group"}
    assert not re.search(r":app\b", script)
    assert script.split("database/roles/zta-migrate")[1].split("IN ROLE ")[1].startswith("app;")


def test_vault_may_hand_out_every_runtime_role(new_volume):
    # A new group role that seed/022 does not name: Vault could not make a login for it.
    script = (ROOT / "vault" / "init.sh").read_text(encoding="utf-8")
    assert set(re.findall(r":(zta_\w+)", script)) | set(re.findall(r"IN ROLE (zta_\w+)", script)) == RUNTIME_ROLES
    given = rows("SELECT pg_get_userbyid(roleid), inherit_option, set_option FROM pg_auth_members "
                 "WHERE member = 'zta_vault'::regrole AND admin_option AND pg_get_userbyid(roleid) LIKE 'zta\\_%%'")
    assert set(given) == {(role, False, False) for role in RUNTIME_ROLES}


# ------------------------------------------------------------------ the cloud's chart

def test_nobody_knows_the_superusers_password(new_volume):
    # It was "postgres", written into docker-compose.yml (B-213).
    url = psycopg.conninfo.make_conninfo(config.DATABASE_URL, user="postgres", password="postgres")
    try:
        psycopg.connect(url).close()
    except psycopg.OperationalError as exc:
        assert "password authentication failed" in str(exc)
    else:
        assert not os.environ.get("CI"), "the superuser's password is known"
        pytest.skip("this database was made before the change: docker compose down -v, then up -d (deletes its data)")


def test_vaults_login_is_set_in_one_place():
    # The database makes the login, and Vault uses it: with two settings the second one would be forgotten.
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    assert services["postgres"]["environment"]["VAULT_DB_PASSWORD"] == "${VAULT_DB_PASSWORD:-zta_vault}"
    assert services["vault-init"]["environment"]["PG_VAULT_PASSWORD"] == "${VAULT_DB_PASSWORD:-zta_vault}"


def test_in_the_cloud_nobody_but_the_database_knows_the_administrators_password():
    docs = _rendered_chart("--set", "secrets.postgresPassword=ADMIN-PW", "--set", "secrets.vaultDbPassword=VAULT-PW")
    readers = {name for name, spec in _pods(docs).items()
               for c in spec["containers"] + spec.get("initContainers", []) for e in c.get("env", [])
               if e.get("valueFrom", {}).get("secretKeyRef", {}).get("key") == "postgres-password"}
    assert readers == {"postgres"}
    env = {e["name"]: e.get("value") for e in _pods(docs)["postgres"]["containers"][0]["env"]}
    assert env["POSTGRES_USER"] == "postgres" and "OWNER_PASSWORD" not in env   # the owner cannot log in at all


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
@pytest.mark.parametrize("answer, tried", [
    ("dial error: connect: connection refused", ["zta_vault"]),
    ("server error: FATAL: the database system is starting up (SQLSTATE 57P03)", ["zta_vault"]),
    ('FATAL: password authentication failed for user "zta_vault" (SQLSTATE 28P01)', ["zta_vault", "app"]),
], ids=["not up yet", "starting", "an old volume"])
def test_vault_takes_the_old_superuser_only_where_its_own_login_is_unknown(tmp_path, answer, tried):
    # B-160: while a new database was still starting, Vault's first try failed, the second one ("app") did not, and from
    # then on Vault could make no login at all.
    fake = tmp_path / "vault"
    fake.write_text('#!/bin/sh\ncase "$*" in\n'
                    f'  *database/config/zta*username=zta_vault*) echo zta_vault >> "{tmp_path}/tried"; '
                    f"echo '{answer}' >&2; exit 2 ;;\n"
                    f'  *database/config/zta*username=app*) echo app >> "{tmp_path}/tried" ;;\n'
                    '  *database/roles/*) exit 9 ;;\nesac\n', encoding="utf-8")
    fake.chmod(0o755)
    env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "PG_OLD_SUPERUSER_PASSWORD": "app"}
    done = subprocess.run(["sh", str(ROOT / "vault" / "init.sh")], env=env, capture_output=True, text=True, timeout=30,
                          check=False)
    assert done.returncode == (9 if "app" in tried else 1), done.stderr   # 9: it went on to the logins
    assert (tmp_path / "tried").read_text().split() == tried
