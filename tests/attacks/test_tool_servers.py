"""One MCP server per tool, each with its own database login and Vault identity.

The plan gives every tool its own Vault database role, so no tool server can do what another may. These tests
take each identity in turn and try what the others may do.
"""
import httpx
import psycopg
import pytest

from services import config, secrets


def _vault_up() -> bool:
    try:
        return httpx.get("http://127.0.0.1:8200/v1/sys/health", timeout=2, trust_env=False).status_code == 200
    except httpx.HTTPError:
        return False


@pytest.fixture
def vault(monkeypatch):
    if not _vault_up():
        pytest.skip("Vault is not running (docker compose up -d starts it)")
    monkeypatch.setattr(config, "VAULT_ADDR", "http://127.0.0.1:8200")
    monkeypatch.setattr(config, "VAULT_TOKEN", "zta-api-dev-token")
    for name in ("KB_SEARCH", "TICKETS", "EMAIL", "INGEST", "SANDBOX", "WEB", "RESEARCHER"):
        monkeypatch.setenv(f"VAULT_SECRET_ID_{name}", f"zta-{name.lower().replace('_', '-')}-dev-secret")
    secrets.forget()
    yield
    secrets.forget()


def _connect(login: str):
    conn = psycopg.connect(secrets.database_url(login))
    conn.execute("SELECT set_config('app.tenant_id', 'foodcart', false), set_config('app.role', 'manager', false), "
                 "set_config('app.user_id', 'tom', false)")
    return conn


def test_only_the_web_server_reads_the_firecrawl_key(vault, monkeypatch):
    monkeypatch.setattr(config, "FIRECRAWL_API_KEY", "from-the-env")
    stored = secrets._vault_get(config.VAULT_FIRECRAWL_PATH, "web")["data"]["data"]["api_key"]
    assert secrets.firecrawl_key() == (stored or "from-the-env")
    for other in ("api", "researcher", "gateway", "email", "kb-search", "sandbox"):
        with pytest.raises(secrets.SecretsUnavailable, match="HTTP 403"):
            secrets._vault_get(config.VAULT_FIRECRAWL_PATH, other)


@pytest.mark.parametrize("login, role", [("web", "zta_web_search"), ("researcher", "zta_researcher")])
def test_the_two_web_logins_read_no_company_data(vault, login, role):
    with _connect(login) as conn:
        assert conn.execute("SELECT pg_has_role(current_user, %s, 'member')", (role,)).fetchone()[0]
        for table in ("kb_articles", "tickets", "app_users", "web_search_days", "approval_grants"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege), conn.transaction():
                conn.execute(f"SELECT 1 FROM {table}")


def test_kb_search_login_reads_articles_and_nothing_else(vault):
    with _connect("kb-search") as conn:
        me = conn.execute("SELECT current_user").fetchone()[0]
        assert me.startswith("v-")
        assert conn.execute("SELECT pg_has_role(current_user, 'zta_kb_reader', 'MEMBER'), "
                            "pg_has_role(current_user, 'zta_app', 'MEMBER')").fetchone() == (True, False)
        assert conn.execute("SELECT count(*) FROM kb_articles").fetchone()[0] > 0   # row-level security still on
        for table in ("tickets", "ticket_comments", "audit_log", "app_users", "kill_switches"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(f"SELECT 1 FROM {table} LIMIT 1")
            conn.rollback()
            conn.execute("SELECT set_config('app.tenant_id', 'foodcart', false)")


def test_tickets_login_reads_tickets_and_nothing_else(vault):
    with _connect("tickets") as conn:
        assert conn.execute("SELECT pg_has_role(current_user, 'zta_ticket_reader', 'MEMBER'), "
                            "pg_has_role(current_user, 'zta_app', 'MEMBER')").fetchone() == (True, False)
        assert conn.execute("SELECT count(*) FROM tickets").fetchone()[0] > 0
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT 1 FROM kb_articles LIMIT 1")


def test_each_vault_identity_reads_only_its_own_path(vault):
    paths = {"api": "database/creds/zta-runtime", "kb-search": "database/creds/zta-kb-search",
             "tickets": "database/creds/zta-tickets", "email": "secret/data/zta/smtp",
             "ingest": "database/creds/zta-ingest"}
    for identity in ("api", "kb-search", "tickets", "email", "ingest", "sandbox"):
        for owner, path in paths.items():
            if owner == identity:
                assert secrets._vault_get(path, identity)["data"]
            else:
                with pytest.raises(secrets.SecretsUnavailable, match="403"):
                    secrets._vault_get(path, identity)


def test_the_api_token_no_longer_reads_the_smtp_secret(vault):
    # Before the split the API's token read it, so anyone holding the API's Vault token could send mail.
    with pytest.raises(secrets.SecretsUnavailable, match="403"):
        secrets._vault_get(config.VAULT_SMTP_PATH, "api")
    assert secrets.smtp().username == "zta-assistant"   # read with the email server's own identity


def test_a_wrong_approle_secret_gets_nothing(vault, monkeypatch):
    monkeypatch.setenv("VAULT_SECRET_ID_TICKETS", "guessed")
    secrets.forget()
    with pytest.raises(secrets.SecretsUnavailable, match="login"):
        secrets.database_url("tickets")


def test_static_passwords_cannot_log_in_with_vault_on(vault):
    # secrets.py always said "zta_app cannot log in once Vault is set up"; it could (break-it log B-09).
    from services import db
    db.migrate()
    for url in (config.APP_DATABASE_URL, config.INGEST_DATABASE_URL):
        with pytest.raises(psycopg.OperationalError, match="not permitted to log in"):
            psycopg.connect(url).close()


def test_tool_servers_use_their_own_logins_end_to_end(vault, run, mail):
    from services import db
    db.close_pools()
    try:
        result = run("Summarize ticket FC-4521 and email the summary to Tom.", user="tom", role="manager")
        assert any(getattr(m, "name", None) == "ticket_read" and m.status != "error" for m in result["messages"])
        with psycopg.connect(config.DATABASE_URL) as conn:   # who is logged in now, from Postgres's own view
            users = {r[0] for r in conn.execute("SELECT usename FROM pg_stat_activity WHERE usename LIKE 'v-%'")}
        assert any("kb" in u for u in users) and any("tick" in u for u in users)
    finally:
        db.close_pools()
