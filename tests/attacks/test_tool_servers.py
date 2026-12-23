"""One MCP server per tool, each with its own database login and Vault identity.

The plan gives every tool its own Vault database role, so no tool server can do what another may. These tests
take each identity in turn and try what the others may do.
"""
import json
import time

import httpx
import psycopg
import pytest

from services import config, db, secrets
from services.auth import tool_tokens
from tests.helpers import USER_FOR, security_context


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
                 "set_config('app.user_id', 'tom', false), set_config('app.scope_proof', %s, false)",
                 (db.scope_proof(security_context("tom", "foodcart", "manager"), login, 60),))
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
    db.migrate()
    for url in (config.APP_DATABASE_URL, config.INGEST_DATABASE_URL):
        with pytest.raises(psycopg.OperationalError, match="not permitted to log in"):
            psycopg.connect(url).close()


def test_tool_servers_use_their_own_logins_end_to_end(vault, run, mail):
    db.close_pools()
    try:
        result = run("Summarize ticket FC-4521 and email the summary to Tom.", user="tom", role="manager")
        assert any(getattr(m, "name", None) == "ticket_read" and m.status != "error" for m in result["messages"])
        with psycopg.connect(config.DATABASE_URL) as conn:   # who is logged in now, from Postgres's own view
            users = {r[0] for r in conn.execute("SELECT usename FROM pg_stat_activity WHERE usename LIKE 'v-%'")}
        assert any("kb" in u for u in users) and any("tick" in u for u in users)
    finally:
        db.close_pools()


# ----------------------------------------------------------------- a tool login sees one company, not the one it names
# F36: row-level security believed what the login said about itself (app.tenant_id), and every login may set that. So
# a taken-over tickets server could read the other company's tickets.

FOODCART = ("foodcart", "manager", "tom")
QUICKCART = ("quickcart", "manager", "murray")
READERS = [("tickets", "tickets"), ("tickets", "ticket_comments"), ("kb-search", "kb_articles"),
           ("kb-search", "kb_article_chunks")]


def _say(conn, who, proof: str) -> None:
    conn.execute("SELECT set_config('app.tenant_id', %s, true), set_config('app.role', %s, true), "
                 "set_config('app.user_id', %s, true), set_config('app.scope_proof', %s, true)", (*who, proof))


def _read(conn, table: str, who=FOODCART, proof: str = "", column: str = "tenant") -> list:
    """What this login gets when it says it works for `who` and shows this proof."""
    with conn.transaction():
        _say(conn, who, proof)
        return [r[0] for r in conn.execute(f"SELECT DISTINCT {column} FROM {table}")]


def _proof(server: str, who=FOODCART, seconds: int = 60) -> str:
    """What the API puts into the tool token of a person whose sign-in it has checked."""
    return db.scope_proof(security_context(who[2], who[0], who[1]), server, seconds)


@pytest.fixture
def rows_everywhere():
    """The demo data has no ticket comments and no article long enough for a second search section: adds one of each
    per company."""
    with psycopg.connect(config.DATABASE_URL, autocommit=True) as conn:
        comments = [r[0] for r in conn.execute(
            "INSERT INTO ticket_comments (tenant, ticket_id, author, body) SELECT DISTINCT ON (tenant) tenant, id, "
            "customer, 'Any news' FROM tickets WHERE customer IS NOT NULL ORDER BY tenant, id RETURNING id").fetchall()]
        conn.execute("INSERT INTO kb_article_chunks (article_id, tenant, ordinal, embedding, embedding_model) "
                     "SELECT DISTINCT ON (tenant) id, tenant, 99, embedding, embedding_model FROM kb_articles "
                     "WHERE embedding IS NOT NULL ORDER BY tenant, id")
        try:
            yield
        finally:
            conn.execute("DELETE FROM kb_article_chunks WHERE ordinal = 99")
            conn.execute("DELETE FROM ticket_comments WHERE id = ANY(%s)", (comments,))


def _refused():
    return pytest.raises(psycopg.errors.InsufficientPrivilege, match="no valid scope proof")


@pytest.mark.parametrize("login, table", READERS)
def test_a_tool_login_cannot_name_another_company(vault, rows_everywhere, login, table):
    with psycopg.connect(secrets.database_url(login), autocommit=True) as conn:
        for who in (QUICKCART, FOODCART):
            with _refused():
                _read(conn, table, who)                                          # it just says so
        assert _read(conn, table, FOODCART, _proof(login)) == ["foodcart"]
        assert _read(conn, table, QUICKCART, _proof(login)) == []                # with the proof of a foodcart request


@pytest.mark.parametrize("login, table", READERS)
def test_a_tool_login_cannot_switch_company_in_the_middle_of_a_query(vault, rows_everywhere, login, table):
    # Postgres looks at the proof once per query, and at app.tenant_id again for every row.
    with psycopg.connect(secrets.database_url(login)) as conn:
        begin = lambda: _say(conn, FOODCART, _proof(login))   # noqa: E731
        begin()
        rows = conn.execute(f"SELECT DISTINCT tenant FROM {table} WHERE set_config('app.tenant_id', 'quickcart', true) "
                            "= 'quickcart'").fetchall()
        assert ("quickcart",) not in rows
        conn.rollback()
        begin()
        conn.execute(f"DECLARE slow CURSOR FOR SELECT tenant FROM {table}")
        rows = conn.execute("FETCH 1 FROM slow").fetchall()
        conn.execute("SET LOCAL app.tenant_id = 'quickcart'")
        assert set(rows + conn.execute("FETCH ALL FROM slow").fetchall()) == {("foodcart",)}


def test_two_proofs_do_not_add_up(vault):
    # A taken-over server that serves a foodcart manager and a quickcart customer at the same time sees what each of
    # them sees, not quickcart as a manager.
    sofia, murray = ("quickcart", "customer", "sofia"), QUICKCART
    with psycopg.connect(secrets.database_url("kb-search"), autocommit=True) as conn:
        articles = lambda who, proof: _read(conn, "kb_articles", who, proof, "id")   # noqa: E731
        hers = articles(sofia, _proof("kb-search", sofia))
        assert hers and set(hers) < set(articles(murray, _proof("kb-search", murray)))
        assert set(articles(murray, _proof("kb-search", sofia))) <= set(hers)        # her proof, a manager's role
        assert articles(("quickcart", "manager", "tom"), _proof("kb-search")) == []  # tom's proof, her company


def test_a_scope_proof_cannot_be_made_changed_or_kept(vault):
    good = _proof("tickets")
    note, mac = good.split(".")
    other = _proof("tickets", QUICKCART).split(".")[0]
    later = json.dumps(json.loads(bytes.fromhex(note))[:4] + [int(time.time()) + 3000]).encode().hex()
    old = _proof("tickets", seconds=1)
    time.sleep(2.1)
    with psycopg.connect(secrets.database_url("tickets"), autocommit=True) as conn:
        assert _read(conn, "tickets", FOODCART, good) == ["foodcart"]
        for bad in ("", "x", note, f"{note}.", f"{note}.{'0' * 64}", f"{other}.{mac}", f"{later}.{mac}", f"{good}0",
                    _proof("kb-search"),                                             # made for another server
                    old):                                                            # its time is up
            with _refused():
                _read(conn, "tickets", FOODCART, bad)
        for sql in ("SELECT scope_proof('quickcart', 'manager', 'murray', 'tickets', 60)", "SELECT scope_mac('x')",
                    "SELECT key FROM scope_proof_key"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="permission denied"):
                conn.execute(sql)
    with (pytest.raises(psycopg.errors.InsufficientPrivilege, match="permission denied"),
          db.runtime_connection() as conn):   # the API asks for a proof; it never sees the key
        conn.execute("SELECT key FROM scope_proof_key")


@pytest.mark.parametrize("who", [(tenant, role, user) for (tenant, role), user in sorted(USER_FOR.items())],
                         ids=lambda who: who[2])
def test_the_proven_rules_and_the_older_ones_show_the_same_rows(vault, rows_everywhere, who):
    # seed/020 repeats the rules of 006 and 007 for the two tool logins. Were they to differ, people would miss
    # articles or tickets without any error.
    for login, table in READERS:
        key = "id" if table != "kb_article_chunks" else "article_id"
        with db.scoped_connection(security_context(who[2], who[0], who[1])) as conn:
            expected = sorted(r[0] for r in conn.execute(f"SELECT DISTINCT {key} FROM {table}"))
        with psycopg.connect(secrets.database_url(login), autocommit=True) as conn:
            assert sorted(_read(conn, table, who, _proof(login, who), key)) == expected


def test_only_the_two_reading_servers_get_a_proof():
    for tool, role in (("kb_search", "manager"), ("ticket_read", "manager"), ("send_email", "manager"),
                       ("run_python", "manager")):
        _, claims = tool_tokens.mint(user="tom", tenant="foodcart", role=role, agent_id="support-assistant",
                                     parent_jti="x", tool=tool)
        assert ("scope_proof" in claims) == (tool in ("kb_search", "ticket_read"))
