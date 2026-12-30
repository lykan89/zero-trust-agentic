"""One MCP server per tool, each with its own database login and Vault identity.

The plan gives every tool its own Vault database role, so no tool server can do what another may. These tests
take each identity in turn and try what the others may do.
"""
import json
import re
import time
import uuid

import httpx
import jwt
import psycopg
import pytest

from services import audit, config, db, killswitch, secrets
from services.a2a import researcher
from services.approval_grants import args_digest
from services.auth import agent_tokens, tokens, tool_tokens
from services.gateway import client as gateway_client
from services.kb.index import index_articles
from tests.helpers import USER_FOR, act_as, security_context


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
    for name in ("KB_SEARCH", "TICKETS", "EMAIL", "INGEST", "SANDBOX", "WEB", "RESEARCHER", "GATEWAY"):
        monkeypatch.setenv(f"VAULT_SECRET_ID_{name}", f"zta-{name.lower().replace('_', '-')}-dev-secret")
    secrets.forget()
    yield
    secrets.forget()


def _connect(login: str):
    conn = psycopg.connect(secrets.database_url(login))
    conn.execute("SELECT set_config('app.tenant_id', 'foodcart', false), set_config('app.role', 'manager', false), "
                 "set_config('app.user_id', 'tom', false), set_config('app.scope_proof', %s, false)",
                 (_proof(login),))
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
# The logins that aren't a tool server's had the same gap (findings 7 and 21 of the audit of 2026-12-24, B-148).
OTHERS = [("gateway", "kill_switches"), ("gateway", "audit_log"), ("researcher", "kill_switches"),
          ("researcher", "audit_log"), ("ingest", "kb_articles"), ("ingest", "kb_documents"),
          ("ingest", "ingest_quarantine"), ("ingest", "ingest_findings")]


def _say(conn, who, proof: str) -> None:
    conn.execute("SELECT set_config('app.tenant_id', %s, true), set_config('app.role', %s, true), "
                 "set_config('app.user_id', %s, true), set_config('app.scope_proof', %s, true)", (*who, proof))


def _read(conn, table: str, who=FOODCART, proof: str = "", column: str = "tenant") -> list:
    """What this login gets when it says it works for `who` and shows this proof."""
    with conn.transaction():
        _say(conn, who, proof)
        return [r[0] for r in conn.execute(f"SELECT DISTINCT {column} FROM {table}")]


NOTE_FOR = {"researcher": "web-researcher"}   # the only login whose notes have another name


def _proof(server: str, who=FOODCART, seconds: int = 60) -> str:
    """What the API puts into the tool token of a person whose sign-in it has checked."""
    return db.scope_proof(security_context(who[2], who[0], who[1]), NOTE_FOR.get(server, server), seconds)


@pytest.fixture
def rows_everywhere():
    """The demo data has no ticket comments, no article long enough for a second search section, no uploads and no
    kill switch: adds one of each per company. Gives the id of each company's upload."""
    docs = {who[0]: uuid.uuid4() for who in (FOODCART, QUICKCART)}
    for who in (FOODCART, QUICKCART):
        audit.record(security_context(who[2], who[0], who[1]), "test.scope")   # stays: the log is append-only
    with psycopg.connect(config.DATABASE_URL, autocommit=True) as conn:
        for tenant, doc in docs.items():
            conn.execute("INSERT INTO kb_documents (doc_id, tenant, space, uploader, title, kind, size_bytes, sha256, "
                         "trust_tier, status) VALUES (%s, %s, 'shared', 'test', 'x', 'markdown', 1, 'x', "
                         "'public_upload', 'deleted')", (doc, tenant))
            conn.execute("INSERT INTO ingest_quarantine (tenant, doc_id, chunk_id, ordinal, text, text_sha256, score, "
                         "reasons) VALUES (%s, %s, 'x', 0, 'held back', 'x', 1, '{x}')", (tenant, doc))
            conn.execute("INSERT INTO ingest_findings (tenant, doc_id, rule, count) VALUES (%s, %s, 'x', 1)",
                         (tenant, doc))
            conn.execute("INSERT INTO kill_switches (tenant, scope, username, reason, created_by, lifted_by, "
                         "lifted_at) VALUES (%s, 'user', 'nobody-here', 'test: scope', 'test', 'test', now())",
                         (tenant,))
        comments = [r[0] for r in conn.execute(
            "INSERT INTO ticket_comments (tenant, ticket_id, author, body) SELECT DISTINCT ON (tenant) tenant, id, "
            "customer, 'Any news' FROM tickets WHERE customer IS NOT NULL ORDER BY tenant, id RETURNING id").fetchall()]
        conn.execute("INSERT INTO kb_article_chunks (article_id, tenant, ordinal, embedding, embedding_model) "
                     "SELECT DISTINCT ON (tenant) id, tenant, 99, embedding, embedding_model FROM kb_articles "
                     "WHERE embedding IS NOT NULL ORDER BY tenant, id")
        try:
            yield docs
        finally:
            conn.execute("DELETE FROM kb_article_chunks WHERE ordinal = 99")
            conn.execute("DELETE FROM ticket_comments WHERE id = ANY(%s)", (comments,))
            conn.execute("DELETE FROM kill_switches WHERE reason = 'test: scope'")
            for table in ("ingest_findings", "ingest_quarantine", "kb_documents"):
                conn.execute(f"DELETE FROM {table} WHERE doc_id = ANY(%s)", (list(docs.values()),))


def _refused():
    return pytest.raises(psycopg.errors.InsufficientPrivilege, match="no valid scope proof")


@pytest.mark.parametrize("login, table", READERS + OTHERS)
def test_a_login_cannot_name_another_company(vault, rows_everywhere, login, table):
    with psycopg.connect(secrets.database_url(login), autocommit=True) as conn:
        for who in (QUICKCART, FOODCART):
            with _refused():
                _read(conn, table, who)                                          # it just says so
        assert _read(conn, table, FOODCART, _proof(login)) == ["foodcart"]
        assert _read(conn, table, QUICKCART, _proof(login)) == []                # with the proof of a foodcart request


@pytest.mark.parametrize("login, table", READERS + OTHERS)
def test_a_login_cannot_switch_company_in_the_middle_of_a_query(vault, rows_everywhere, login, table):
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


def test_postgres_cannot_merge_the_proof_with_what_the_login_says():
    # Written as "tenant = <the note's>", the rule was merged with "tenant = app.tenant_id": Postgres then compared the
    # two once, and the rows with app.tenant_id only (B-149). A function with SET is never unfolded into the query.
    with psycopg.connect(config.DATABASE_URL) as conn:
        rules = dict(conn.execute("SELECT tablename || '.' || policyname, qual FROM pg_policies "
                                  "WHERE policyname LIKE 'scope\\_proven%'").fetchall())
        assert len(rules) == len(READERS + OTHERS)
        written_out = [name for name, rule in rules.items() if not re.match(r"\w+_in_scope\(\( SELECT proven_", rule)]
        without_set = conn.execute("SELECT proname FROM pg_proc WHERE proname LIKE '%\\_in\\_scope' "
                                   "AND proconfig IS NULL").fetchall()
        assert (written_out, without_set) == ([], [])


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
        with psycopg.connect(config.DATABASE_URL) as conn, conn.transaction(force_rollback=True):
            # The older rules are the API's login's, which may not read these tables any more (B-312): lent for the test
            conn.execute("GRANT SELECT ON kb_articles, kb_article_chunks, tickets, ticket_comments TO zta_app")
            with act_as(conn, "zta_app"):
                _say(conn, who, "")
                expected = sorted(r[0] for r in conn.execute(f"SELECT DISTINCT {key} FROM {table}"))
        with psycopg.connect(secrets.database_url(login), autocommit=True) as conn:
            assert sorted(_read(conn, table, who, _proof(login, who), key)) == expected


def test_every_token_carries_the_proofs_its_servers_need():
    for tool in ("kb_search", "ticket_read", "send_email", "run_python"):
        claims = _token(tool)[1]
        assert _proven(claims["gateway_proof"], "gateway") == ["foodcart", "manager", "tom"]
        assert ("scope_proof" in claims) == (tool in ("kb_search", "ticket_read"))   # the others read no table
    delegation, claims = agent_tokens.mint(TOM, "web-researcher", "web_research",
                                           args_sha256=args_digest("research", QUESTION))
    assert _proven(claims["scope_proof"], "web-researcher") == ["foodcart", "manager", "tom"]
    token = tool_tokens.exchange_http(researcher.exchange_form(delegation))["access_token"]
    claims = jwt.decode(token, options={"verify_signature": False})
    assert _proven(claims["scope_proof"], "web") == ["foodcart", "manager", "tom"]
    assert _proven(claims["gateway_proof"], "gateway") == ["foodcart", "manager", "tom"]


# ----------------------------------------------------------------- the gateway, the researcher, uploads, the web count

TOM = security_context("tom", "foodcart", "manager")
QUESTION = {"question": "When does the metro in Pune run on Sundays?"}


def _token(tool: str, ctx=TOM, args: dict | None = None) -> tuple[str, dict]:
    return tool_tokens.mint(user=ctx.user, tenant=ctx.tenant, role=ctx.role, agent_id="support-assistant",
                            parent_jti=str(ctx.token_id), tool=tool,
                            args_sha256=None if args is None else args_digest(tool, args))


def _proven(proof: str, server: str) -> list[str]:
    """What Postgres reads from a proof."""
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("SELECT set_config('app.scope_proof', %s, true)", (proof,))
        return conn.execute("SELECT proven_scope(%s)", (server,)).fetchone()[0]


INSERTS = {
    "audit_log": "INSERT INTO audit_log (tenant, seq, at, actor, event, prev_hash, hash, key_id) "
                 "VALUES (%(tenant)s, 1000000000, now(), %(user)s, 'gateway.decision', 'x', 'x', 'x')",
    "kb_articles": "INSERT INTO kb_articles (id, tenant, space, title, body, visible_to, trust_tier) "
                   "VALUES ('kb-x-scope', %(tenant)s, 'shared', 'x', 'x', '{manager}', 'public_upload')",
    "kb_documents": "INSERT INTO kb_documents (doc_id, tenant, space, uploader, title, kind, size_bytes, sha256, "
                    "trust_tier, status) VALUES (gen_random_uuid(), %(tenant)s, 'shared', %(user)s, 'x', 'markdown', "
                    "1, 'x', 'public_upload', 'indexed')",
    "ingest_findings": "INSERT INTO ingest_findings (tenant, doc_id, rule, count) VALUES (%(tenant)s, "
                       "%(doc)s, 'x', 1)",
}


def _write(conn, table: str, who, proof: str, docs: dict | None = None) -> int:
    """Adds one row for `who`, which is taken back at once. Returns how many rows it was."""
    with conn.transaction(force_rollback=True):
        _say(conn, who, proof)
        row = {"tenant": who[0], "user": who[2], "doc": (docs or {}).get(who[0])}
        return conn.execute(INSERTS[table], row).rowcount


@pytest.mark.parametrize("login, table", [("gateway", "audit_log"), ("researcher", "audit_log"),
                                          ("ingest", "kb_articles"), ("ingest", "kb_documents"),
                                          ("ingest", "ingest_findings")])
def test_a_login_cannot_write_into_another_company(vault, rows_everywhere, login, table):
    with psycopg.connect(secrets.database_url(login), autocommit=True) as conn:
        with _refused():
            _write(conn, table, QUICKCART, "", rows_everywhere)
        with pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security"):
            _write(conn, table, QUICKCART, _proof(login), rows_everywhere)      # it serves a foodcart request
        assert _write(conn, table, FOODCART, _proof(login), rows_everywhere) == 1


def test_the_upload_login_cannot_change_or_empty_another_company(vault, rows_everywhere):
    changes = ("DELETE FROM kb_articles", "UPDATE kb_documents SET status = 'deleted'",
               "UPDATE ingest_quarantine SET status = 'restored'")
    with psycopg.connect(secrets.database_url("ingest"), autocommit=True) as conn:
        for sql in changes:
            with conn.transaction(force_rollback=True):
                _say(conn, QUICKCART, _proof("ingest"))
                assert conn.execute(sql).rowcount == 0


def test_the_static_upload_login_needs_a_proof_too(rows_everywhere):
    # Without Vault (fault F10 mode) the upload login is the group role itself, with a fixed password.
    with psycopg.connect(config.DATABASE_URL) as conn, act_as(conn, "zta_ingest"), _refused():
        _read(conn, "ingest_quarantine", QUICKCART)


@pytest.mark.parametrize("login", ["gateway", "researcher"])
def test_an_audit_row_names_the_person_the_request_is_for(vault, login):
    with (psycopg.connect(secrets.database_url(login), autocommit=True) as conn,
          pytest.raises(psycopg.errors.InsufficientPrivilege, match="row-level security")):
        _write(conn, "audit_log", ("foodcart", "manager", "ben"), _proof(login))


@pytest.mark.parametrize("login", ["gateway", "researcher"])
def test_who_only_adds_audit_rows_reads_no_more_than_the_chain_needs(vault, login):
    with psycopg.connect(secrets.database_url(login), autocommit=True) as conn:
        for column in ("actor", "event", "detail", "thread_id"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege, match="permission denied"):
                _read(conn, "audit_log", FOODCART, _proof(login), column)


def test_a_web_search_counts_for_the_company_in_the_proof(vault, web):
    used = "SELECT tenant, used FROM web_search_days ORDER BY tenant"
    with (psycopg.connect(secrets.database_url("web"), autocommit=True) as conn,
          psycopg.connect(config.DATABASE_URL, autocommit=True) as owner):
        with _refused(), conn.transaction():
            _say(conn, QUICKCART, "")
            conn.execute("SELECT take_web_search(10)")
        with conn.transaction():
            _say(conn, QUICKCART, _proof("web"))                                    # says quickcart, serves foodcart
            assert conn.execute("SELECT take_web_search(10)").fetchone() == (True,)
        assert owner.execute(used).fetchall() == [("foodcart", 1)]
        owner.execute("INSERT INTO web_search_days SELECT t, current_date - 40, 5 FROM unnest(%s::text[]) t",
                      ([FOODCART[0], QUICKCART[0]],))
        with conn.transaction():
            _say(conn, FOODCART, _proof("web"))
            conn.execute("SELECT take_web_search(10)")
        assert owner.execute(used).fetchall() == [("foodcart", 2), ("quickcart", 5)]   # clears its own old days only
        with pytest.raises(psycopg.errors.UndefinedFunction):
            conn.execute("SELECT take_web_search('quickcart', 10)")                 # the old way to name one


@pytest.fixture
def as_process(vault, monkeypatch):
    """This process logs in to Vault and Postgres as the gateway or the researcher does in a process of its own."""
    def become(identity: str) -> None:
        monkeypatch.setattr(config, "VAULT_IDENTITY", identity)
        db.close_pools()
    db.close_pools()
    yield become
    db.close_pools()


def _call(token: str, tool: str, arguments: dict) -> httpx.Response:
    # The gateway that runs in this process already: a second one would stop the tool servers they share.
    headers, body = gateway_client.request_for(tool, arguments)
    return httpx.post(gateway_client.gateway_url(), headers=headers | {"Authorization": f"Bearer {token}"}, json=body,
                      timeout=30, trust_env=False)


def test_the_gateway_does_its_work_with_its_own_login(as_process):
    token, claims = _token("ticket_read", args={"ticket_id": "FC-4521"})
    without = jwt.encode({k: v for k, v in claims.items() if k != "gateway_proof"}, tokens._private_key(),
                         algorithm=tokens.ALGORITHM)
    ada, ben = security_context("ada", "foodcart", "admin"), security_context("ben", "foodcart", "tl")
    stopped = _token("ticket_read", ben)[0]
    as_process("gateway")
    r = _call(token, "ticket_read", {"ticket_id": "FC-4521"})
    assert r.status_code == 200 and not r.json()["result"].get("isError"), r.text
    r = _call(without, "ticket_read", {"ticket_id": "FC-4521"})
    assert r.status_code >= 500 and "FC-4521" not in r.text   # it can't read a kill switch, nor record the call (503)
    as_process("api")
    assert audit.tail(TOM, 1)[0]["detail"]["token"] == claims["jti"] and audit.verify(TOM)["ok"]
    kill = killswitch.press(ada, scope="user", user="ben", reason="test: gateway login")
    try:
        as_process("gateway")
        r = _call(stopped, "ticket_read", {"ticket_id": "FC-4521"})
        assert r.status_code == 403 and "kill switch" in r.text
    finally:
        as_process("api")
        killswitch.lift(ada, kill["id"])


def test_the_researcher_does_its_work_with_its_own_login(as_process, monkeypatch):
    token, claims = agent_tokens.mint(TOM, "web-researcher", "web_research",
                                      args_sha256=args_digest("research", QUESTION))
    monkeypatch.setattr(researcher, "_search", lambda *a: ([], {}))
    body = {"jsonrpc": "2.0", "id": "1", "method": "SendMessage",
            "params": {"message": {"messageId": "1", "role": "ROLE_USER", "parts": [{"text": QUESTION["question"]}]}}}
    as_process("researcher")
    reply = json.loads(researcher._work(token, body, exchange=None).body)
    assert reply["result"]["task"]["status"]["state"] == "TASK_STATE_COMPLETED"
    as_process("api")
    row = audit.tail(TOM, 1)[0]
    assert row["event"] == "a2a.task" and row["detail"]["token"] == claims["jti"] and audit.verify(TOM)["ok"]


# ----------------------------------------------------------------- the API's own login reads no article, no ticket text
# B-312: it names its company itself, so whoever took over the API could read both companies' salary sheets. It never
# needed them: with Vault on, articles and tickets are read by the tool servers, each with its own login.

@pytest.mark.parametrize("who", [FOODCART, QUICKCART])
@pytest.mark.parametrize("sql", [
    "SELECT body FROM kb_articles", "SELECT title FROM kb_articles", "SELECT count(*) FROM kb_articles",
    "SELECT embedding FROM kb_article_chunks", "SELECT body FROM tickets", "SELECT * FROM tickets",
    "SELECT body FROM ticket_comments", "SELECT author FROM ticket_comments"])
def test_the_apis_login_reads_no_article_and_no_ticket_text(vault, sql, who):
    db.migrate()
    with psycopg.connect(secrets.database_url("runtime")) as conn, conn.transaction():
        _say(conn, who, "")
        with pytest.raises(psycopg.errors.InsufficientPrivilege), conn.transaction():
            conn.execute(sql)


def test_the_indexer_gives_the_apis_login_nothing_back(vault):
    # It runs seed/015 again, which grants the article pieces to the API's login.
    index_articles()
    with psycopg.connect(config.DATABASE_URL) as conn:
        for table in ("kb_articles", "kb_article_chunks"):
            may = conn.execute("SELECT has_table_privilege('zta_app', %s, 'SELECT')", (table,)).fetchone()[0]
            assert not may, table


def test_the_apis_login_still_lists_tickets_and_adds_comments(vault):
    db.migrate()
    with psycopg.connect(secrets.database_url("runtime")) as conn, conn.transaction(force_rollback=True):
        _say(conn, FOODCART, "")
        listed = conn.execute("SELECT id, title, status FROM tickets WHERE tenant = 'foodcart'").fetchall()
        assert "FC-4521" in {r[0] for r in listed}
        assert conn.execute("INSERT INTO ticket_comments (tenant, ticket_id, author, body) VALUES "
                            "('foodcart', 'FC-4521', 'tom', 'hello') RETURNING id, created_at").fetchone()[0]


def test_without_vault_the_shared_login_keeps_the_rights_that_the_tool_servers_need(monkeypatch):
    # Then kb-search and tickets have no login of their own (fault F10, only on a developer's computer).
    # Every migration grants them again first (seed/005, 008, 015), so the rights follow the setting.
    monkeypatch.setattr(config, "VAULT_ADDR", "")
    tables = ("kb_articles", "kb_article_chunks", "tickets", "ticket_comments")
    with psycopg.connect(config.DATABASE_URL) as conn, conn.transaction(force_rollback=True):
        conn.execute(f"GRANT SELECT ON {', '.join(tables)} TO zta_app")
        db.limit_the_apis_login(conn)
        for table in tables:
            assert conn.execute("SELECT has_table_privilege('zta_app', %s, 'SELECT')", (table,)).fetchone()[0], table
