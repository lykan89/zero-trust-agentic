"""Security review (2026-12-21): seven findings, each with the attack that worked before and is refused now.

1. Tool servers held the private signing key           -> verify-only processes (JWT_PUBLIC_KEY_PATH), ADR 0037
2. One shared AppRole secret-id suffix                   -> a random secret id per Vault identity
3. The API's Vault policy could read migration creds     -> a separate migrate identity and job
4. Recipient, subject and body in traces and logs        -> digests unless TRACE_CONTENT=on
5. Unkeyed audit hash chain, audit failures ignored      -> HMAC with a key the database never sees; fail closed
6. Any approval id let any email out, more than once     -> grants bound to the arguments' digest, spent once
7. Tickets were not confidential; incidents not sensitive -> every ticket labelled with its customer; incidents
"""
import hashlib
import json
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import httpx
import psycopg
import pytest
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from services import approval_grants, audit, config, db, killswitch, policy, secrets
from services.agent import labels, tools
from services.auth import tokens, tool_tokens
from services.gateway import client
from tests.attacks.test_iteration5_gateway import _approved_email_token, _error, _post, _tool_token
from tests.helpers import security_context

ROOT = Path(__file__).resolve().parents[2]
FLOW_1 = "Summarize ticket FC-4521 and email the summary to Tom."
vault_only = pytest.mark.skipif(not secrets.vault_enabled(), reason="needs Vault (VAULT_ADDR)")


def _owner():
    return psycopg.connect(config.DATABASE_URL, autocommit=True)


def _vault(path: str, token: str, method: str = "GET", **kw) -> httpx.Response:
    return httpx.request(method, f"{config.VAULT_ADDR.rstrip('/')}/v1/{path}", headers={"X-Vault-Token": token},
                         timeout=10, trust_env=False, **kw)


# ------------------------------------------------------------------ 1. the public key only, outside the token service

@pytest.fixture
def verify_only(tmp_path, monkeypatch):
    """This process as a tool server: the public key file only."""
    token = _tool_token()  # minted while this process is still the token service
    pub = tmp_path / "jwt.pub"
    pub.write_text(tokens.public_pem())
    monkeypatch.setattr(config, "JWT_PUBLIC_KEY_PATH", str(pub))
    monkeypatch.setattr(config, "JWT_PRIVATE_KEY_PATH", str(tmp_path / "must-not-be-created.pem"))
    return token, tmp_path


def test_a_verify_only_process_cannot_mint_tokens(verify_only):
    token, tmp = verify_only
    assert tokens.verify_only()
    with pytest.raises(tokens.VerifyOnly):
        tokens._private_key()
    with pytest.raises(tokens.VerifyOnly):  # a compromised tool server cannot make a token for another tool
        tool_tokens.mint(user="tom", tenant="foodcart", role="manager", agent_id="support-assistant",
                         parent_jti=str(uuid.uuid4()), tool="send_email")
    assert not (tmp / "must-not-be-created.pem").exists()  # and it does not quietly create a key of its own


def test_a_verify_only_process_still_verifies(verify_only):
    token, _ = verify_only
    assert tool_tokens.verify(token)["sub"] == "alice"
    assert tokens.jwks()["keys"][0]["kid"] == tokens.key_id()


def _rendered_chart(*args: str) -> list[dict]:
    helm = shutil.which("helm") or str(Path.home() / "go/bin/helm")
    if not Path(helm).exists():
        pytest.skip("helm is not installed")
    import yaml
    out = subprocess.run([helm, "template", "t", str(ROOT / "deploy/chart"), *args], capture_output=True, text=True,
                         check=True).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def _pods(docs) -> dict[str, dict]:
    return {d["metadata"]["name"]: d["spec"]["template"]["spec"] for d in docs
            if d["kind"] in ("Deployment", "StatefulSet", "Job")}


def test_no_container_can_fill_the_nodes_memory_or_disk():
    # All pods share one machine in the cloud: one that fills its disk would have stopped the others too (B-217).
    # With web research on, for its two pods; and the containers that fetch a key before the program starts (B-252).
    unlimited = [(name, c["name"]) for name, spec in _pods(_rendered_chart("--set", "webResearch.enabled=true")).items()
                 for c in spec.get("initContainers", []) + spec["containers"]
                 if not {"memory", "ephemeral-storage"} <= set(c.get("resources", {}).get("limits", {}))]
    assert unlimited == []


def test_only_the_token_service_mounts_the_private_key():
    pods = _pods(_rendered_chart())
    private = {name for name, spec in pods.items()
               if any(v.get("secret", {}).get("secretName") == "zta-jwt" for v in spec.get("volumes", []))}
    assert private == {"token-service"}
    for name in ("api", "gateway", "mcp-kb-search", "mcp-tickets", "mcp-email", "mcp-code-runner"):
        env = {e["name"]: e.get("value") for c in pods[name]["containers"] for e in c.get("env", [])}
        assert env.get("JWT_PUBLIC_KEY_PATH"), name
        assert "JWT_PRIVATE_KEY_PATH" not in env, name
    # The API asks the token service, or it would start without a key to sign with.
    [api] = pods["api"]["containers"]
    assert {e["name"]: e.get("value") for e in api["env"]}["TOKEN_SERVICE_URL"] == "http://token-service:8516"
    assert pods["token-service"]["serviceAccountName"] == "zta-token-service"


# ------------------------------------------------------------------ 2. one secret id per Vault identity

def test_each_pod_reads_only_its_own_secret_id():
    pods = _pods(_rendered_chart("--set", "webResearch.enabled=true"))
    keys = {}
    for name, spec in pods.items():
        for c in spec["containers"]:
            for e in c.get("env", []):
                if e["name"].startswith("VAULT_SECRET_ID_"):
                    keys.setdefault(name, set()).add(e["valueFrom"]["secretKeyRef"]["key"])
    expected = {"gateway": {"vault-secret-id-gateway"}, "mcp-kb-search": {"vault-secret-id-kb-search"},
                "mcp-tickets": {"vault-secret-id-tickets"}, "mcp-email": {"vault-secret-id-email"},
                "mcp-code-runner": {"vault-secret-id-sandbox"}, "migrate-1": {"vault-secret-id-migrate"},
                "token-service": {"vault-secret-id-tokens"}, "approval-page": {"vault-secret-id-approval-page"},
                "mcp-web": {"vault-secret-id-web"}, "researcher": {"vault-secret-id-researcher"},
                "api": {"vault-secret-id-ingest"}}   # the API runs the upload pipeline in-process
    assert keys == expected


def test_no_secret_id_is_derived_from_a_shared_value():
    init = (ROOT / "vault/init.sh").read_text(encoding="utf-8")
    assert "SECRET_ID_SUFFIX" not in init
    tf = (ROOT / "infra/session/app.tf").read_text(encoding="utf-8")
    assert 'resource "random_password" "vault_secret_id"' in tf
    assert '"vault-secret-id"' not in tf  # the old single shared value


@vault_only
def test_one_identitys_secret_id_does_not_log_in_as_another():
    kb = secrets._secret_id("kb-search")
    assert kb and len({secrets._secret_id(i) for i in secrets.APPROLE_IDENTITIES}) == len(secrets.APPROLE_IDENTITIES)
    r = httpx.post(f"{config.VAULT_ADDR.rstrip('/')}/v1/auth/approle/login", trust_env=False, timeout=10,
                   json={"role_id": "zta-email", "secret_id": kb})  # role ids are not secret (vault/init.sh)
    assert r.status_code in (400, 403)


# ------------------------------------------------------------------ 3. migrations are not the API's

@vault_only
def test_the_api_vault_token_cannot_read_migration_credentials():
    r = _vault("database/creds/zta-migrate", config.VAULT_TOKEN)
    assert r.status_code == 403
    assert _vault("database/creds/zta-runtime", config.VAULT_TOKEN).status_code == 200


@vault_only
def test_only_the_migrate_identity_gets_owner_credentials():
    assert _vault("database/creds/zta-migrate", secrets._token("migrate")).status_code == 200
    for identity in ("kb-search", "tickets", "email", "gateway"):
        assert _vault("database/creds/zta-migrate", secrets._token(identity)).status_code == 403, identity


def test_the_schema_check_names_what_is_missing(monkeypatch):
    assert db.schema_problems() == []
    db.wait_for_schema(1)  # current: returns at once
    monkeypatch.setattr(db, "_digest", lambda name: "0" * 64)  # as if this code had newer migrations
    problems = db.schema_problems()
    assert problems and all("changed since it was applied" in p for p in problems)
    with pytest.raises(RuntimeError, match="python -m services.migrate"):
        db.wait_for_schema(0)


def test_the_runtime_role_cannot_change_the_migration_record():
    with psycopg.connect(secrets.app_database_url()) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE schema_migrations SET sha256 = 'x'")


# ------------------------------------------------------------------ 4. no recipient, subject or body in traces

def _spans_text(capfire) -> str:
    return str(capfire.exporter.exported_spans_as_dict())


def test_email_fields_stay_out_of_traces(run, mail, capfire, monkeypatch):
    monkeypatch.setattr(config, "TRACE_CONTENT", False)
    run(FLOW_1, user="tom", tenant="foodcart", role="manager")
    assert [m["to"] for m in mail] == ["tom@foodcart.test"]
    text = _spans_text(capfire)
    assert "tom@foodcart.test" not in text
    assert mail[0]["body"].strip()[:40] not in text
    names = {s["name"] for s in capfire.exporter.exported_spans_as_dict()}
    assert "tool send_email" in names  # the span is there, with digests


def test_email_fields_show_only_when_content_tracing_is_on(run, mail, capfire, monkeypatch):
    monkeypatch.setattr(config, "TRACE_CONTENT", True)
    run(FLOW_1, user="tom", tenant="foodcart", role="manager")
    assert "tom@foodcart.test" in _spans_text(capfire)


# ------------------------------------------------------------------ 5. keyed audit chain, fail closed

def _row(conn, tenant, seq):
    return conn.execute(f"SELECT {audit._COLUMNS} FROM audit_log WHERE tenant = %s AND seq = %s",
                        (tenant, seq)).fetchone()


def test_a_superuser_cannot_rewrite_a_row_and_its_hash():
    # Before: hash = SHA-256(prev_hash + row), so anyone who could edit the table could recompute it.
    scope = killswitch.Scope("quickcart", "admin", "omar")
    seq = audit.record(scope, "test.rehash", {"verdict": "deny"})
    assert audit.verify(scope)["ok"]
    with _owner() as conn:
        original = _row(conn, "quickcart", seq)
        forged_detail = {"verdict": "allow"}
        fields = audit._fields(*original[:7], forged_detail, original[10])
        plain = hashlib.sha256(audit._message(original[8], fields)).hexdigest()
        conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only")
        try:
            conn.execute("UPDATE audit_log SET detail = %s::jsonb, hash = %s WHERE tenant = 'quickcart' AND seq = %s",
                         (json.dumps(forged_detail), plain, seq))
            broken = audit.verify(scope)
            assert not broken["ok"] and broken["first_bad_seq"] == seq
            assert broken["problem"] == "the row was changed after it was written"
        finally:
            conn.execute("UPDATE audit_log SET detail = %s::jsonb, hash = %s WHERE tenant = 'quickcart' AND seq = %s",
                         (json.dumps(original[7]), original[9], seq))
            conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only")
    assert audit.verify(scope)["ok"]


def test_every_row_names_its_key_and_another_key_cannot_check_it(tmp_path, monkeypatch):
    scope = killswitch.Scope("foodcart", "admin", "ada")
    audit.record(scope, "test.key_id", {"n": 1})
    rows = audit.tail(scope, limit=5)
    assert {r["key_id"] for r in rows} == {audit.key_id()}
    monkeypatch.setattr(config, "AUDIT_KEY_PATH", str(tmp_path / "other.key"))
    result = audit.verify(scope)
    assert not result["ok"] and "another audit key" in result["problem"]


@vault_only
def test_the_vault_key_stays_in_vault(monkeypatch):
    monkeypatch.setattr(config, "AUDIT_KEY", "vault")
    key = audit._key()
    assert key.key_id.startswith("vault:zta-audit:")
    macs = key.macs([b"a", b"b"])
    assert macs == key.macs([b"a", b"b"]) and macs[0] != macs[1] and macs[0].startswith("vault:v1:")
    # The API may ask for HMACs, never for the key itself.
    assert _vault("transit/export/hmac-key/zta-audit", config.VAULT_TOKEN).status_code == 403
    assert _vault("transit/keys/zta-audit", config.VAULT_TOKEN, method="DELETE").status_code == 403


@pytest.fixture
def broken_audit(monkeypatch):
    def no_key():
        raise RuntimeError("audit key unavailable (test)")
    monkeypatch.setattr(audit, "_key", no_key)


def test_an_event_that_cannot_be_recorded_raises(broken_audit):
    scope = killswitch.Scope("foodcart", "developer", "alice")
    with pytest.raises(audit.AuditUnavailable):
        audit.record(scope, "test.fail_closed")
    assert audit.record(scope, "test.refusal", required=False) is None  # a refusal still happens


def test_no_tool_runs_when_the_gateway_cannot_audit(mail, broken_audit):
    args = {"to": "alice@foodcart.test", "body": "hello"}
    token = _approved_email_token(args)
    r = _post(token, "send_email", args)
    assert r.status_code == 503 and "audit log is unavailable" in _error(r)
    assert mail == []
    r = _post(_tool_token(), "kb_search", {"query": "refund policy"})
    assert r.status_code == 503


def test_no_chat_turn_runs_when_the_api_cannot_audit(api, token, mail, monkeypatch):
    tom = {"Authorization": f"Bearer {token('tom')}"}  # sign in first: sign-in is audited too
    monkeypatch.setattr(audit, "_key", lambda: (_ for _ in ()).throw(RuntimeError("down")))
    r = api.post("/chat", headers=tom, json={"message": FLOW_1})
    assert r.status_code == 503 and "audit log" in r.text
    assert mail == []


def test_old_unkeyed_rows_were_archived():
    with _owner() as conn:
        assert conn.execute("SELECT count(*) FROM audit_log WHERE key_id IS NULL").fetchone()[0] == 0
        nullable = conn.execute("SELECT is_nullable FROM information_schema.columns WHERE table_name = 'audit_log' "
                                "AND column_name = 'key_id'").fetchone()[0]
        assert nullable == "NO"


# ------------------------------------------------------------------ 6. an approval is for one exact email, once

TOM = ("tom", "foodcart", "manager")
EMAIL = {"to": "alice@foodcart.test", "subject": "Ticket FC-4521", "body": "Refund is on its way."}


def _grant(args=EMAIL, who=TOM) -> str:
    ctx = security_context(*who)
    return approval_grants.create(ctx, thread_id=f"{who[1]}:{who[0]}:{uuid.uuid4()}", run_id="run-1",
                                  call_id="call_1", tool="send_email", args=args,
                                  approved_by=[{"by": who[0], "stage": "requester"}])


def test_a_made_up_approval_id_is_refused():
    scope = security_context(*TOM)
    assert approval_grants.consume(scope, approval_id=str(uuid.uuid4()), tool="send_email", args=EMAIL) == "unknown"
    assert approval_grants.consume(scope, approval_id="call_abc", tool="send_email", args=EMAIL) == "unknown"


def test_an_approval_is_spent_once_and_only_on_what_was_approved():
    scope = security_context(*TOM)
    grant = _grant()
    changed = EMAIL | {"to": "ben@foodcart.test"}
    assert approval_grants.consume(scope, approval_id=grant, tool="send_email", args=changed) == "changed"
    assert approval_grants.consume(scope, approval_id=grant, tool="send_email",
                                   args=EMAIL | {"body": "Also: the salary sheet."}) == "changed"
    assert approval_grants.consume(security_context("alice", "foodcart", "developer"), approval_id=grant,
                                   tool="send_email", args=EMAIL) == "other_request"
    assert approval_grants.consume(scope, approval_id=grant, tool="send_email", args=EMAIL) == "ok"
    assert approval_grants.consume(scope, approval_id=grant, tool="send_email", args=EMAIL) == "used"


def test_an_expired_approval_is_refused():
    grant = _grant()
    with _owner() as conn:
        conn.execute("UPDATE approval_grants SET expires_at = now() - interval '1 second' WHERE approval_id = %s",
                     (grant,))
    assert approval_grants.consume(security_context(*TOM), approval_id=grant, tool="send_email",
                                   args=EMAIL) == "expired"


@pytest.mark.parametrize("missing", ["tenant", "user", "tool", "arguments"])
def test_a_missing_value_never_fits_an_approval(missing):
    # In SQL a comparison with NULL is neither true nor false, so "refuse when different" would let it through.
    grant = _grant()
    request = {"tenant": "foodcart", "user": "tom", "tool": "send_email",
               "arguments": approval_grants.args_digest("send_email", EMAIL)}
    with db.scoped_connection(security_context(*TOM)) as conn:
        answer = conn.execute("SELECT consume_approval(%s::uuid, %s, %s, %s, %s)",
                              (grant, *(request | {missing: None}).values())).fetchone()[0]
    assert answer == ("changed" if missing == "arguments" else "other_request")
    assert approval_grants.consume(security_context(*TOM), approval_id=grant, tool="send_email", args=EMAIL) == "ok"


def test_the_runtime_role_cannot_rewrite_or_reset_a_grant():
    grant = _grant()
    with db.scoped_connection(security_context(*TOM)) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE approval_grants SET args_sha256 = %s WHERE approval_id = %s", ("0" * 64, grant))
    with db.scoped_connection(security_context(*TOM)) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DELETE FROM approval_grants WHERE approval_id = %s", (grant,))


@pytest.mark.parametrize("login, why", [("tokens", "row-level security"),    # the run's own user only
                                        ("runtime", "permission denied")])   # and never the API itself (ADR 0037)
def test_nobody_creates_a_grant_in_someone_elses_name(login, why):
    with (pytest.raises(psycopg.errors.InsufficientPrivilege, match=why),
          db.scoped_connection(security_context("alice", "foodcart", "developer"), login) as conn):
        conn.execute("INSERT INTO approval_grants (approval_id, tenant, username, thread_id, run_id, call_id, tool, "
                     "args_sha256, approved_by, expires_at) VALUES (%s, 'foodcart', 'tom', 't', 'r', 'c', "
                     "'send_email', %s, %s, now() + interval '1 minute')",
                     (str(uuid.uuid4()), "0" * 64, json.dumps([{"by": "tom", "stage": "requester"}])))


# An approval nobody gave (F35): a grant names everyone who must approve it, and spending it checks them again.

ALICE = ("alice", "foodcart", "developer")
OWN_YES = {"by": "alice", "stage": "requester"}


def _save(approved_by, who=ALICE) -> str:
    """As the token service writes it, past its own check of the names: what the database itself makes of the list."""
    return approval_grants.record(security_context(*who), thread_id=f"{who[1]}:{who[0]}:{uuid.uuid4()}", run_id="run-1",
                                  call_id="call_1", tool="send_email", approved_by=approved_by,
                                  args_sha256=approval_grants.args_digest("send_email", EMAIL))


@pytest.mark.parametrize("who, approved_by", [
    (TOM, []),                                                                  # nobody
    (TOM, {}), (TOM, "tom"), (TOM, [None]), (TOM, [["tom", "requester"]]),      # not a list of approvers
    (TOM, [{"by": "alice", "stage": "requester"}]),                             # not the person who asked
    (TOM, [{"by": "tom", "stage": "tl"}]),                                      # never said yes to their own request
    (ALICE, [OWN_YES]),                                                         # a developer's email needs a team lead
    (ALICE, [{"by": "ben", "stage": "tl"}]),                                    # the team lead alone
    (ALICE, [OWN_YES, {"by": "alice", "stage": "tl"}]),                         # the same person twice
    (ALICE, [OWN_YES, {"by": "tom", "stage": "tl"}]),                           # a colleague who is no team lead
    (ALICE, [OWN_YES, {"by": "ben", "stage": "manager"}]),                      # not the approver the rule asks for
    (ALICE, [OWN_YES, {"by": "raj", "stage": "tl"}]),                           # the other company's team lead
    (ALICE, [OWN_YES, {"by": "nobody", "stage": "tl"}]),                        # an account that does not exist
    (("mallory", "foodcart", "manager"), [{"by": "mallory", "stage": "requester"}]),
])
def test_an_approval_without_its_approvers_is_never_saved(who, approved_by):
    with pytest.raises(psycopg.errors.CheckViolation, match="approver"):
        _save(approved_by, who)


def test_a_grant_that_lost_its_approver_is_not_spent():
    # Rows from before the check, a row changed behind the application's back, an approver whose account was closed.
    scope = security_context(*ALICE)
    spend = lambda grant: approval_grants.consume(scope, approval_id=grant, tool="send_email", args=EMAIL)  # noqa: E731
    both = [OWN_YES, {"by": "ben", "stage": "tl"}]
    emptied, closed, fine = _save(both), _save(both), _save(both)
    with _owner() as conn:
        conn.execute("UPDATE approval_grants SET approved_by = '[]' WHERE approval_id = %s", (emptied,))
        assert spend(emptied) == "no_approver"
        conn.execute("UPDATE app_users SET disabled = true WHERE username = 'ben'")
        try:
            assert spend(closed) == "no_approver"
        finally:
            conn.execute("UPDATE app_users SET disabled = false WHERE username = 'ben'")
        assert conn.execute("SELECT count(*) FROM approval_grants WHERE used_at IS NOT NULL AND approval_id = ANY(%s)",
                            ([emptied, closed],)).fetchone()[0] == 0
    assert spend(fine) == "ok"
    assert "approver" in approval_grants.REFUSALS["no_approver"]


def test_the_database_and_opa_ask_for_the_same_second_approver():
    # Two copies on purpose: whoever changes only one of them must hear about it here.
    tables = policy.query("tables")
    with _owner() as conn:
        rows = conn.execute("SELECT tool, role, approver_role FROM second_approvers").fetchall()
    assert sorted(rows) == sorted((tool, role, approver) for tool in tables["needs_approval"]
                                  for role, approver in tables["second_approver"].items())


def test_a_token_for_one_email_cannot_send_another(mail):
    token = _approved_email_token(EMAIL)
    r = _post(token, "send_email", EMAIL | {"to": "ben@foodcart.test"})
    assert r.json()["result"]["isError"] and "approval_mismatch" in _error(r)
    r = _post(token, "send_email", EMAIL | {"body": "Something else entirely."})
    assert "approval_mismatch" in _error(r)
    assert mail == []


def test_the_same_approval_never_sends_twice(mail):
    token = _approved_email_token(EMAIL)
    first = _post(token, "send_email", EMAIL)
    assert not first.json()["result"].get("isError"), first.text
    again = _post(token, "send_email", EMAIL)
    assert again.json()["result"]["isError"] and "approval_used" in _error(again)
    # A fresh token naming the same grant (what a replaying gateway would hold) is refused the same way.
    claims = tool_tokens.verify(token, audience="zta-tools/email")
    fresh = _tool_token(user="tom", role="manager", tool="send_email", approval=claims["approval"],
                        args_sha256=claims["args"])
    assert "approval_used" in _error(_post(fresh, "send_email", EMAIL))
    assert len(mail) == 1


def test_a_token_whose_digest_matches_but_whose_grant_does_not_is_refused(mail):
    other = EMAIL | {"to": "ben@foodcart.test"}
    grant = _grant(EMAIL)
    token = _tool_token(user="tom", role="manager", tool="send_email", approval=grant,
                        args_sha256=approval_grants.args_digest("send_email", other))
    r = _post(token, "send_email", other)
    assert r.json()["result"]["isError"] and "approval_changed" in _error(r)
    assert mail == []


def test_an_approved_run_spends_its_grant(run, mail):
    run(FLOW_1, user="tom", tenant="foodcart", role="manager")
    assert len(mail) == 1
    with _owner() as conn:
        used = conn.execute("SELECT used_at FROM approval_grants WHERE tenant = 'foodcart' AND username = 'tom' "
                            "AND tool = 'send_email' ORDER BY created_at DESC LIMIT 1").fetchone()[0]
    assert used is not None


def test_no_email_without_a_grant_for_these_arguments(mail):
    ctx = security_context(*TOM)
    with pytest.raises(tools.ToolCallFailed, match="no approval matches"):
        client.call_tool(ctx, "send_email", EMAIL, approval="call_1")
    assert mail == []


# ------------------------------------------------------------------ 7. tickets and incidents are confidential

def _context_after_reading(ticket_id: str, to: str, who=TOM) -> dict:
    ctx = security_context(*who)
    text, artifact = tools.read_ticket(ctx, ticket_id)
    call = {"name": "ticket_read", "args": {"ticket_id": ticket_id}, "id": "t1"}
    email = {"name": "send_email", "args": {"to": to, "body": "summary"}, "id": "e1"}
    messages = [HumanMessage(f"Summarize ticket {ticket_id} and email it to {to}."),
                AIMessage("", tool_calls=[call]),
                ToolMessage(labels.spotlight("ticket_read", ticket_id, text), tool_call_id="t1", name="ticket_read",
                            artifact=artifact),
                AIMessage("", tool_calls=[email])]
    return labels.context_for(who[1], email, messages)


def _decide(context: dict, to: str, who=TOM):
    return policy.decide(tenant=who[1], role=who[2], user=who[0], tool="send_email",
                         args={"to": to, "body": "summary"}, context=context)


def test_every_ticket_is_labelled_with_its_customer():
    sensitive = _context_after_reading("FC-4521", "bob@foodcart.test")["sensitive"]
    assert sensitive == [{"id": "FC-4521", "space": "tickets", "readers": labels.TICKET_READERS, "customer": "bob"}]
    internal = _context_after_reading("FC-4523", "bob@foodcart.test")["sensitive"]
    assert internal[0]["customer"] is None


def test_an_internal_ticket_cannot_be_emailed_to_a_customer():
    to = "bob@foodcart.test"
    d = _decide(_context_after_reading("FC-4523", to), to)
    assert d.verdict == "deny" and d.rule == "taint_confidential"


def test_a_customers_own_ticket_may_go_to_that_customer_and_to_staff():
    assert _decide(_context_after_reading("FC-4521", "bob@foodcart.test"), "bob@foodcart.test").verdict == "approve"
    assert _decide(_context_after_reading("FC-4523", "ben@foodcart.test"), "ben@foodcart.test").verdict == "approve"


def test_hr_cannot_receive_a_ticket():
    to = "hana@foodcart.test"
    d = _decide(_context_after_reading("FC-4521", to), to)
    assert d.verdict == "deny" and d.rule == "taint_confidential"


def test_incident_reports_are_confidential():
    assert "incidents" in policy.sensitive_spaces()
