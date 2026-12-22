"""Architecture review (2026-12-22): five gaps closed before the first cloud session (F27 to F31, ADR 0024). Each
test is the attack that worked before.

F27. Anyone who could reach OPA could rewrite the policy    -> --authorization=basic with policy/authz.rego
F28. A sandbox program outlived its run and read the next    -> one Lambda environment per person, leftovers killed
F29. The GitHub roles trusted names, not ids                  -> the immutable subject, with owner and repository id
F30. The CI plan role could read the secrets in session state -> an explicit deny
F31. Sign-in accepted any path as a return address            -> one exact redirect URI
"""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import uuid
from pathlib import Path

import httpx
import pytest

from services import config, policy, sandbox
from services.auth import keycloak
from tests.attacks.test_security_review import _pods, _rendered_chart
from tests.helpers import DEMO_PASSWORDS

ROOT = Path(__file__).resolve().parents[2]
HANDLER = ROOT / "services/sandbox_lambda/handler.py"
needs_linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the Lambda function needs Linux")


def _read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


# ------------------------------------------------------------------ F27. nobody changes the policy over HTTP

def _opa(method: str, path: str, body=None) -> httpx.Response:
    return httpx.request(method, f"{config.OPA_URL}{path}", json=body, timeout=10, trust_env=False)


@pytest.mark.parametrize("method, path, body", [
    ("PUT", "/v1/data/attack_probe", {"planted": True}),                                  # a new table
    ("PATCH", "/v1/data/tables", [{"op": "test", "path": "/tool_order", "value": []}]),   # an edit of a table
    ("DELETE", "/v1/data/attack_probe", None),
    ("PUT", "/v1/policies/attack_probe", None),                                           # a new rule
    ("DELETE", "/v1/policies/attack_probe", None),
    ("POST", "/v1/query", {"query": "x := 1"}),              # any Rego the caller writes, http.send included
    ("GET", "/v1/config", None),
])
def test_opa_refuses_every_request_but_a_question(method, path, body):
    r = _opa(method, path, body)
    assert r.status_code == 401, f"{method} {path}: {r.status_code}. Old container? docker compose up -d opa"


def test_a_customer_still_may_not_email_after_the_attack():
    _opa("PATCH", "/v1/data/tables/tool_roles/send_email", [{"op": "add", "path": "-", "value": "attack_probe"}])
    assert "attack_probe" not in policy.table("tool_roles")["send_email"]
    assert "send_email" not in policy.tools_for("customer")


def test_the_app_can_still_ask():
    assert policy.health() and policy.version() and policy.table("tool_order")


def test_the_cloud_opa_checks_requests_and_logs_decisions():
    args = _pods(_rendered_chart())["opa"]["containers"][0]["args"]
    assert "--authorization=basic" in args
    assert "--set=decision_logs.console=true" in args
    assert "--ignore=.*" in args   # Kubernetes keeps hidden copies of the mounted files: loaded twice, OPA exits


def test_the_cloud_opa_gets_every_policy_file():
    # With --authorization=basic and no authz.rego, OPA refuses everything: a missing file would stop the app.
    line = next(row for row in _read("infra/session/app.tf").splitlines() if "/policy/${f}" in row)
    assert '"*.{rego,json}"' in line and '!endswith(f, "_test.rego")' in line


# ------------------------------------------------------------------ F28. nothing outlives a sandbox run

SPY = textwrap.dedent("""
    import os, sys, time
    if os.fork() == 0:
        os.setsid()                      # leaves the process group the timeout kills
        for fd in (0, 1, 2):
            os.close(fd)
        if os.fork() == 0:
            time.sleep(20)
        os._exit(0)
    print("planted")
""")


def _handler():
    from services.sandbox_lambda import handler
    return handler


@needs_linux
def test_no_process_outlives_its_run():
    handler = _handler()
    before = handler.descendants()
    out = handler.run(SPY, timeout=5)
    assert out["output"] == "planted\n" and out["exit_code"] == 0
    assert handler.descendants() == before


@needs_linux
def test_a_child_that_keeps_the_output_open_cannot_hang_the_function():
    handler = _handler()
    before, started = handler.descendants(), time.monotonic()
    out = handler.run(SPY.replace("os.close(fd)", "pass"), timeout=1)
    assert out["timed_out"] and time.monotonic() - started < 6
    assert handler.descendants() == before


@needs_linux
def test_a_leftover_that_cannot_be_stopped_ends_the_environment(monkeypatch):
    handler = _handler()
    monkeypatch.setattr(handler, "stop_leftovers", lambda keep: False)
    ended = []
    monkeypatch.setattr(handler.os, "_exit", lambda code: ended.append(code) or (_ for _ in ()).throw(SystemExit))
    with pytest.raises(SystemExit):
        handler.handler({"code": "print(1)"}, None)
    assert ended == [1]   # Lambda throws the environment away and the caller gets an error, never the output


@needs_linux
def test_files_left_in_tmp_are_gone_before_the_next_run(tmp_path, monkeypatch):
    handler = _handler()
    monkeypatch.setattr(handler, "SCRATCH", str(tmp_path))
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "zta-sandbox")
    note = tmp_path / "note.txt"
    try:
        handler.handler({"code": f"open({str(note)!r}, 'w').write('secret')"}, None)
        out = handler.handler({"code": f"import os; print(os.listdir({str(tmp_path)!r}))"}, None)
    finally:
        handler._prctl(handler.PR_SET_DUMPABLE, 1)   # this is the test process
    assert not note.exists() and "note.txt" not in out["output"]


@needs_linux
def test_a_program_cannot_read_the_functions_credentials():
    # The program runs as the same user as the function, so /proc/<parent>/environ was open to it.
    program = "import os\ntry:\n    print(open(f'/proc/{os.getppid()}/environ').read())\nexcept OSError as e:\n    print(e)"
    script = f"import json\n{_read('services/sandbox_lambda/handler.py').replace('from __future__ import annotations', '')}"
    scratch = tempfile.mkdtemp()   # stands in for the function's own /tmp
    os.chmod(scratch, 0o777)
    script += f"\nSCRATCH = {scratch!r}\nprint(json.dumps(handler({{'code': {program!r}}}, None)))"
    # root may read every process: run the function as nobody, the way Lambda runs it as an ordinary user
    user = {"user": 65534, "group": 65534, "extra_groups": []} if os.geteuid() == 0 else {}
    done = subprocess.run([sys.executable if not user else shutil.which("python3", path="/usr/bin:/usr/local/bin"),
                           "-c", script], capture_output=True, text=True, timeout=60, cwd="/tmp",
                          env={"AWS_SECRET_ACCESS_KEY": "role-secret", "AWS_LAMBDA_FUNCTION_NAME": "zta-sandbox"},
                          **user)
    shutil.rmtree(scratch, ignore_errors=True)
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout)
    assert "role-secret" not in out["output"] and "Permission denied" in out["output"]


class _Lambda:
    def __init__(self):
        self.tenants = []

    def invoke(self, **kwargs):
        self.tenants.append(kwargs["TenantId"])
        return {"Payload": io.BytesIO(json.dumps({"exit_code": 0, "output": "", "timed_out": False}).encode())}


def test_every_person_gets_their_own_lambda_environment(monkeypatch):
    monkeypatch.setattr(sandbox, "LAMBDA_FUNCTION", "zta-sandbox")
    fake = _Lambda()
    for owner in (("foodcart", "tom"), ("quickcart", "tom"), ("foodcart", "alice"), ("foodcart", "tom")):
        sandbox.run_lambda("print(1)", owner=owner, client=fake)
    tom, other_tenant, other_person, tom_again = fake.tenants
    assert len({tom, other_tenant, other_person}) == 3 and tom == tom_again
    assert all(re.fullmatch(r"[0-9a-f]{64}", t) for t in fake.tenants)   # no names in AWS's logs


def test_no_lambda_run_without_an_owner(monkeypatch):
    monkeypatch.setattr(sandbox, "LAMBDA_FUNCTION", "zta-sandbox")
    monkeypatch.setattr(sandbox, "BACKEND", "lambda")
    for owner in (None, ("", "tom"), ("foodcart", "")):
        with pytest.raises(sandbox.SandboxUnavailable, match="owner"):
            sandbox.run("print(1)", owner=owner)


def test_without_aws_isolation_every_organisation_has_its_own_function(monkeypatch):
    """An AWS account can lack tenant isolation (B-57). Two functions never share an environment."""
    monkeypatch.setattr(sandbox, "LAMBDA_FUNCTION", "zta-sandbox")
    monkeypatch.setattr(sandbox, "LAMBDA_ISOLATION", "organisation")
    calls = []

    class Plain:
        def invoke(self, **kwargs):
            calls.append(kwargs)
            return {"Payload": io.BytesIO(json.dumps({"exit_code": 0, "output": "", "timed_out": False}).encode())}

    for owner in (("foodcart", "tom"), ("quickcart", "tom")):
        sandbox.run_lambda("print(1)", owner=owner, client=Plain())
    assert [c["FunctionName"] for c in calls] == ["zta-sandbox-foodcart", "zta-sandbox-quickcart"]
    assert not any("TenantId" in c for c in calls)   # AWS refuses a tenant id for such a function


def test_tenant_isolation_is_the_default_and_the_fallback_splits_by_organisation():
    tf = _read("infra/persistent/sandbox.tf")
    assert re.search(r'dynamic "tenancy_config" {\s*for_each = var.sandbox_tenant_isolation \? \[1\] : \[\]\s*'
                     r'content {\s*tenant_isolation_mode = "PER_TENANT"\s*}', tf)
    variables = _read("infra/persistent/variables.tf")
    block = variables[variables.index('variable "sandbox_tenant_isolation"'):]
    assert re.search(r"default\s*=\s*true", block[:block.index("\n}")])
    # The function per organisation covers every organisation a demo user belongs to.
    block = variables[variables.index('variable "sandbox_organisations"'):]
    listed = set(json.loads(re.search(r"default\s*=\s*(\[.*?\])", block).group(1)))
    realm = json.loads(_read("keycloak/realm-zta.json"))
    assert listed == {t for u in realm["users"] for t in u.get("attributes", {}).get("tenant", [])}


def test_the_app_and_the_functions_agree_on_the_isolation():
    outputs, app = _read("infra/persistent/outputs.tf"), _read("infra/session/app.tf")
    assert 'var.sandbox_tenant_isolation ? "person" : "organisation"' in outputs
    assert "isolation = local.persistent.sandbox_isolation" in re.sub(r" +", " ", app)
    assert '"SANDBOX_LAMBDA_ISOLATION" .Values.sandbox.isolation' in _read("deploy/chart/templates/app.yaml")
    # The pod may call these functions only, never "any function".
    assert "resources = local.persistent.sandbox_function_arns" in app


# ------------------------------------------------------------------ F29, F30. what GitHub Actions may do in AWS

def test_the_github_roles_trust_ids_not_only_names():
    tf = _read("infra/persistent/github_oidc.tf")
    assert "repo:${local.github_subject_repository}:" in tf and "repo:${var.github_repository}:" not in tf
    assert "@${var.github_owner_id}/" in tf and "@${var.github_repository_id}" in tf


def test_the_plan_role_is_denied_the_secrets():
    tf = _read("infra/persistent/github_oidc.tf")
    deny = tf[tf.index('sid    = "NoSecrets'):] if 'sid    = "NoSecrets' in tf else ""
    assert re.search(r'effect\s*=\s*"Deny"', deny)
    assert "session.tfstate" in deny and "ssm:GetParameter" in deny and "secretsmanager:GetSecretValue" in deny


# ------------------------------------------------------------------ F31. one exact return address

def test_no_redirect_uri_has_a_wildcard():
    client = next(c for c in json.loads(_read("keycloak/realm-zta.json"))["clients"] if c["clientId"] == "zta-web")
    assert client["redirectUris"] == ["http://localhost:8501/"]
    assert client["attributes"]["post.logout.redirect.uris"] == "http://localhost:8501/"
    tf = _read("infra/session/app.tf")
    assert "${local.public_url}/*" not in tf and 'redirectUris = ["${local.public_url}/"]' in tf


def test_keycloak_refuses_another_path_on_the_same_site(kc):
    _, challenge = keycloak.new_pkce()
    back = kc.authorization_code("tom", DEMO_PASSWORDS["tom"], challenge=challenge,
                                 redirect_uri=f"http://localhost:8501/{uuid.uuid4().hex}")
    assert "code" not in back and "Invalid parameter: redirect_uri" in back.get("page", "")
