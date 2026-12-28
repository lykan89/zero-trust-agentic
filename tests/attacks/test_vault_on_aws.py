"""Vault on AWS (ADR 0045): it keeps its data, opens itself with a KMS key, and no pod holds a Vault secret.

Before, Vault ran in its test mode there. A restart emptied it (every login gone, and the audit chain's key with them),
and a root token and twelve fixed login secrets lay in one Kubernetes Secret and in Terraform's state. Now each pod
shows Vault the token that Kubernetes gives it for a few minutes. The PC keeps the test mode and its fixed values.
"""
import hashlib
import json
import os
import re
import secrets as pysecrets
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from services import config, secrets
from tests.attacks.test_security_review import ROOT, _pods, _rendered_chart

INIT = (ROOT / "vault/init.sh").read_text(encoding="utf-8")
FIRST = pysecrets.token_hex(8)   # the password that Terraform gives zta_vault, before Vault changes it
# Which pod logs in as what. The API also runs the upload pipeline, so it is "ingest" too.
ACCOUNTS = {"api": "zta-api", "ingest": "zta-api", "gateway": "zta-gateway", "kb-search": "zta-mcp-kb-search",
            "tickets": "zta-mcp-tickets", "email": "zta-mcp-email", "sandbox": "zta-mcp-code-runner",
            "web": "zta-mcp-web", "researcher": "zta-researcher", "tokens": "zta-token-service",
            "approval-page": "zta-approval-page", "migrate": "zta-migrate"}


@pytest.fixture(scope="module")
def chart():
    return _rendered_chart("--set", "webResearch.enabled=true", "--set", "vault.unsealKey=arn:aws:kms:x:1:key/unseal")


def _login_tokens(spec: dict) -> list[dict]:
    """Every token of Kubernetes that a pod mounts by name."""
    return [source["serviceAccountToken"] for volume in spec.get("volumes", [])
            for source in volume.get("projected", {}).get("sources", []) if "serviceAccountToken" in source]


# ------------------------------------------------------------------ the chart

def test_no_secret_opens_vault(chart):
    names = {key for d in chart if d["kind"] == "Secret" for key in d["stringData"]}
    assert not [key for key in names if "vault" in key and key != "vault-db-password"]
    asked = {e["name"] for spec in _pods(chart).values() for c in spec["containers"] for e in c.get("env", [])}
    assert not [name for name in asked if "SECRET_ID" in name or name.endswith(("VAULT_TOKEN", "ROOT_TOKEN_ID"))]
    app = (ROOT / "infra/session/app.tf").read_text(encoding="utf-8")
    assert not re.search(r"vault-root|vault-api|vault_secret_id|vaultRootToken", app)


def test_each_pod_can_only_show_who_it_is(chart):
    pods = _pods(chart)
    talks_to_vault = {d["metadata"]["name"].removeprefix("flows-") for d in chart if d["kind"] == "NetworkPolicy"
                      and "'vault'" in str(d["spec"].get("egress"))}
    for full_name, spec in pods.items():
        name = re.sub(r"-\d+$", "", full_name)   # a job's ends with the number of the release
        tokens = _login_tokens(spec)
        env = {e["name"]: e.get("value") for c in spec["containers"] for e in c.get("env", [])}
        assert spec["automountServiceAccountToken"] is False, name
        if name == "vault":
            continue
        if name not in talks_to_vault:
            assert tokens == [] and "VAULT_POD_TOKEN_FILE" not in env, name
            continue
        # For Vault only: the Kubernetes API refuses a token made for somebody else. Ten minutes, the shortest there is.
        assert tokens == [{"audience": "vault", "expirationSeconds": 600, "path": "token"}], name
        [mount] = {m["mountPath"] for c in spec["containers"] for m in c["volumeMounts"] if m["name"] == "vault-login"}
        assert env["VAULT_POD_TOKEN_FILE"] == f"{mount}/token", name
    accounts = [spec["serviceAccountName"] for name, spec in pods.items() if _login_tokens(spec)]
    assert len(accounts) == len(set(accounts)) and set(accounts) == {*ACCOUNTS.values(), "zta-vault", "zta-vault-init"}


def test_vault_keeps_its_data_on_an_encrypted_disk_and_opens_itself(chart):
    [vault] = [d for d in chart if d["metadata"]["name"] == "vault" and d["kind"] in ("Deployment", "StatefulSet")]
    [container] = vault["spec"]["template"]["spec"]["containers"]
    assert vault["kind"] == "StatefulSet" and "-dev" not in " ".join(container["args"])
    [claim] = vault["spec"]["volumeClaimTemplates"]
    assert claim["spec"]["storageClassName"] == "gp3-encrypted"
    [settings] = [d["data"]["vault.hcl"] for d in chart
                  if d["kind"] == "ConfigMap" and "vault.hcl" in (d["data"] or {})]
    [mount] = [m["mountPath"] for m in container["volumeMounts"] if m["name"] == claim["metadata"]["name"]]
    assert re.search(rf'storage "raft" \{{\s+path\s+= "{mount}"', settings)
    assert re.search(r'seal "awskms" \{\s+region\s+= "[\w-]+"\s+kms_key_id = "arn:aws:kms:x:1:key/unseal"', settings)
    assert re.search(r"^ui\s+= false$", settings, re.M)
    # A Vault that is new is ready (the setup job has to reach it); one that is locked is not.
    assert container["readinessProbe"]["httpGet"]["path"] == "/v1/sys/health?uninitcode=200"


def test_new_settings_start_vault_again(chart):
    # Vault reads them only when it starts, so its pod carries a mark of all of them, not of two.
    [text] = [d["data"]["vault.hcl"] for d in chart if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "vault"]
    [pod] = [d["spec"]["template"] for d in chart if d["kind"] == "StatefulSet" and d["metadata"]["name"] == "vault"]
    mark = hashlib.sha256(text.strip().encode()).hexdigest()
    assert pod["metadata"]["annotations"]["checksum/settings"] == mark


def test_only_vault_asks_kubernetes_who_a_pod_is(chart):
    rights = {d["metadata"]["name"]: d["rules"] for d in chart if d["kind"] in ("ClusterRole", "Role")}
    [name] = rights
    assert rights[name] == [
        {"apiGroups": ["authentication.k8s.io"], "resources": ["tokenreviews"], "verbs": ["create"]}]
    [binding] = [d for d in chart if d["kind"].endswith("Binding") and "roleRef" in d]
    assert binding["roleRef"]["name"] == name
    assert [(s["kind"], s["name"]) for s in binding["subjects"]] == [("ServiceAccount", "zta-vault")]
    may_call = {d["spec"]["endpointSelector"]["matchLabels"]["app.kubernetes.io/name"] for d in chart
                if d["kind"] == "CiliumNetworkPolicy" and "kube-apiserver" in str(d["spec"])}
    assert may_call == {"vault"}


def test_only_vault_may_use_the_key_that_opens_it():
    app = (ROOT / "infra/session/app.tf").read_text(encoding="utf-8")
    policy = app.split('data "aws_iam_policy_document" "vault" {')[1].split("\n}\n")[0]
    assert re.findall(r'"(kms:\w+)"', policy) == ["kms:Encrypt", "kms:Decrypt", "kms:DescribeKey"]
    assert re.search(r"resources\s+= \[local.persistent.vault_unseal_key_arn\]", policy)
    assert re.search(r'vault\s+= \{ service_account = "zta-vault", policy = \S+_document.vault.json \}', app)
    assert app.count("data.aws_iam_policy_document.vault.json") == 1


def test_only_vault_reaches_the_key_service(chart):
    reach = {d["spec"]["endpointSelector"]["matchLabels"]["app.kubernetes.io/name"] for d in chart
             if d["kind"] == "CiliumNetworkPolicy" and "kms." in str(d["spec"])}
    assert reach == {"vault"}


# ------------------------------------------------------------------ vault/init.sh, with a stand-in for Vault's program

FAKE_VAULT = r"""#!/bin/sh
here="$(dirname "$0")"
echo "${VAULT_TOKEN:-nobody} $*" >> "$here/calls"
[ -s "$here/not-yet" ] && { sed -i 1d "$here/not-yet"; echo "dial tcp: connection refused" >&2; exit 2; }
case "$*" in
  "status -format=json") [ -e "$here/used" ] || { echo '{ "initialized": false }'; exit 2; }
    echo '{ "initialized": true }' ;;
  "operator init "*) touch "$here/used"
    printf '{\n  "recovery_keys_b64": [\n    "RECOVERY-KEY"\n  ],\n  "root_token": "ROOT-TOKEN"\n}\n' ;;
  "write -field=token auth/kubernetes/login "*) echo JOB-TOKEN ;;
  "read database/config/zta") [ -e "$here/rotated" ] || exit 2 ;;
  *"database/config/zta "*) if [ -e "$here/other-database" ]; then case "$*" in *password=*) ;; *)
      echo 'password authentication failed for user "zta_vault" (SQLSTATE 28P01)' >&2; exit 2 ;; esac; fi ;;
  *database/rotate-root/zta) touch "$here/rotated" ;;
  "policy write "*) cat > /dev/null ;;
esac
"""


@pytest.fixture
def setup(tmp_path):
    if shutil.which("sh") is None:
        pytest.skip("needs a POSIX shell")
    fake = tmp_path / "vault"
    fake.write_text(FAKE_VAULT, encoding="utf-8")
    fake.chmod(0o755)
    (tmp_path / "token").write_text("POD-TOKEN", encoding="utf-8")

    def run(**env) -> tuple[list[tuple[str, str]], str]:
        (tmp_path / "calls").unlink(missing_ok=True)
        env = {"PATH": f"{tmp_path}:{os.environ['PATH']}", "PG_VAULT_PASSWORD": FIRST} | env
        done = subprocess.run(["sh", str(ROOT / "vault/init.sh")], capture_output=True, text=True, timeout=60,
                              check=False, env=env)
        assert done.returncode == 0, done.stderr
        calls = [tuple(line.split(" ", 1)) for line in (tmp_path / "calls").read_text().splitlines()]
        return calls, done.stdout + done.stderr
    run.on_aws = {"POD_NAMESPACE": "zta", "VAULT_POD_TOKEN_FILE": str(tmp_path / "token"),
                  "KUBERNETES_SERVICE_HOST": "10.0.0.1", "KUBERNETES_SERVICE_PORT": "443"}
    run.folder = tmp_path
    return run


def test_the_root_token_lives_for_one_login(setup):
    (setup.folder / "not-yet").write_text("the first call\nand the second reach nobody\n", encoding="utf-8")
    calls, said = setup(**setup.on_aws)
    as_root = [call for who, call in calls if who == "ROOT-TOKEN"]
    assert as_root[-1] == "token revoke -self"
    assert as_root[1].startswith("audit enable")   # what root does is on record too (the first call waits for Vault)
    assert not [call for call in as_root if "database" in call or "secret" in call or "transit" in call]
    after = calls[[who for who, _ in calls].index("ROOT-TOKEN") + len(as_root):]
    assert {who for who, _ in after} == {"nobody", "JOB-TOKEN"}
    assert "ROOT-TOKEN" not in said and "RECOVERY-KEY" not in said and FIRST not in said
    assert {p.name for p in setup.folder.iterdir()} == {"vault", "token", "calls", "used", "rotated", "not-yet"}
    assert "approle" not in str(calls) and "token create" not in str(calls)   # nothing fixed to log in with


def test_every_identity_belongs_to_one_pod(setup):
    calls, _ = setup(**setup.on_aws)
    roles = dict(re.match(r"write auth/kubernetes/role/(\S+) (.*)", call).groups()
                 for _, call in calls if call.startswith("write auth/kubernetes/role/"))
    assert set(ACCOUNTS) == set(secrets.IDENTITIES)
    bound = {role: re.search(r"bound_service_account_names=(\S+)", rule).group(1) for role, rule in roles.items()}
    assert bound == {f"zta-{who}": account for who, account in ACCOUNTS.items()} | {"zta-vault-init": "zta-vault-init"}
    for role, rule in roles.items():
        assert {"bound_service_account_namespaces=zta", "audience=vault", f"token_policies={role}",
                "token_no_default_policy=true"} <= set(rule.split()), role


def test_after_the_first_start_only_vault_knows_its_database_password(setup):
    first, _ = setup(**setup.on_aws)
    assert f"password={FIRST}" in next(call for _, call in first if call.startswith("write database/config/zta"))
    assert ("JOB-TOKEN", "write -f database/rotate-root/zta") in first
    again, _ = setup(**setup.on_aws)   # the next version of the app
    assert not [call for who, call in again if who == "ROOT-TOKEN" or call.startswith("operator init -rec")]
    assert not [call for _, call in again if FIRST in call]
    assert ("JOB-TOKEN", "write -f database/rotate-root/zta") in again


def test_a_new_database_next_to_an_old_vault_is_taken_over(setup):
    setup(**setup.on_aws)
    (setup.folder / "other-database").touch()
    calls, _ = setup(**setup.on_aws)
    tries = [call for _, call in calls if call.startswith("write database/config/zta")]
    assert [f"password={FIRST}" in call for call in tries] == [False, True]


def _example(name: str) -> str:
    return re.search(rf"^{name}=(\S+)", (ROOT / ".env.example").read_text(encoding="utf-8"), re.M).group(1)


def test_the_pc_keeps_its_fixed_values(setup):
    calls, _ = setup(VAULT_TOKEN="root")
    said = "\n".join(call for _, call in calls)
    assert "auth/approle/role/zta-tickets/custom-secret-id secret_id=" + _example("VAULT_SECRET_ID_TICKETS") in said
    assert "token create -id=zta-api-dev-token" in said
    # Its Vault forgets everything at a restart: with a changed password it could not come back.
    assert "rotate-root" not in said and "kubernetes" not in said and "operator init" not in said


# ------------------------------------------------------------------ services/secrets.py, against a stand-in for Vault

@pytest.fixture
def vault(monkeypatch, tmp_path):
    """A Vault that knows pods. It writes down who logged in; its tokens live as long as `life` says."""
    class Vault(BaseHTTPRequestHandler):
        logins, life, lease = [], 3600, 3600

        def _say(self, body: dict, status: int = 200):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def do_POST(self):
            asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path != "/v1/auth/kubernetes/login" or asked["jwt"] not in ("POD-TOKEN", "RENEWED"):
                self._say({"errors": ["permission denied"]}, 403)
                return
            self.logins.append((asked["role"], asked["jwt"]))
            self._say({"auth": {"client_token": f"{asked['role']}-{len(self.logins)}", "lease_duration": self.life}})

        def do_GET(self):
            user = f"{self.path.rsplit('/', 1)[1]} by {self.headers['X-Vault-Token']}"
            self._say({"data": {"username": user, "password": "p"}, "lease_id": "x", "lease_duration": self.lease})

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Vault)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    file = tmp_path / "token"
    file.write_text("POD-TOKEN\n", encoding="utf-8")
    monkeypatch.setattr(config, "VAULT_ADDR", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setattr(config, "VAULT_TOKEN", "left-over")
    monkeypatch.setattr(config, "VAULT_POD_TOKEN_FILE", str(file))
    monkeypatch.setattr(config, "VAULT_IDENTITY", "api")
    monkeypatch.setenv("VAULT_SECRET_ID_TICKETS", "left-over")
    secrets.forget()
    Vault.file = file
    yield Vault
    server.shutdown()
    secrets.forget()


def test_in_a_pod_every_login_shows_the_pods_own_token(vault):
    assert "zta-api-1" in secrets.app_database_url() and "zta-ingest-2" in secrets.database_url("ingest")
    vault.file.write_text("RENEWED", encoding="utf-8")   # Kubernetes writes a new one every few minutes
    secrets.forget()
    assert "zta-tickets-3" in secrets.database_url("tickets")
    assert vault.logins == [("zta-api", "POD-TOKEN"), ("zta-ingest", "POD-TOKEN"), ("zta-tickets", "RENEWED")]


@pytest.mark.parametrize("token", [None, "", "SOMEBODY-ELSE"], ids=["no file", "empty", "refused"])
def test_without_a_good_token_there_is_no_other_way_in(vault, token):
    vault.file.unlink() if token is None else vault.file.write_text(token, encoding="utf-8")
    with pytest.raises(secrets.SecretsUnavailable) as refused:
        secrets.database_url("tickets")
    assert "SOMEBODY-ELSE" not in str(refused.value) and vault.logins == []


def test_a_database_login_never_outlives_the_vault_login_behind_it(vault):
    """B-199: Vault drops a database login when the token that asked for it runs out, although it had said "an hour"."""
    secrets._vault_get("secret/data/zta/smtp", "email")           # a login that is older than the database login
    url = secrets.database_url("email")
    assert "zta-email-2" in url and secrets.database_url("email") == url and len(vault.logins) == 2
    vault.life = 90
    secrets.forget()
    secrets.database_url("email")
    [lease] = secrets._leases.values()
    assert lease.ttl <= 90
    assert secrets.connection_lifetime_seconds() <= 60
