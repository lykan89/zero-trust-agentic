"""The way of a security event to an alarm (ADR 0031), with the real programs on both ends:

- the log collector (Fluent Bit with deploy/log-shipper/files) sends what select.lua names and nothing else;
- the queries of infra/detection (transforms/, rules/) find what they should in Microsoft's own query engine.

Both need a container image, the second one 5 GB large, so each part is skipped until its image is there.
.github/workflows/detection.yml has the commands and runs this file when one of the two folders changes.
"""
import json
import os
import re
import shutil
import subprocess
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

REPO = Path(__file__).resolve().parents[1]
SHIPPER = REPO / "deploy/log-shipper"
DETECTION = REPO / "infra/detection"
KUSTO = os.environ.get("KUSTO_URL", "http://127.0.0.1:8099")
FLUENT_BIT = re.search(r"^image: (\S+)", (SHIPPER / "values.yaml").read_text(encoding="utf-8"), re.M).group(1)
RULES = {path.stem: path.read_text(encoding="utf-8") for path in (DETECTION / "rules").glob("*.kql")}

GENESIS = "0" * 64
AUDIT_ROW = {"log": "audit", "tenant": "foodcart", "seq": 1, "at": "2026-12-23T12:06:44.123456+00:00",
             "actor": "tom", "agent_id": None, "thread_id": "foodcart:tom:1", "event": "tool.decision",
             "detail": {"verdict": "deny", "rule": "unnamed_recipient"}, "key_id": "k1",
             "prev_hash": GENESIS, "hash": "a"}
FAILED_SIGN_IN = ('2026-12-23 12:06:44,245 WARN  [org.keycloak.events] (executor-thread-2) type="LOGIN_ERROR", '
                  'realmName="zta", ipAddress="203.0.113.9", error="invalid_user_credentials", username="tom"')


def line(value) -> str:
    return json.dumps(value, separators=(",", ":"))


# ------------------------------------------------------------------ the collector

def collected(tmp_path, consoles: dict[tuple[str, str, str], list[str]]) -> list[dict]:
    """What the collector would send to Azure, given what each (namespace, pod, container) printed."""
    if subprocess.run(["docker", "image", "inspect", FLUENT_BIT], capture_output=True, check=False).returncode:
        pytest.skip(f"docker pull {FLUENT_BIT}")
    for (namespace, pod, container), lines in consoles.items():
        folder = tmp_path / "pods" / f"{namespace}_{pod}_uid" / container
        folder.mkdir(parents=True)
        with open(folder / "0.log", "w", encoding="utf-8", newline="\n") as f:
            for text in lines:   # the runtime cuts a line after 16 KB: P for a part, F for its end
                parts = [text[i:i + 16384] for i in range(0, len(text), 16384)]
                for n, part in enumerate(parts, 1):
                    f.write(f"2026-12-23T12:06:44.000000001Z stdout {'F' if n == len(parts) else 'P'} {part}\n")
    settings = (SHIPPER / "files/fluent-bit.yaml").read_text(encoding="utf-8")
    kept, _ = settings.split("  outputs:\n")
    test = tmp_path / "etc"
    test.mkdir()
    (test / "select.lua").write_bytes((SHIPPER / "files/select.lua").read_bytes())
    # The same input and filters; the two tables go to the console, and the input ends with the files.
    kept = kept.replace("      read_from_head: true", "      read_from_head: true\n      exit_on_eof: true")
    (test / "fluent-bit.yaml").write_text(kept + "  outputs:\n    - {name: stdout, match: '*', format: json_lines}\n",
                                          encoding="utf-8")
    (tmp_path / "secret").write_text("not-a-secret")
    run = subprocess.run(
        ["docker", "run", "--rm", "--user", "0", "--cap-drop", "ALL", "--read-only", "--network", "none",
         "--tmpfs", "/state", "-e", "SESSION=s1", "-v", f"{tmp_path / 'pods'}:/var/log/pods:ro",
         "-v", f"{test}:/etc/zta:ro", "-v", f"{tmp_path / 'secret'}:/run/zta/sentinel/secret:ro",
         FLUENT_BIT, "-c", "/etc/zta/fluent-bit.yaml"],
        capture_output=True, text=True, timeout=60, check=False)
    return [json.loads(text) for text in run.stdout.splitlines() if text.startswith("{")]


def test_the_collector_sends_the_security_events_and_nothing_else(tmp_path):
    long_row = {**AUDIT_ROW, "seq": 2, "detail": {"reasons": "x" * 40000}}
    vault_audit = line({"auth": {"policies": ["zta-api"]}, "request": {}, "type": "response"})
    sent = collected(tmp_path, {
        ("zta", "api-1", "api"): ["GET /chat 200", line(AUDIT_ROW), line(long_row), "said " + line(AUDIT_ROW)],
        ("zta", "gateway-1", "gateway"): [line({**AUDIT_ROW, "seq": 3})],
        ("zta", "ui-1", "ui"): [line({**AUDIT_ROW, "seq": 4})],               # not a writer of audit rows
        ("zta", "keycloak-1", "keycloak"): [FAILED_SIGN_IN, "Created temporary admin user"],
        ("zta", "opa-1", "opa"): [line({"msg": "Decision Log", "result": {"verdict": "deny"}}),
                                  line({"msg": "Sent response."})],
        ("zta", "vault-0", "vault"): ["Root Token: hvs.the-root-token", "Unseal Key: abc", vault_audit],
        ("falco", "falco-1", "falco"): [line({"priority": "Warning", "rule": "Terminal shell in container"}),
                                        "Falco started"],
        ("zta", "postgres-0", "postgres"): ["ERROR: ...", line(AUDIT_ROW)],
    })
    audit = [json.loads(r["Row"]) for r in sent if r["Source"] == "audit"]
    assert sorted(audit, key=lambda r: r["seq"]) == [AUDIT_ROW, long_row, {**AUDIT_ROW, "seq": 3}]
    assert sorted(r["Source"] for r in sent if r["Source"] != "audit") == ["falco", "keycloak", "opa", "vault"]
    assert "root-token" not in str(sent) and "Unseal" not in str(sent)
    assert {(r["Session"], r["Pod"], r["Container"]) for r in sent if r["Source"] == "keycloak"} == {
        ("s1", "keycloak-1", "keycloak")}


def test_a_name_typed_at_the_sign_in_page_cannot_forge_a_field(tmp_path):
    sent = collected(tmp_path, {("zta", "keycloak-1", "keycloak"): [
        FAILED_SIGN_IN.replace('username="tom"', 'username="a\\b\t{}"')]})
    assert json.loads(sent[0]["Row"]) == {
        "type": "LOGIN_ERROR", "realmName": "zta", "ipAddress": "203.0.113.9", "error": "invalid_user_credentials",
        "username": "a\\b\t{}"}


def test_a_name_typed_at_the_sign_in_page_cannot_hide_the_failure(tmp_path):
    """Token renewals stay in the cluster, so a guesser would like to look like one. Keycloak escapes a typed quote."""
    sent = collected(tmp_path, {("zta", "keycloak-1", "keycloak"): [
        FAILED_SIGN_IN.replace('username="tom"', r'username="x\", type=\"REFRESH_TOKEN"')]})
    assert json.loads(sent[0]["Row"])["type"] == "LOGIN_ERROR"


def test_of_keycloaks_successes_only_sign_ins_and_changes_leave_and_no_session_ids(tmp_path):
    """Keycloak logs successes too since B-197. A page renews its token every few minutes: nobody looks at that."""
    def event(kind: str, **fields: str) -> str:
        fields = {"realmName": "zta", "sessionId": "SECRET-1", "code_id": "SECRET-2", "token_id": "SECRET-3",
                  "refresh_token_id": "SECRET-4", "authSessionParentId": "SECRET-5", "username": "tom", **fields}
        return (f'2026-12-23 12:06:44,245 INFO  [org.keycloak.events] (executor-thread-2) {kind}, '
                + ", ".join(f'{k}="{v}"' for k, v in fields.items()))
    sent = collected(tmp_path, {("zta", "keycloak-1", "keycloak"): [
        event('type="LOGIN"'), event('type="UPDATE_CREDENTIAL"', credential_type="otp"),
        event('type="REFRESH_TOKEN"'), event('type="CODE_TO_TOKEN"'), event('type="REFRESH_TOKEN_ERROR"'),
        event('operationType="ACTION"', resourcePath="users/1/credentials/2")]})
    rows = [json.loads(r["Row"]) for r in sent]
    assert [r.get("type") or r["operationType"] for r in rows] == [
        "LOGIN", "UPDATE_CREDENTIAL", "REFRESH_TOKEN_ERROR", "ACTION"]
    assert all(r["username"] == "tom" for r in rows) and "SECRET" not in str(sent)


def shipper_chart() -> list[dict]:
    yaml = pytest.importorskip("yaml")
    if not (helm := shutil.which("helm")):
        pytest.skip("helm is not installed")
    settings = ["keyImage=app@sha256:1", "session=s1", "azure.tenantId=t", "azure.clientId=c", "azure.ruleId=dcr-1",
                "azure.endpoint=https://zta-1.australiaeast-1.ingest.monitor.azure.com"]
    out = subprocess.run([helm, "template", "t", str(SHIPPER), *(a for s in settings for a in ("--set", s))],
                         capture_output=True, text=True, check=True).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def test_the_collectors_pod_has_no_rights_it_does_not_need():
    docs = {d["kind"]: d for d in shipper_chart()}
    pod = docs["DaemonSet"]["spec"]["template"]["spec"]
    assert pod["automountServiceAccountToken"] is False
    assert not any(pod.get(key) for key in ("hostNetwork", "hostPID", "hostIPC"))
    assert {v["hostPath"]["path"] for v in pod["volumes"] if "hostPath" in v} == {"/var/log/pods"}
    for container in pod["initContainers"] + pod["containers"]:
        rights = container["securityContext"]
        assert rights["readOnlyRootFilesystem"] and not rights["allowPrivilegeEscalation"]
        assert rights["capabilities"] == {"drop": ["ALL"]}
        assert "@sha256:" in container["image"]
        assert all(m.get("readOnly") for m in container["volumeMounts"] if m["name"] == "pods")
    rules = docs["CiliumNetworkPolicy"]["spec"]
    assert rules["ingress"] == [{}]   # an empty rule lets nobody in
    assert {f["matchName"] for rule in rules["egress"] for f in rule.get("toFQDNs", [])} == {
        "ssm.ap-southeast-2.amazonaws.com", "login.microsoftonline.com",
        "zta-1.australiaeast-1.ingest.monitor.azure.com"}


# ------------------------------------------------------------------ the queries

def kusto(command: str, kind: str = "query") -> list[dict]:
    answer = httpx.post(f"{KUSTO}/v1/rest/{kind}", json={"db": "NetDefaultDB", "csl": command}, timeout=60)
    assert answer.status_code == 200, answer.text[:1500]
    table = answer.json()["Tables"][0]
    return [dict(zip([c["ColumnName"] for c in table["Columns"]], row, strict=True)) for row in table["Rows"]]


@contextmanager
def stored(rows: list[tuple[str, dict, float]]):
    """The two tables after Azure's collection rule took in `rows`: (source, JSON row, minutes ago)."""
    try:
        httpx.post(f"{KUSTO}/v1/rest/mgmt", json={"csl": ".show cluster"}, timeout=5)
    except httpx.TransportError:
        pytest.skip(f"no Kusto emulator at {KUSTO}")
    now = datetime.now(timezone.utc)
    for source, table in (("audit", "ZTAAudit_CL"), ("events", "ZTAEvents_CL")):
        sent = [f"datetime({(now - timedelta(minutes=ago)).isoformat()}),'s1','{name}','pod-1','{name}',"
                f"{json.dumps(line(row))}" for name, row, ago in rows if (name == "audit") == (source == "audit")]
        transform = (DETECTION / f"transforms/{source}.kql").read_text(encoding="utf-8")
        kusto(f".set-or-replace {table} <| let source = datatable(TimeGenerated:datetime, Session:string, "
              f"Source:string, Pod:string, Container:string, Row:string) [{','.join(sent)}];\n{transform}", "mgmt")
    yield


def audit_rows(*events: tuple[str, dict], actor: str = "tom", ago: float = 5) -> list[tuple[str, dict, float]]:
    """An unbroken chain with one row per (event, detail)."""
    return [("audit", {**AUDIT_ROW, "seq": n, "actor": actor, "event": event, "detail": detail,
                       "prev_hash": f"h{n - 1}" if n > 1 else GENESIS, "hash": f"h{n}"}, ago)
            for n, (event, detail) in enumerate(events, 1)]


DENY = ("tool.decision", {"verdict": "deny", "rule": "unnamed_recipient", "tool": "send_email"})
ALLOW = ("tool.decision", {"verdict": "allow", "rule": "role_tools", "tool": "kb_search"})


def shell(rule: str, pod: str, command: str) -> dict:
    """Falco's own priority for both of its shell rules is Notice."""
    return {"priority": "Notice", "rule": rule, "output": "a shell",
            "output_fields": {"k8s.pod.name": pod, "proc.cmdline": command}}


# From the AWS session of 2026-12-24: Postgres asks for the system's languages when it makes a new database.
POSTGRES_FIRST_START = shell("Run shell untrusted", "postgres-0", "sh -c -- locale -a")


WRONG_CODE = {"type": "LOGIN_ERROR", "error": "invalid_user_credentials", "selected_credential_id": "c1"}


def test_a_quiet_hour_raises_nothing():
    quiet = audit_rows(("run.start", {}), ALLOW, DENY, ("run.end", {"status": "done"}), ago=12)
    # Five wrong passwords and four codes are below the limit of ten, also when the collector sends each line twice.
    quiet += [("keycloak", {"type": "LOGIN_ERROR", "username": "tom", "ipAddress": "203.0.113.9"}, 3 + n / 10)
              for n in range(5)] * 2
    quiet += [("keycloak", {**WRONG_CODE, "userId": f"b{n % 2}"}, 3 + n) for n in range(4)] * 2   # two typos each
    quiet += [("opa", {"msg": "Decision Log"}, 3), ("falco", {"priority": "Informational", "rule": "x"}, 3),
              ("falco", POSTGRES_FIRST_START, 3)]
    with stored(quiet):
        assert {name: kusto(query) for name, query in RULES.items() if kusto(query)} == {}


@pytest.mark.parametrize(("rule", "rows", "expected"), [
    ("refusals-by-one-person", audit_rows(*[("access.refused", {"rule": "route_role"})] * 10),
     {"Actor": "tom", "Refusals": 10}),
    ("refusals-in-one-conversation", audit_rows(ALLOW, *[DENY] * 4), {"ThreadId": "foodcart:tom:1", "Refusals": 4}),
    ("refresh-token-used-twice", audit_rows(("auth.refresh_reuse", {"session_id": "f1"})), {"Actor": "tom"}),
    ("kill-switch-pressed", audit_rows(("kill.pressed", {"id": 7}), actor="ada"), {"Actor": "ada"}),
    ("release-check-failed", audit_rows(("integrity.prompt_mismatch", {"mode": "react"})),
     {"Event": "integrity.prompt_mismatch"}),
    ("planted-instructions-in-upload", audit_rows(("document.quarantined", {"doc_id": "d1"})), {"Actor": "tom"}),
    # Keycloak sees the load balancer's address, which has one per zone: the tries count together all the same (B-124).
    ("failed-sign-ins", [("keycloak", {"type": "LOGIN_ERROR", "username": f"user{n}",
                                       "ipAddress": f"10.0.{n % 2}.7"}, 3) for n in range(5)],
     {"Failures": 5, "Accounts": 5}),
    # Whoever types a wrong code has the right password already (ADR 0044). Keycloak names only the person's id then.
    ("failed-sign-ins", [("keycloak", {**WRONG_CODE, "userId": "b1"}, 3 + n) for n in range(5)],
     {"WrongCodes": 5, "Names": ["id b1"]}),
    ("runtime-alert", [("falco", shell("Terminal shell in container", "api-1", "sh"), 3)], {"InPod": "api-1"}),
    ("runtime-alert", [("falco", shell("Run shell untrusted", "postgres-0", "sh -c -- id"), 3)],
     {"InPod": "postgres-0"}),
])
def test_each_rule_finds_its_attack(rule, rows, expected):
    with stored([*rows, *rows]):   # the collector may send a row twice
        found = kusto(RULES[rule])
    assert len(found) == 1
    if rule == "runtime-alert":
        expected = {**expected, "Times": 2}
    assert expected.items() <= found[0].items()


@pytest.mark.parametrize(("change", "problem"), [
    (lambda rows: rows.pop(2), "rows missing"),
    (lambda rows: rows[2][1].update(hash="other"), "not linked to the row before"),
    (lambda rows: rows.append(("audit", {**rows[2][1], "actor": "bob", "hash": "h3b"}, 15)),
     "two different rows with one number"),
])
def test_a_removed_changed_or_added_audit_row_is_found(change, problem):
    rows = audit_rows(*[ALLOW] * 6, ago=15)
    with stored([*rows, rows[1]]):
        assert kusto(RULES["audit-chain-broken"]) == []
    change(rows)
    with stored(rows):
        assert problem in {r["Problem"] for r in kusto(RULES["audit-chain-broken"])}


def test_every_rule_file_is_an_alarm_and_the_other_way_round():
    named = set(re.findall(r"^    ([a-z-]+) = \{$", (DETECTION / "rules.tf").read_text(encoding="utf-8"), re.M))
    assert named == set(RULES)
