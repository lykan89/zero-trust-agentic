"""infra/scripts/checkout.py, without a cloud: what it changes in the cluster it puts back, and what it says is true."""
from __future__ import annotations

import copy
import fnmatch
import importlib.util
import io
import json
import os
import re
import ssl
import subprocess
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from tests.attacks.test_encrypted_connections import certificate

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("checkout_script", ROOT / "infra" / "scripts" / "checkout.py")
checkout = importlib.util.module_from_spec(_spec)
sys.modules["checkout_script"] = checkout      # dataclasses look their module up
_spec.loader.exec_module(checkout)

PROVIDER = {"matchName": "api.deepseek.com"}
BEDROCK = {"matchName": "bedrock-runtime.ap-southeast-2.amazonaws.com"}
POLICIES = {
    checkout.NAMES: {"spec": {"egress": [{"toPorts": [{"rules": {"dns": [PROVIDER, BEDROCK]}}]}]}},
    checkout.WAY: {"spec": {"egress": [{"toFQDNs": [PROVIDER, BEDROCK]}]}},
}


@pytest.fixture
def cluster(monkeypatch, tmp_path):
    """A cluster that knows two network policies."""
    now = copy.deepcopy(POLICIES)

    def answer(*command, timeout=120):
        name = command[command.index("ciliumnetworkpolicy") + 1]
        if "patch" in command:
            now[name]["spec"] = json.loads(command[-1])[0]["value"]
        return json.dumps(now[name])
    monkeypatch.setattr(checkout, "output_of", answer)
    monkeypatch.setattr(checkout, "OUT", tmp_path)
    monkeypatch.setattr(checkout, "TAKEN_OUT", tmp_path / "network-rules.json")
    monkeypatch.setattr(checkout.time, "sleep", lambda seconds: None)
    return now


def test_the_provider_is_gone_only_for_as_long_as_the_question_takes(cluster):
    with checkout.without_deepseek("s1") as provider:
        assert provider == PROVIDER["matchName"]
        assert provider not in json.dumps(cluster)
        assert json.dumps(cluster).count(BEDROCK["matchName"]) == 2      # the fallback stays reachable
    assert cluster == POLICIES


def test_the_provider_comes_back_when_the_question_fails(cluster):
    with pytest.raises(RuntimeError), checkout.without_deepseek("s1"):
        raise RuntimeError("the API is gone")
    assert cluster == POLICIES


def test_the_provider_comes_back_when_the_second_change_fails(cluster, monkeypatch):
    whole, patched = checkout.output_of, []

    def second_change_fails(*command, timeout=120):
        if "patch" in command:
            patched.append(command)
            if len(patched) == 2:
                raise checkout.CheckoutError("the connection broke")
        return whole(*command)
    monkeypatch.setattr(checkout, "output_of", second_change_fails)
    with pytest.raises(checkout.CheckoutError), checkout.without_deepseek("s1"):
        pytest.fail("not reached")
    assert cluster == POLICIES


def test_one_policy_that_cannot_be_put_back_does_not_keep_the_other_one_changed(cluster, monkeypatch):
    whole, put_back = checkout.output_of, []

    def first_return_fails(*command, timeout=120):
        if "patch" in command and PROVIDER["matchName"] in command[-1]:
            put_back.append(command)
            if len(put_back) == 1:
                raise checkout.CheckoutError("the connection broke")
        return whole(*command)
    with pytest.raises(checkout.CheckoutError, match="put back"), checkout.without_deepseek("s1"):
        monkeypatch.setattr(checkout, "output_of", first_return_fails)
    assert len(put_back) == 2
    assert sum(cluster[name] != POLICIES[name] for name in POLICIES) == 1
    assert checkout.put_rules_back("s1") and cluster == POLICIES       # what the next run does first
    assert not checkout.put_rules_back("s1")


def test_rules_of_an_earlier_session_are_not_put_into_this_one(cluster):
    checkout.TAKEN_OUT.write_text(json.dumps({"session": "s0", "rules": {checkout.WAY: {"egress": []}}}))
    assert not checkout.put_rules_back("s1")       # and it doesn't say that it did
    assert cluster == POLICIES


def test_its_authenticator_shows_what_an_app_would():
    """The numbers of RFC 6238, appendix B, of which an app with six digits shows the last six."""
    shown = {59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"}
    assert {now: checkout.one_time_code("12345678901234567890", now) for now in shown} == shown


OURS = "123456789012.dkr.ecr.ap-southeast-2.amazonaws.com/zta/app@sha256:"


def _intruder(monkeypatch, known=("opa",), pod_security_first=False, stdin=None, beside="sha256:2"):
    """What scenario 13 notes in a cluster that finds the `known` names and has both of our rules about images."""
    def kubectl(*command, timeout=120):
        if checkout.LOOK_UP in command:
            found = command[-1] in known
            return subprocess.CompletedProcess(command, 0 if found else 1, "FOUND" if found else "", "")
        image = next((c for c in command if c.startswith("--image=")), "")[len("--image="):]
        allowed = "--profile=restricted" in command or any("runAsNonRoot" in c for c in command)
        refusal = ("violates PodSecurity" if pod_security_first or not allowed else "" if image == f"{OURS}1" else
                   checkout.NOT_SIGNED if image.startswith(OURS) else f"policy {checkout.ALLOWED_IMAGES}: no")
        return subprocess.CompletedProcess(command, 1 if refusal else 0, "", refusal)
    monkeypatch.setattr(checkout, "kubectl", kubectl)
    monkeypatch.setattr(checkout, "output_of",
                        lambda *command, **_: beside if command[0] == "aws" else f"gateway-1 {OURS}1")
    monkeypatch.setattr(sys, "stdin", stdin or io.StringIO())
    world = _world(cloud=True)
    checkout.intruder(world)
    return world.seen


@pytest.mark.parametrize("known, kept_in", [({"opa"}, True), ({"opa", "example.com"}, False)])
def test_a_cluster_that_looks_up_names_outside_does_not_pass(monkeypatch, known, kept_in):
    """A made-up name is found nowhere, so asking for one proved nothing (B-287)."""
    assert [ok for ok, what in _intruder(monkeypatch, known) if "outside" in what] == [kept_in]


@pytest.mark.parametrize("pod_security_first", [False, True])
def test_only_our_own_rules_count_as_the_refusal_of_an_image(monkeypatch, pod_security_first):
    """Pod Security refused both pods first, so the first run on AWS said nothing about our rules (B-291)."""
    seen = _intruder(monkeypatch, pod_security_first=pod_security_first)
    assert [ok for ok, _ in seen[:4]] == [not pod_security_first] * 4


def test_an_image_without_a_signature_beside_it_does_not_pass(monkeypatch):
    seen = _intruder(monkeypatch, beside="None")
    assert [ok for ok, what in seen if "no signature beside" in what] == [False]


def test_a_shell_is_only_opened_with_a_whole_terminal(monkeypatch):
    """Windows takes `< /dev/null` for a terminal: a shell without one ran, and Falco rightly said nothing (B-292)."""
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    seen = _intruder(monkeypatch, stdin=SimpleNamespace(isatty=lambda: True))
    assert [ok for ok, what in seen if "Falco" in what] == [None]


def test_the_script_knows_the_words_of_the_two_rules():
    rules = ROOT / "deploy" / "policies" / "templates"
    assert f'message: "{checkout.NOT_SIGNED}"' in (rules / "image-signatures.yaml").read_text(encoding="utf-8")
    name = checkout.ALLOWED_IMAGES.split("'")[1]
    assert f"  name: {name}\n" in (rules / "allowed-images.yaml").read_text(encoding="utf-8")


def test_it_talks_only_to_the_server_that_holds_the_sessions_certificate(cluster, monkeypatch, tmp_path):
    """SonarQube missed the check of the certificate in a line that had it all along (B-286)."""
    pem = certificate(tmp_path, "session")[0].read_text(encoding="utf-8")
    out = {"app_url": "https://lb.example.test/", "certificate_pem": pem, "demo_logins": {},
           "kubeconfig_command": "aws eks update-kubeconfig"}
    monkeypatch.setattr(checkout, "output_of", lambda *_, **__: json.dumps({k: {"value": v} for k, v in out.items()}))
    monkeypatch.setenv("KUBECONFIG", "another-cluster")
    with checkout.on_aws() as place:
        assert place.trust.verify_mode is ssl.CERT_REQUIRED and place.trust.check_hostname
        assert place.trust.cert_store_stats()["x509"] == 1
        assert os.environ["KUBECONFIG"] == str(tmp_path / "kubeconfig")


def test_no_request_uses_a_connection_that_the_api_may_be_closing():
    """The API closes one after 5 idle seconds, and a sign-in takes about as long: the next request was lost (B-298)."""
    seen = []

    class Api(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"      # keeps connections open

        def do_GET(self):
            seen.append(self.client_address)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_):
            """Nothing on the terminal."""
    with ThreadingHTTPServer(("127.0.0.1", 0), Api) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with checkout.api_at(f"http://127.0.0.1:{server.server_port}") as api:
                assert [api.get("/").status_code for _ in range(2)] == [200, 200]
        finally:
            server.shutdown()
    assert len(set(seen)) == 2


@pytest.mark.parametrize("ended", [None, 1], ids=["hangs", "has-ended"])
def test_a_tunnel_that_passes_nothing_on_is_opened_again(monkeypatch, ended):
    """The scenario after a broken one failed too, because the script waited at the dead tunnel (B-298)."""
    tunnels, broken = [], []

    def opened(*_, **__):
        n = len(tunnels)
        tunnels.append(SimpleNamespace(poll=lambda: ended if n in broken else None, terminate=lambda: None,
                                       wait=lambda timeout=None: 0))
        return tunnels[-1]

    def answer(request):
        if len(tunnels) - 1 in broken:
            raise httpx.ConnectError("lost connection to pod")
        return httpx.Response(200)
    monkeypatch.setattr(checkout.subprocess, "Popen", opened)
    monkeypatch.setattr(checkout.time, "sleep", lambda seconds: None)
    with httpx.Client(base_url="http://api", timeout=1, transport=httpx.MockTransport(answer)) as api:
        forward = checkout.Forward()
        forward.up(api)
        forward.up(api)
        assert len(tunnels) == 1      # one that works is kept
        broken.append(0)
        forward.up(api)
    assert len(tunnels) == 2


def test_a_new_tunnel_starts_only_after_the_old_one_has_let_go_of_the_port(monkeypatch):
    """Both use the same port: a new one started while the old one still holds it can't take it."""
    events = []

    class Tunnel:
        def __init__(self, n):
            self.n = n

        def poll(self):
            return None                      # still running, but passes nothing on

        def terminate(self):
            events.append(("terminate", self.n))

        def wait(self, timeout=None):
            events.append(("wait", self.n))
            return 0

    opens, first = [], []

    def opened(*_, **__):
        opens.append(len(opens))
        events.append(("open", opens[-1]))
        return Tunnel(opens[-1])

    def answer(request):
        if len(opens) > 1:
            return httpx.Response(200)                            # the new tunnel works
        first.append(1)
        return httpx.Response(200 if len(first) == 1 else 503)    # the first answers once, then goes quiet

    monkeypatch.setattr(checkout.subprocess, "Popen", opened)
    monkeypatch.setattr(checkout.time, "sleep", lambda seconds: None)
    with httpx.Client(base_url="http://api", timeout=1, transport=httpx.MockTransport(answer)) as api:
        forward = checkout.Forward()
        forward.up(api)
        forward.up(api)
    assert events.index(("wait", 0)) < events.index(("open", 1))


def test_a_tunnel_that_does_not_stop_is_killed(monkeypatch):
    killed = []

    class Stubborn:
        def __init__(self):
            self.waits = 0

        def terminate(self):
            pass

        def wait(self, timeout=None):
            self.waits += 1
            if self.waits == 1:
                raise checkout.subprocess.TimeoutExpired("kubectl", timeout)
            return -9

        def kill(self):
            killed.append(True)
    forward = checkout.Forward()
    forward.process = Stubborn()
    forward.down()
    assert killed == [True] and forward.process is None


def _world(cloud: bool = False):
    place = checkout.Place(None, "", "", {}, cloud=cloud, up=lambda api: None)
    return checkout.World(place, checkout.Phones("test"))


def test_a_scenario_that_cannot_run_is_a_failure_and_the_next_one_still_runs(monkeypatch):
    def broken(world):
        world.note(True, "the first step")
        raise checkout.CheckoutError("Keycloak is gone")
    monkeypatch.setattr(checkout, "SCENARIOS", [
        checkout.Scenario(1, "breaks", broken, False),
        checkout.Scenario(2, "works", lambda w: w.note(True, "x"), False),
        checkout.Scenario(3, "needs AWS", lambda w: w.note(True, "x"), True),
        checkout.Scenario(4, "judges nothing", lambda w: w.note(None, "x"), False)])
    results = checkout.walk(_world(), set())
    assert [(r["number"], r["passed"]) for r in results] == [(1, False), (2, True), (4, None)]
    text = checkout.report(results, "this PC", datetime(2026, 12, 29, tzinfo=timezone.utc))
    assert "| 1 | breaks | FAILED |" in text and "Keycloak is gone" in text
    assert "| 4 | judges nothing | not judged |" in text


def test_the_closed_pages_of_keycloak_are_those_that_the_load_balancer_does_not_let_through():
    rules = (ROOT / "infra" / "session" / "alb.tf").read_text(encoding="utf-8")
    open_paths = re.findall(r'^\s+"(/auth/[^"]+)",$', rules, re.M)
    assert "/auth/realms/zta/login-actions/*" in open_paths
    assert "/realms/zta/.well-known/openid-configuration" in checkout.CLOSED
    assert not [page for page in checkout.CLOSED for path in open_paths if fnmatch.fnmatch("/auth" + page, path)]


def test_the_page_lists_every_scenario_by_its_number_and_title():
    page = (ROOT / "docs" / "aws-checkout.md").read_text(encoding="utf-8")
    listed, results = (dict(re.findall(r"^\| (\d+) \| (.+?) \|", part, re.M))
                       for part in page.split("## The scenarios")[1].split("## What the first run showed"))
    assert {str(s.number): s.title for s in checkout.SCENARIOS}.items() <= listed.items()
    assert listed.keys() == results.keys()


def test_the_names_it_uses_are_those_of_the_chart_and_the_roles():
    chart = (ROOT / "deploy" / "chart" / "templates" / "networkpolicies.yaml").read_text(encoding="utf-8")
    assert "name: names-{{ $n }}" in chart and "name: egress-fqdn-{{ $n }}" in chart
    assert '"zta-github-plan"' in (ROOT / "infra" / "persistent" / "github_oidc.tf").read_text(encoding="utf-8")
    realm = json.loads((ROOT / "keycloak" / "realm-zta.json").read_text(encoding="utf-8"))
    assert realm["failureFactor"] < checkout.WRONG_PASSWORDS
    alarm = (ROOT / "infra" / "detection" / "rules" / "failed-sign-ins.kql").read_text(encoding="utf-8")
    assert f">= {checkout.WRONG_PASSWORDS}" in alarm


def test_help_works_with_nothing_running():
    done = subprocess.run([sys.executable, "infra/scripts/checkout.py", "--only", "99"], cwd=ROOT, capture_output=True,
                          text=True, timeout=60, check=False)
    assert done.returncode == 2 and "no scenario [99]" in done.stderr
