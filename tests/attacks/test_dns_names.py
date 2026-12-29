"""Attack: a taken-over pod sends data out as questions to the name server, such as `<secret>.evil.test` (audit
finding 3, B-165, ADR 0039). The cluster's name server passes a question it can't answer on to the internet, up to the
name server of whoever owns evil.test. So each pod may ask only for the names it needs.

Read from the rendered charts. ADR 0039 says what a real cluster did with these rules."""
import os
import subprocess
import sys

import pytest

from tests.attacks.test_security_review import ROOT, _rendered_chart
from tests.attacks.test_web_researcher_chart import ON, _egress_names, _flows
from tests.test_detection import shipper_chart

INSIDE = ".zta.svc.cluster.local"
EVERYTHING = (*ON, "--set", "logfire.enabled=true")


@pytest.fixture(scope="module", params=[EVERYTHING, ON, ()], ids=["everything on", "web research on", "both off"])
def chart(request) -> list[dict]:
    return _rendered_chart("--namespace", "zta", *request.param)


def _dns_rules(docs) -> list[tuple[str, dict]]:
    """(pod or policy name, port rule) for each rule that lets something reach port 53."""
    found = []
    for d in docs:
        if d["kind"] not in ("NetworkPolicy", "CiliumNetworkPolicy"):
            continue
        labels = (d["spec"].get("endpointSelector") or d["spec"].get("podSelector") or {}).get("matchLabels", {})
        name = labels.get("app.kubernetes.io/name", d["metadata"]["name"])
        for rule in d["spec"].get("egress") or []:
            for ports in rule.get("toPorts") or ([rule] if "ports" in rule else []):
                if any(str(p["port"]) == "53" for p in ports["ports"]):
                    found.append((name, ports))
    return found


def _specs(docs) -> dict[str, dict]:
    """Pod name -> what runs in it."""
    return {d["spec"]["template"]["metadata"]["labels"]["app.kubernetes.io/name"]: d["spec"]["template"]["spec"]
            for d in docs if d["kind"] in ("Deployment", "StatefulSet", "Job", "DaemonSet")}


def _names(docs) -> dict[str, set[str]]:
    asked: dict[str, set[str]] = {}
    for pod, ports in _dns_rules(docs):
        for rule in ports["rules"]["dns"]:
            asked.setdefault(pod, set()).add(rule["matchName"])
    return asked


def test_nobody_may_ask_for_any_name(chart):
    """One rule without a list of names is enough to open every name: Cilium then ignores the lists of the others."""
    for pod, ports in [*_dns_rules(chart), *_dns_rules(shipper_chart())]:
        names = ports.get("rules", {}).get("dns")
        assert names, f"{pod} may ask for every name"
        assert all(set(rule) == {"matchName"} and "*" not in rule["matchName"] for rule in names), pod


def test_each_pod_may_ask_for_what_it_may_reach_and_nothing_else(chart):
    flows, outside = _flows(chart), {pod: names for pod, names in _egress_names(chart).items() if names}
    needed = {pod: {b + INSIDE for a, b in flows if a == pod} | outside.get(pod, set()) for pod in _specs(chart)}
    assert _names(chart) == {pod: names for pod, names in needed.items() if names}
    assert not {"postgres", "redis", "opa", "mailpit"} & set(_names(chart))   # they call nobody


def test_a_name_with_a_dot_is_asked_as_it_is(chart):
    """By default a pod tries `api.deepseek.com.zta.svc.cluster.local` first. That one is refused now, and many programs
    stop at a refusal (docs.cilium.io, "Layer 7 Policies")."""
    for docs in (chart, shipper_chart()):
        for pod in _names(docs):
            assert _specs(docs)[pod].get("dnsConfig") == {"options": [{"name": "ndots", "value": "1"}]}, pod


def test_the_log_shipper_asks_for_its_three_places_only():
    docs = shipper_chart()
    assert _names(docs) == {"log-shipper": _egress_names(docs)["log-shipper"]} and len(_names(docs)["log-shipper"]) == 3


def test_the_model_library_does_not_report_to_microsoft():
    """B-166: since version 1.29 ONNX Runtime sends a device id and the machine's make-up to
    mobile.events.data.microsoft.com, unless this variable is set before it loads. Its own function
    `disable_telemetry_events()` still asked for that name."""
    env = {k: v for k, v in os.environ.items() if k != "ORT_DISABLE_TELEMETRY"}
    switched_on = env | {"ORT_DISABLE_TELEMETRY": "0"}   # left over in somebody's shell (B-251)
    for module, given in (("services.kb.embeddings", env), ("services.kb.rerank", env),
                          ("services.ingest.detector", env), ("services.kb.embeddings", switched_on)):
        code = f"import {module}, os; print(os.environ.get('ORT_DISABLE_TELEMETRY'))"
        said = subprocess.run([sys.executable, "-c", code], env=given, cwd=ROOT, capture_output=True, text=True,
                              check=True).stdout.split()
        assert said[-1] == "1", module
    assert "ORT_DISABLE_TELEMETRY=1" in (ROOT / "Dockerfile").read_text(encoding="utf-8")
