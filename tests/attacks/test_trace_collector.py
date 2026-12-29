"""Traces from AWS (ADR 0049), read from the rendered chart. A token for Logfire in each pod, and a way out to it, would
give every one of them a door to the internet. So one pod has both, and the others may only hand it their traces."""
import re

import pytest
import yaml

from tests.attacks.test_dns_names import INSIDE, _dns_rules, _names
from tests.attacks.test_security_review import ROOT, _pods, _rendered_chart
from tests.attacks.test_web_researcher_chart import ON, _egress_names, _env, _flows

LOGFIRE = "logfire-us.pydantic.dev"
COLLECTOR = "trace-collector"
ENDPOINT = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"


@pytest.fixture(scope="module")
def on() -> list[dict]:
    return _rendered_chart("--namespace", "zta", *ON, "--set", "logfire.enabled=true")


@pytest.fixture(scope="module")
def off() -> list[dict]:
    return _rendered_chart("--namespace", "zta", *ON)


def _ours(docs) -> set[str]:
    """The pods that run our own program."""
    return {pod for pod, spec in _pods(docs).items() if "/zta/app@" in spec["containers"][0]["image"]}


def _config(docs) -> dict:
    [found] = [d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == COLLECTOR]
    return yaml.safe_load(found["data"]["config.yaml"])


def test_off_by_default_there_is_no_collector_and_no_way_out(off):
    assert COLLECTOR not in _pods(off) and not any(COLLECTOR in flow for flow in _flows(off))
    assert "logfire-us" not in str(off) and ENDPOINT not in str(off)


def test_only_the_collector_may_reach_logfire(on):
    assert {pod for pod, names in _egress_names(on).items() if any("logfire" in n for n in names)} == {COLLECTOR}
    assert _egress_names(on)[COLLECTOR] == {LOGFIRE, "ssm.us-east-1.amazonaws.com"}
    assert _names(on)[COLLECTOR] == _egress_names(on)[COLLECTOR]


def test_only_the_collector_gets_the_token(on):
    readers = {(pod, c["name"]) for pod, spec in _pods(on).items()
               for c in spec["containers"] + spec.get("initContainers", [])
               if "/run/zta/logfire" in str(c) or "/zta/logfire-token" in str(c)}
    assert readers == {(COLLECTOR, "logfire-key"), (COLLECTOR, COLLECTOR)}
    assert "LOGFIRE_TOKEN" not in str(on)
    assert not any("logfire" in str(d).lower() for d in on if d["kind"] == "Secret")
    # Read from memory by the collector itself: neither in its arguments nor in its environment, where others see it.
    headers = _config(on)["exporters"]["otlp_http"]["headers"]
    assert headers == {"Authorization": "Bearer ${file:/run/zta/logfire/token}"}
    [volume] = [v for v in _pods(on)[COLLECTOR]["volumes"] if v["name"] == "logfire-key"]
    assert volume["emptyDir"]["medium"] == "Memory"


def test_every_program_of_ours_hands_its_traces_to_the_collector_and_nobody_else_may(on):
    ours = _ours(on)
    senders = {pod.removesuffix("-1") if pod.startswith("migrate") else pod for pod in ours}
    assert {"api", "ui", "gateway", "token-service", "approval-page", "mcp-web", "researcher", "migrate"} <= senders
    assert {a for a, b in _flows(on) if b == COLLECTOR} == senders
    for pod in ours:
        assert _env(_pods(on)[pod]["containers"][0])[ENDPOINT] == f"http://{COLLECTOR}:4318/v1/traces", pod
    for pod in senders:
        assert COLLECTOR + INSIDE in _names(on)[pod], pod


def test_the_collector_calls_nobody_inside(on):
    assert not any(a == COLLECTOR for a, b in _flows(on))
    assert all(ports.get("rules", {}).get("dns") for pod, ports in _dns_rules(on) if pod == COLLECTOR)


def test_the_collector_takes_traces_only_and_prints_none(on):
    config = _config(on)
    assert list(config["service"]["pipelines"]) == ["traces"]
    [exporter] = config["service"]["pipelines"]["traces"]["exporters"]
    assert config["exporters"][exporter]["endpoint"] == f"https://{LOGFIRE}"
    assert list(config["exporters"]) == [exporter]   # no "debug", which prints what it gets
    assert config["service"]["pipelines"]["traces"]["processors"][0] == "memory_limiter"
    [container] = _pods(on)[COLLECTOR]["containers"]
    assert container["securityContext"]["readOnlyRootFilesystem"] is True
    assert container["image"] in yaml.safe_load((ROOT / "deploy/chart/values.yaml").read_text())["images"].values()


def test_the_region_of_the_project_decides_the_address():
    docs = _rendered_chart("--set", "logfire.enabled=true", "--set", "logfire.region=eu")
    assert _egress_names(docs)[COLLECTOR] >= {"logfire-eu.pydantic.dev"} and LOGFIRE not in str(docs)


def test_terraform_gives_the_token_to_one_identity_only_when_switched_on():
    app = (ROOT / "infra/session/app.tf").read_text(encoding="utf-8")
    assert app.count("var.logfire_token_parameter") == 2   # the pod's own policy, and its name for the chart
    roles = re.search(r"pod_roles = merge\((.*?)\n  \} : \{\}\)", app, re.S).group(1)
    assert 'service_account = "zta-trace-collector"' in roles.split("var.enable_logfire ?")[1]
    variables = (ROOT / "infra/session/variables.tf").read_text(encoding="utf-8")
    switch = re.search(r'variable "enable_logfire" \{(.*?)\n\}', variables, re.S).group(1)
    assert re.search(r"default\s+= false", switch)
