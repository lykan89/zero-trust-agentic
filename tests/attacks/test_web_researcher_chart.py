"""Web research in the cloud files (deploy/chart, infra/session; ADR 0026), read from the rendered chart. Nothing here
runs on AWS. What must hold: off by default, one pod may reach Firecrawl, only that pod gets its key, and the
researcher has a pod of its own with none of the API's powers (ADR 0040): not its network rules, not its AWS identity,
no folder in common. Also who may ask the token service (ADR 0037)."""
import re

import pytest

from tests.attacks.test_security_review import ROOT, _pods, _rendered_chart

ON = ("--set", "webResearch.enabled=true")
FIRECRAWL = "api.firecrawl.dev"


@pytest.fixture(scope="module")
def on() -> list[dict]:
    return _rendered_chart(*ON)


@pytest.fixture(scope="module")
def off() -> list[dict]:
    return _rendered_chart()


def _container(docs, pod: str, name: str) -> dict:
    return next(c for c in _pods(docs)[pod]["containers"] if c["name"] == name)


def _env(container: dict) -> dict:
    return {e["name"]: e["value"] if "value" in e else e["valueFrom"]["secretKeyRef"]["key"] for e in container["env"]}


def _egress_names(docs) -> dict[str, set[str]]:
    """Pod name -> the internet names it may reach."""
    return {d["spec"]["endpointSelector"]["matchLabels"]["app.kubernetes.io/name"]:
            {f["matchName"] for rule in d["spec"]["egress"] for f in rule.get("toFQDNs", [])}
            for d in docs if d["kind"] == "CiliumNetworkPolicy"
            and any("toFQDNs" in rule for rule in d["spec"]["egress"])}


def _flows(docs) -> set[tuple[str, str]]:
    """(from, to) for every pod-to-pod flow, as the receiving side allows it."""
    return {(peer["podSelector"]["matchLabels"]["app.kubernetes.io/name"], d["metadata"]["name"].removeprefix("flows-"))
            for d in docs if d["kind"] == "NetworkPolicy" and d["metadata"]["name"].startswith("flows-")
            for rule in d["spec"].get("ingress") or [] for peer in rule["from"] if "podSelector" in peer}


def test_off_by_default_there_is_no_pod_no_way_out_and_no_offer(off):
    assert "mcp-web" not in _pods(off)
    assert all(FIRECRAWL not in names for names in _egress_names(off).values())
    assert _env(_container(off, "api", "api"))["WEB_RESEARCH"] == "off"
    assert not any("mcp-web" in flow for flow in _flows(off))
    # The gateway never falls back to a web tool server inside its own process.
    assert _env(_container(off, "gateway", "gateway"))["MCP_WEB_URL"] == "http://mcp-web:8515/mcp"


def test_only_the_web_tool_server_may_reach_firecrawl(on):
    assert {pod for pod, names in _egress_names(on).items() if FIRECRAWL in names} == {"mcp-web"}
    assert _egress_names(on)["mcp-web"] == {FIRECRAWL, "ssm.us-east-1.amazonaws.com"}
    # And only the gateway may reach it; it reaches the database, Vault and OPA.
    assert {a for a, b in _flows(on) if b == "mcp-web"} == {"gateway"}
    assert {b for a, b in _flows(on) if a == "mcp-web"} == {"postgres", "vault", "opa"}


def test_only_the_web_tool_server_gets_the_firecrawl_key(on):
    readers = {(pod, c["name"]) for pod, spec in _pods(on).items()
               for c in spec["containers"] + spec.get("initContainers", []) if "firecrawl" in str(c).lower()}
    assert readers == {("mcp-web", "mcp-web"), ("mcp-web", "web-key")}
    web = _container(on, "mcp-web", "mcp-web")
    assert "FIRECRAWL_API_KEY" not in _env(web)   # read from memory at start, never in the manifest
    assert _env(web)["VAULT_SECRET_ID_WEB"] == "vault-secret-id-web" and _env(web)["WEB_RESEARCH"] == "on"
    assert not any("firecrawl" in str(d).lower() for d in on if d["kind"] == "Secret")


def test_the_researcher_holds_none_of_the_apis_powers(on):
    spec, api = _pods(on)["researcher"], _container(on, "api", "api")
    [researcher] = spec["containers"]
    env = _env(researcher)
    assert env["JWT_PUBLIC_KEY_PATH"] == "/var/run/zta/jwt/public.pem" and env["VAULT_IDENTITY"] == "researcher"
    assert env["TOOL_GATEWAY_URL"] == "http://gateway:8510/mcp"
    assert env["TOKEN_SERVICE_URL"] == "http://token-service:8516"
    assert env["API_URL"] == "http://localhost:8500"   # nobody calls it: its client id is made of it
    assert not {"JWT_PRIVATE_KEY_PATH", "VAULT_TOKEN", "KEYCLOAK_CLIENT_SECRET", "SMTP_HOST", "GUARDRAIL_ID"} & set(env)
    assert {n: v for n, v in env.items() if n.startswith("VAULT_SECRET_ID_")} \
        == {"VAULT_SECRET_ID_RESEARCHER": "vault-secret-id-researcher"}
    assert "VAULT_SECRET_ID_RESEARCHER" not in _env(api)
    assert {v["secret"]["secretName"] for v in spec["volumes"] if "secret" in v} == {"zta-jwt-public"}
    assert not any(m["mountPath"].startswith("/data/uploads") for m in researcher["volumeMounts"])


def test_no_two_programs_of_ours_share_a_pod(on):
    """B-167: containers of one pod share its address, its network rules, its AWS identity and every volume both mount.
    The researcher, which reads strangers' web pages, could read and change what the API kept in /tmp."""
    assert [pod for pod, spec in _pods(on).items() if len(spec["containers"]) != 1] == []
    accounts = {pod: spec.get("serviceAccountName") or "default" for pod, spec in _pods(on).items()}
    own = {pod for pod, spec in _pods(on).items() if "/zta/app@" in spec["containers"][0]["image"]}
    assert {"api", "researcher", "migrate-1"} <= own
    for pod in own:   # the others are programs of third parties and share "default", which gets no AWS role
        assert accounts[pod] != "default" and list(accounts.values()).count(accounts[pod]) == 1, pod


def test_the_researcher_reaches_only_what_its_one_question_needs(on, off):
    flows = _flows(on)
    assert {a for a, b in flows if b == "researcher"} == {"api"}
    assert {b for a, b in flows if a == "researcher"} == {"gateway", "token-service", "portkey", "postgres", "vault"}
    assert _egress_names(on)["researcher"] == {"ssm.us-east-1.amazonaws.com"}   # its model key, at start
    # Switched off, it does not exist, and nobody has a way to it.
    assert "researcher" not in _pods(off) and "researcher" not in _egress_names(off)
    assert not any("researcher" in flow for flow in _flows(off))


@pytest.mark.parametrize("chart", ["on", "off"])
def test_the_api_calls_the_researcher_in_its_own_pod(chart, request):
    """Also when it is switched off: an empty address would start the researcher inside the API's process."""
    docs = request.getfixturevalue(chart)
    assert _env(_container(docs, "api", "api"))["A2A_WEB_RESEARCHER_URL"] == "http://researcher:8520/a2a"
    services = {d["metadata"]["name"]: d["spec"]["ports"][0]["port"] for d in docs if d["kind"] == "Service"}
    assert services.get("researcher") == (8520 if chart == "on" else None)


def test_who_reaches_the_token_service(on, off):
    """The researcher swaps its delegation token there. It holds no ticket, so that is all it gets."""
    assert {a for a, b in _flows(on) if b == "token-service"} == {"api", "researcher"}
    assert {a for a, b in _flows(off) if b == "token-service"} == {"api"}
    assert {b for a, b in _flows(on) if a == "token-service"} == {"postgres", "vault", "opa", "keycloak"}
    assert "token-service" not in _egress_names(on)   # nothing outside the cluster


def test_every_vault_identity_has_its_own_secret_id_everywhere():
    """vault/init.sh, the chart and Terraform name the same identities: a missing one would log in with its dev value."""
    init = re.search(r"^for name in ([a-z -]+); do$", (ROOT / "vault/init.sh").read_text(encoding="utf-8"), re.M)
    identities = set(init.group(1).split())
    assert {"web", "researcher", "tokens"} <= identities
    job = next(d for d in _rendered_chart() if d["metadata"]["name"].startswith("vault-init-"))
    env = {e["name"] for e in job["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert {f"SECRET_ID_{i.upper().replace('-', '_')}" for i in identities} <= env
    app = (ROOT / "infra/session/app.tf").read_text(encoding="utf-8")
    made = re.search(r'"vault_secret_id" \{\s+for_each = toset\(\[([^\]]+)\]', app).group(1)
    assert set(re.findall(r'"([a-z-]+)"', made)) == identities


def test_terraform_gives_the_key_to_one_identity_only_when_switched_on():
    app = (ROOT / "infra/session/app.tf").read_text(encoding="utf-8")
    assert app.count("var.firecrawl_api_key_parameter") == 2   # the pod's own policy, and its name for the chart
    variables = (ROOT / "infra/session/variables.tf").read_text(encoding="utf-8")
    switch = re.search(r'variable "enable_web_research" \{(.*?)\n\}', variables, re.S).group(1)
    assert re.search(r"default\s+= false", switch)


def test_terraform_gives_the_researcher_the_model_and_nothing_else_of_the_apis():
    app = (ROOT / "infra/session/app.tf").read_text(encoding="utf-8")
    roles = re.search(r"pod_roles = merge\(\{(.*?)\n  \} : \{\}\)", app, re.S).group(1)
    always, only_with_web = roles.split("var.enable_web_research ?")
    assert "zta-researcher" not in always and 'service_account = "zta-researcher"' in only_with_web
    policy = re.search(r'data "aws_iam_policy_document" "researcher" \{(.*?)\n\}', app, re.S).group(1)
    assert "source_policy_documents = [data.aws_iam_policy_document.model.json]" in policy
    model = re.search(r'data "aws_iam_policy_document" "model" \{(.*?)\n\}', app, re.S).group(1)
    assert set(re.findall(r'"(\w+:\w+)"', model)) == {"ssm:GetParameter", "bedrock:InvokeModel",
                                                       "bedrock:InvokeModelWithResponseStream"}
