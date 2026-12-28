"""The app's side of the policy: asks Open Policy Agent (OPA) and enforces its answer.

The rules themselves live in policy/zta.rego, with their tables in policy/data.json (iteration 2).
OPA runs beside the API
(docker compose: service "opa", http://localhost:8181) and logs every decision it makes.

The decision points have not moved:
- the model is only offered the tools OPA lists for the user's role (tools_for, graph.py),
- every tool checks again before it runs (authorize), and
- the graph asks decide() about every tool call, before anything runs and again just before the tool
  runs. decide() returns allow, deny or approve, a reason, and who must approve.
- the API asks may_approve() before it takes anyone's answer to an approval.

Zero trust means failing closed: if OPA cannot be reached or answers nonsense, every tool is denied
and the model is offered no tools. Nothing falls back to a copy of the rules in Python.

The API also asks OPA about every HTTP request before the endpoint runs: may this role
call this method on this route (authorize_route)? The answer has the same shape as decide().

Iteration 3 adds the taint labels (services/agent/labels.py) to decide()'s input: what the run read
before the call, and whether the person named the email's recipient themselves.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx
import logfire

from services import config, log_privacy

# Local sidecar: never through an HTTP proxy from the environment.
_client = httpx.Client(base_url=config.OPA_URL, timeout=config.OPA_TIMEOUT_SECONDS, trust_env=False)


class PolicyDenied(PermissionError):
    """The signed-in user's role may not use this tool."""


class PolicyUnavailable(RuntimeError):
    """OPA could not be asked, or gave no usable answer. Callers deny."""


def query(path: str, input_doc: dict | None = None) -> Any:
    """One OPA query: POST /v1/data/<path> with {"input": ...}; returns the result. An undefined
    result (no rule matched, unknown path) is an error too: absence of an answer is not a yes."""
    try:
        r = _client.post(f"/v1/data/{path}", json={"input": input_doc or {}})
        r.raise_for_status()
        body = r.json()
    except (httpx.HTTPError, ValueError) as exc:
        logfire.error("policy engine unreachable at {url}: {error}", url=config.OPA_URL, error=log_privacy.safe_error(exc),
                      path=path)
        raise PolicyUnavailable(f"The policy engine is unreachable ({type(exc).__name__}).") from exc
    if "result" not in body:
        raise PolicyUnavailable(f"The policy engine has no answer for {path}.")
    return body["result"]


def table(name: str) -> Any:
    """One of the tables in policy/data.json, as OPA holds it now."""
    return query(f"tables/{name}")


# ---------------------------------------------------------------- tools per role

def tools_for(role: str) -> list[str]:
    """The tools this role may use, in a fixed order. No answer from OPA: no tools."""
    try:
        tools = query("zta/tools_for", {"role": role})
    except PolicyUnavailable:
        return []
    return [str(t) for t in tools] if isinstance(tools, list) else []


def tool_names() -> list[str]:
    """Every tool the policy knows about."""
    return [str(t) for t in table("tool_order")]


def allowed(role: str, tool: str) -> bool:
    return tool in tools_for(role)  # an unknown tool is denied


def authorize(ctx, tool: str) -> None:
    """Raise PolicyDenied unless ctx.role may call `tool`. Every decision is traced (and logged by OPA)."""
    ok = allowed(ctx.role, tool)
    logfire.info("policy: {tool} for {user} ({role}): {decision}", tool=tool, user=ctx.user, role=ctx.role,
                 tenant=ctx.tenant, decision="allow" if ok else "deny")
    if not ok:
        raise PolicyDenied(f"Your role ({ctx.role}) may not use {tool}.")


# ---------------------------------------------------------------- decisions about one tool call

@dataclass(frozen=True)
class Decision:
    verdict: Literal["allow", "deny", "approve"]  # approve: allowed once every approver says yes
    rule: str      # stable id, for traces and the approval card
    reason: str    # one sentence a person can read
    approvers: tuple[str, ...] = field(default=())  # "requester", then roles such as "tl"


def decide(*, tenant: str, role: str, tool: str, args: dict, user: str = "",
           context: dict | None = None) -> Decision:
    """The verdict for one tool call. context: the run's taint labels (services/agent/labels.py).

    The arguments must also fit the tool's schema (services/tool_args.py): a call that OPA would
    allow or send for approval is refused with rule "bad_arguments" when they do not. OPA's own refusal comes
    first, so a role is never told the argument rules of a tool it may not use."""
    from services import tool_args

    bad = tool_args.problem(tool, args)
    input_doc = {"tenant": tenant, "role": role, "user": user, "tool": tool, "args": args, "context": context or {}}
    try:
        d = query("zta/decision", input_doc)
        decision = Decision(d["verdict"], str(d["rule"]), str(d["reason"]), tuple(d.get("approvers") or ()))
    except PolicyUnavailable as exc:
        decision = Decision("deny", "policy_unavailable", f"{exc} Nothing runs until it is back.")
    except (KeyError, TypeError) as exc:
        decision = Decision("deny", "policy_unavailable", f"The policy engine gave an unexpected answer: {exc}.")
    if decision.verdict not in ("allow", "deny", "approve"):
        decision = Decision("deny", "policy_unavailable", f"Unknown verdict {decision.verdict!r}.")
    if decision.verdict == "approve" and not decision.approvers:
        decision = Decision("approve", decision.rule, decision.reason, ("requester",))  # never zero approvers
    if bad and decision.verdict != "deny":
        decision = Decision("deny", "bad_arguments", bad)
    return decision


# ---------------------------------------------------------------- text for a model (ADR 0032)

@dataclass(frozen=True)
class ModelDecision:
    models: tuple[str, ...]   # ids of the models that may be sent this text; empty: none may
    rule: str
    reason: str


def model_call(*, tenant: str, role: str, user: str, sensitive: list[dict], models: list[dict]) -> ModelDecision:
    """Which of `models` ({id, cleared_for}) may be sent a text with these confidential items? Fails closed: without a
    clear answer from OPA, none."""
    try:
        d = query("zta/model_call", {"tenant": tenant, "role": role, "user": user, "context": {"sensitive": sensitive},
                                     "models": models})
        offered = [m["id"] for m in models]
        ids = d["models"] if d["verdict"] == "allow" and isinstance(d["models"], list) else []
        return ModelDecision(tuple(i for i in ids if i in offered), str(d["rule"]), str(d["reason"]))
    except PolicyUnavailable as exc:
        return ModelDecision((), "policy_unavailable", f"{exc} No model gets any text until it is back.")
    except (KeyError, TypeError) as exc:
        return ModelDecision((), "policy_unavailable", f"The policy engine gave an unexpected answer: {exc}.")


# ---------------------------------------------------------------- HTTP routes: role + method + path

def authorize_route(*, method: str, path: str, role: str | None) -> Decision:
    """May this role call `method` on `path`? path is the route's template ("/approvals/{approval_id}"),
    role is None without a token. Verdict allow or deny; rule public_route, route_role, sign_in,
    unknown_route, or policy_unavailable when OPA cannot answer (deny)."""
    try:
        d = query("zta/route", {"method": method, "path": path, "role": role})
        decision = Decision(d["verdict"], str(d["rule"]), str(d["reason"]))
    except PolicyUnavailable as exc:
        return Decision("deny", "policy_unavailable", f"{exc} Every request is refused until it is back.")
    except (KeyError, TypeError) as exc:
        return Decision("deny", "policy_unavailable", f"The policy engine gave an unexpected answer: {exc}.")
    if decision.verdict != "allow":
        decision = Decision("deny", decision.rule, decision.reason)  # anything but a clear allow is a deny
    return decision


def routes_for(role: str) -> list[str]:
    """The routes this role may call, as "METHOD /template". No answer from OPA: none."""
    try:
        routes = query("zta/routes_for", {"role": role})
    except PolicyUnavailable:
        return []
    return [str(r) for r in routes] if isinstance(routes, list) else []


def delegations(agent: str) -> list[str]:
    """The agents this agent may hand a task to (iteration 8). No answer from OPA: none."""
    try:
        return [str(a) for a in (table("delegations") or {}).get(agent, [])]
    except PolicyUnavailable:
        return []


def agent_tools(agent: str) -> list[str]:
    """The tools this agent may call for anyone (iteration 8): the support assistant all of its own, web-researcher
    only web_search. No answer from OPA: none."""
    try:
        return [str(t) for t in (table("agent_tools") or {}).get(agent, [])]
    except PolicyUnavailable:
        return []


def needs_approval() -> frozenset[str]:
    """Tools with effects outside the app: a person approves each call."""
    try:
        return frozenset(table("needs_approval"))
    except PolicyUnavailable:
        return frozenset()


def sensitive_spaces() -> frozenset[str]:
    """Knowledge base sections with confidential data (seed/007_knowledge_base.sql). When OPA is down,
    every section counts as confidential."""
    try:
        return frozenset(table("sensitive_spaces"))
    except PolicyUnavailable:
        return frozenset({"*"})


def link_hosts(tenant: str) -> list[str]:
    """Hosts the answer renderer may keep links to (iteration 3). When OPA is down: none."""
    try:
        return [str(h) for h in table("link_hosts").get(tenant, [])]
    except (PolicyUnavailable, AttributeError):
        return []


def may_approve(*, approver_user: str, approver_role: str, approver_tenant: str,
                requested_by: str, tenant: str, stage: str) -> bool:
    """May this person answer this stage of an approval? Stage "requester": only the person who asked.
    Any other stage is a role (such as "tl"): someone else in the same organisation with that role."""
    try:
        return query("zta/may_approve", {
            "approver": {"user": approver_user, "role": approver_role, "tenant": approver_tenant},
            "request": {"requested_by": requested_by, "tenant": tenant, "stage": stage}}) is True
    except PolicyUnavailable:
        return False


# ---------------------------------------------------------------- iteration 4: budgets and the kill switch

# When OPA cannot answer, a run gets this much and no more (it has no tools then anyway).
FALLBACK_BUDGET = {"model_calls": 2, "tool_calls": 0, "tokens": 20000, "cost_usd": 0.05, "seconds": 60, "per_tool": {}}


def budget(role: str) -> dict:
    """The limits for one run of this role (policy table "budgets"). No answer from OPA: a tiny budget."""
    try:
        b = query("zta/budget", {"role": role})
    except PolicyUnavailable:
        return dict(FALLBACK_BUDGET)
    if not isinstance(b, dict):
        return dict(FALLBACK_BUDGET)
    return {k: b.get(k, FALLBACK_BUDGET[k]) for k in FALLBACK_BUDGET}


def daily_budget(role: str) -> dict[str, dict[str, float]]:
    """What a person of this role may use of the model in a day, and at how much of their company's use they have to
    stop: {"person": {"tokens", "cost_usd"}, "company": {...}} (policy table "daily_budgets"). Raises
    PolicyUnavailable."""
    limits = query("zta/daily_budget", {"role": role})
    try:
        limits = {who: {key: float(limits[who][key]) for key in ("tokens", "cost_usd")}
                  for who in ("person", "company")}
    except (KeyError, TypeError, ValueError) as exc:
        raise PolicyUnavailable("no daily_budget") from exc
    # Nobody would ever reach a limit of NaN or infinity, so an answer with one is refused.
    if not all(0 <= n < math.inf for limit in limits.values() for n in limit.values()):
        raise PolicyUnavailable("no daily_budget")
    return limits


def may_kill(*, actor_user: str, actor_role: str, actor_tenant: str, scope: str, tenant: str,
             owner: str | None) -> bool:
    try:
        return query("zta/may_kill", {"actor": {"user": actor_user, "role": actor_role, "tenant": actor_tenant},
                                      "target": {"scope": scope, "tenant": tenant, "owner": owner}}) is True
    except PolicyUnavailable:
        return False


def may_lift(*, actor_user: str, actor_role: str, actor_tenant: str, tenant: str) -> bool:
    try:
        return query("zta/may_lift", {"actor": {"user": actor_user, "role": actor_role, "tenant": actor_tenant},
                                      "target": {"tenant": tenant}}) is True
    except PolicyUnavailable:
        return False


# ---------------------------------------------------------------- iteration 5: the tool gateway

def gateway(*, method: str, name: str, role: str, tenant: str, scope: list[str], approval: str | None,
            agent: str = "support-assistant") -> Decision:
    """May this tool token make this MCP request? method and name are the Mcp-Method and Mcp-Name headers;
    agent is the token's actor (act.sub): since iteration 8 each agent has its own list of tools."""
    try:
        d = query("zta/gateway", {"method": method, "name": name, "token": {
            "role": role, "tenant": tenant, "scope": list(scope), "approval": approval or "", "agent": agent}})
        decision = Decision(d["verdict"], str(d["rule"]), str(d["reason"]))
    except PolicyUnavailable as exc:
        return Decision("deny", "policy_unavailable", f"{exc} No tool runs until it is back.")
    except (KeyError, TypeError) as exc:
        return Decision("deny", "policy_unavailable", f"The policy engine gave an unexpected answer: {exc}.")
    return decision if decision.verdict == "allow" else Decision("deny", decision.rule, decision.reason)


# ---------------------------------------------------------------- web research (ADR 0026)

def web_question(question: str) -> Decision:
    """May this text go to the public web at all? The rules that need no labels (form, our ids, personal data by its
    shape), for the web tool server, which asks right before it sends. Fails closed."""
    try:
        d = query("zta/web_question", {"args": {"question": question}})
        decision = Decision(d["verdict"], str(d["rule"]), str(d["reason"]))
    except PolicyUnavailable as exc:
        return Decision("deny", "policy_unavailable", f"{exc} Nothing is sent until it is back.")
    except (KeyError, TypeError) as exc:
        return Decision("deny", "policy_unavailable", f"The policy engine gave an unexpected answer: {exc}.")
    return decision if decision.verdict == "allow" else Decision("deny", decision.rule, decision.reason)


def agent_only_tools() -> dict[str, str]:
    """Tools that belong to an agent and to no role, each with the tool whose roles count for it (web_search:
    research). No answer from OPA: none."""
    try:
        return {str(k): str(v) for k, v in table("agent_only_tools").items()}
    except (PolicyUnavailable, AttributeError):
        return {}


def health() -> bool:
    try:
        return isinstance(tools_for("manager"), list) and bool(tools_for("manager"))
    except Exception:
        return False


# ---------------------------------------------------------------- policy version (semantic cache keys)

_version_cache: dict[str, float | str] = {}


def version(max_age_seconds: float = 5.0) -> str:
    """A digest of the rules and tables OPA holds right now. Any edit to policy/ changes it, so an answer
    cached under the old rules is never served under the new ones. Raises PolicyUnavailable."""
    import hashlib
    import json
    import time

    now = time.monotonic()
    if _version_cache and now - float(_version_cache["at"]) < max_age_seconds:
        return str(_version_cache["value"])
    try:
        r = _client.get("/v1/policies")
        r.raise_for_status()
        modules = sorted((m.get("id", ""), m.get("raw", "")) for m in r.json().get("result", []))
    except (httpx.HTTPError, ValueError) as exc:
        raise PolicyUnavailable(f"The policy engine is unreachable ({type(exc).__name__}).") from exc
    tables = query("tables")
    value = hashlib.sha256(json.dumps([modules, tables], sort_keys=True).encode()).hexdigest()[:16]
    _version_cache.update(at=now, value=value)
    return value


# ---------------------------------------------------------------- document upload (Flow 2)

@dataclass(frozen=True)
class UploadDecision:
    verdict: Literal["allow", "deny"]
    rule: str
    reason: str
    trust_tier: str = ""
    quarantine_threshold: float = 0.0


def upload(*, role: str, space: str, kind: str, size: int, stored_documents: int, stored_bytes: int) -> UploadDecision:
    """May this role upload a file of this kind and size to this knowledge base section, and at which trust
    tier? stored_*: what its company stores already, without this file. Fails closed."""
    try:
        d = query("zta/upload", {"role": role, "space": space, "kind": kind, "size": size,
                                 "stored_documents": stored_documents, "stored_bytes": stored_bytes})
        if d["verdict"] != "allow":
            return UploadDecision("deny", str(d["rule"]), str(d["reason"]))
        return UploadDecision("allow", str(d["rule"]), str(d["reason"]), str(d["trust_tier"]),
                              float(d["quarantine_threshold"]))
    except PolicyUnavailable as exc:
        return UploadDecision("deny", "policy_unavailable", f"{exc} Nothing is ingested until it is back.")
    except (KeyError, TypeError, ValueError) as exc:
        return UploadDecision("deny", "policy_unavailable", f"The policy engine gave an unexpected answer: {exc}.")


def upload_options(role: str) -> dict:
    """What the upload page offers this role: the sections it may upload to (each with its trust tier and
    quarantine threshold), the accepted kinds and the size limit. OPA down: no sections, so nothing to offer."""
    try:
        o = query("zta/upload_options", {"role": role})
        return {"sections": [{"space": str(s["space"]), "trust_tier": str(s["trust_tier"]),
                              "quarantine_threshold": float(s["quarantine_threshold"])} for s in o["sections"]],
                "kinds": [str(k) for k in o["kinds"]], "max_bytes": int(o["max_bytes"])}
    except (PolicyUnavailable, KeyError, TypeError, ValueError):
        return {"sections": [], "kinds": [], "max_bytes": 0}


def may_review_ingest(role: str) -> bool:
    try:
        return query("zta/may_review_ingest", {"role": role}) is True
    except PolicyUnavailable:
        return False


def mask_entities() -> list[str]:
    """PII types masked in uploaded documents before they are embedded. OPA down: the full default list."""
    try:
        return [str(e) for e in table("ingest_mask_entities")]
    except PolicyUnavailable:
        return ["EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE", "US_SSN", "US_BANK_NUMBER",
                "IN_AADHAAR", "IN_PAN"]
