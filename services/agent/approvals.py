"""Approvals, shared by both agent modes (react: graph.py, plan: plan.py).

Iteration 2 asked the person who started the run. Since iteration 2 the policy can name more
approvers, in order (OPA's decision.approvers): "requester" first, then a role. A developer's email
needs the requester and then a team lead of the same organisation: two people, so one careless or
fooled approval is not enough. Each stage is one interrupt(); the API decides who may answer it
(policy.may_approve) and passes who answered, and this module checks that again before it counts.

Answer format (what Command(resume=...) carries):
    {"decisions": {call_id: "approve" | "reject"}, "by": {"user", "role", "tenant"}}
A bare {call_id: decision} also works, as the requester's own answer. Anything missing, or from
someone the policy does not accept for that stage, counts as rejected.
"""
from __future__ import annotations

import logfire
from langgraph.types import interrupt

from services import policy
from services.auth.models import SecurityContext


def ask(ctx: SecurityContext, pending: list[dict], data_read: list[dict]) -> tuple[dict[str, str], list[dict]]:
    """Asks each approval stage in turn. Returns ({call_id: "approved" | "rejected"}, approval log).
    Runs again from the top when the run resumes, so it must have no side effects before interrupt()."""
    stages: list[str] = []
    for action in pending:
        for stage in action.get("approvers") or ["requester"]:
            if stage not in stages:
                stages.append(stage)
    stages.sort(key=lambda s: s != "requester")  # the person who asked always sees it first
    verdicts: dict[str, str] = {}
    log: list[dict] = []
    for stage in stages:
        actions = [a for a in pending if stage in (a.get("approvers") or ["requester"])
                   and verdicts.get(a["call_id"]) != "rejected"]
        if not actions:
            continue
        answer = interrupt({
            "type": "approval", "stage": stage, "requested_by": ctx.user, "requester_name": ctx.display_name,
            "role": ctx.role, "tenant": ctx.tenant, "actions": actions, "data_read": data_read,
            "approved_so_far": [e for e in log if e["decision"] == "approve"],
        })
        decisions, by = _parse(answer, ctx)
        accepted = policy.may_approve(approver_user=by["user"], approver_role=by["role"],
                                      approver_tenant=by["tenant"], requested_by=ctx.user,
                                      tenant=ctx.tenant, stage=stage)
        for a in actions:
            decision = decisions.get(a["call_id"]) if accepted else None
            if decision != "approve":
                verdicts[a["call_id"]] = "rejected"
            log.append({"call_id": a["call_id"], "stage": stage, "by": by["user"],
                        "decision": decision if decision in ("approve", "reject") else "reject"})
            logfire.info("approval: {tool} {decision} by {by} (stage {stage})", tool=a["tool"],
                         decision=log[-1]["decision"], by=by["user"], stage=stage, accepted=accepted,
                         requested_by=ctx.user, args=a["args"])
    for a in pending:
        verdicts.setdefault(a["call_id"], "approved")
    return verdicts, log


def _parse(answer, ctx: SecurityContext) -> tuple[dict, dict]:
    me = {"user": ctx.user, "role": ctx.role, "tenant": ctx.tenant}
    if not isinstance(answer, dict):
        return {}, me
    if "decisions" in answer:
        by = answer.get("by") if isinstance(answer.get("by"), dict) else me
        decisions = answer["decisions"] if isinstance(answer["decisions"], dict) else {}
        return decisions, {k: str(by.get(k, "")) for k in ("user", "role", "tenant")}
    return answer, me
