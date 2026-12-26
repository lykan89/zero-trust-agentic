"""The run supervisor (iteration 4): budgets, the kill switch, and the start and end of every run.

Closes F8 (budgets) and, with services/killswitch.py and services/audit.py, F9.

A run is one chat turn. open_run asks OPA for the role's limits (policy table "budgets") and freezes them
in the run's state; after that only usage can change, and only upward (reducer run_reducer), so nothing
the model writes can buy it more. supervisor_gate checks, at the start of every pass of the agent loop:

- the kill switch (an active switch for the tenant, the user or this conversation, or a revoked token),
- model calls, tool calls (and per tool, e.g. at most 3 emails), tokens, cost and active time.

Anything over a limit ends the run through close_run, with an answer that says why, instead of
LangGraph's recursion limit raising an error after 40 steps (the old F8). The approval wait does not count
as active time. Tokens come from the provider's usage report; the scripted model has none, so its tokens
are estimated (4 characters a token) and marked as estimated. Cost counts only when
MODEL_PRICE_INPUT_PER_MTOK / MODEL_PRICE_OUTPUT_PER_MTOK are set.

open_run and close_run write the run.start and run.end audit rows (hash-chained, services/audit.py);
the nodes in between write one row per decision.
"""
from __future__ import annotations

import hashlib
import time
import uuid
from typing import Any

import logfire
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage
from langgraph.config import get_config

from services import audit, config, integrity, killswitch, policy
from services.auth.models import SecurityContext
from services.observability import digest

COUNTERS = ("model_calls", "tool_calls", "input_tokens", "output_tokens", "cost_usd", "paused_seconds")


def run_reducer(old: dict | None, new: dict | None) -> dict:
    """The run record. {"open": True, ...} starts a new run (open_run only). Otherwise limits never change,
    usage only adds up, and the other fields (status, end_reason, paused_at) are overwritten."""
    if not new:
        return old or {}
    if new.get("open") or not old:
        return {k: v for k, v in new.items() if k != "open"}
    merged = dict(old)
    used = dict(old.get("used") or {})
    for key, value in (new.get("used") or {}).items():
        if key == "per_tool":
            per = dict(used.get("per_tool") or {})
            for tool, n in value.items():
                per[tool] = per.get(tool, 0) + n
            used["per_tool"] = per
        else:
            used[key] = round(used.get(key, 0) + value, 6)
    merged["used"] = used
    for key, value in new.items():
        if key not in ("used", "limits", "id", "started"):
            merged[key] = value
    return merged


def thread_id() -> str | None:
    try:
        return get_config()["configurable"].get("thread_id")
    except Exception:  # noqa: BLE001 - outside a run
        return None


def usage(messages_in: list[BaseMessage], response: AIMessage) -> dict[str, Any]:
    """Tokens for one model call: the provider's report, or an estimate (scripted model)."""
    meta = getattr(response, "usage_metadata", None) or {}
    if meta.get("input_tokens") or meta.get("output_tokens"):
        tokens_in, tokens_out, estimated = int(meta.get("input_tokens", 0)), int(meta.get("output_tokens", 0)), False
    else:
        chars_in = sum(len(str(m.content)) for m in messages_in)
        chars_out = len(str(response.content)) + sum(len(str(c.get("args"))) for c in response.tool_calls)
        tokens_in, tokens_out, estimated = chars_in // 4 + 1, chars_out // 4 + 1, True
    cost = (tokens_in * config.MODEL_PRICE_INPUT_PER_MTOK + tokens_out * config.MODEL_PRICE_OUTPUT_PER_MTOK) / 1e6
    return {"input_tokens": tokens_in, "output_tokens": tokens_out, "cost_usd": cost, "estimated": estimated}


def charge_model_call(u: dict[str, Any]) -> dict:
    return {"used": {"model_calls": 1, "input_tokens": u["input_tokens"], "output_tokens": u["output_tokens"],
                     "cost_usd": u["cost_usd"]}}


# Statuses that end a run before or between steps. "integrity" (iteration 6): a prompt failed its signed digest.
# "not_cleared": no model may be sent the confidential text this run has read (model_choice.py).
STOPPED = ("killed", "budget", "integrity", "not_cleared")


def prompt_digest(prompt_template: str) -> str:
    """Recorded at run.start; integrity.prompt_problems checks the templates against the signed manifest (F11)."""
    return hashlib.sha256(prompt_template.encode()).hexdigest()


def open_run(ctx: SecurityContext, mode: str, messages: list[BaseMessage], prompt_template: str) -> dict:
    """State update that starts a run: frozen limits, zero usage, and the kill switch checked once."""
    limits = policy.budget(ctx.role)
    asked = next((str(m.content) for m in reversed(messages) if isinstance(m, HumanMessage)), "")
    run = {"open": True, "id": str(uuid.uuid4()), "started": time.time(), "mode": mode, "limits": limits,
           "used": {k: 0 for k in COUNTERS} | {"per_tool": {}}, "status": "running", "end_reason": None}
    thread = thread_id()
    stop = killswitch.run_stop(ctx, thread)
    tampered = integrity.prompt_problems(mode)
    if tampered:
        audit.record(ctx, "integrity.prompt_mismatch", {"run_id": run["id"], "mode": mode, "problems": tampered,
                                                         "enforced": integrity.enforcing()}, thread_id=thread,
                     required=False)  # the run is refused either way
        logfire.error("integrity: refusing run: {problems}", problems=tampered, user=ctx.user, tenant=ctx.tenant)
    audit.record(ctx, "run.start", {"run_id": run["id"], "mode": mode, "limits": limits, "token_id": str(ctx.token_id),
                                    "message": digest(asked), "prompt_sha256": prompt_digest(prompt_template),
                                    "killed": bool(stop)}, thread_id=thread)
    if stop:
        run |= {"status": "killed", "kill_id": stop["id"], "end_reason": _kill_text(stop)}
    elif tampered and integrity.enforcing():
        run |= {"status": "integrity", "end_reason": "Stopped: the assistant's instructions failed their integrity "
                                                     "check against the signed release manifest. An admin can see "
                                                     "why in the audit log."}
    return {"run": run}


def _kill_text(kill: dict) -> str:
    what = {"tenant": "for the whole organisation", "user": "for this person",
            "conversation": "for this conversation"}.get(kill["scope"], "")
    return f"Stopped by the kill switch {what} (#{kill['id']}, by {kill['created_by']}): {kill['reason']}"


def check(ctx: SecurityContext, run: dict) -> dict | None:
    """Why the run must stop now, or None. Called at every pass of the agent loop."""
    if run.get("status") in STOPPED:
        return {"status": run["status"], "end_reason": run.get("end_reason")}
    stop = killswitch.run_stop(ctx, thread_id())
    if stop:
        return {"status": "killed", "kill_id": stop["id"], "end_reason": _kill_text(stop)}
    limits, used = run.get("limits") or {}, run.get("used") or {}
    tokens = used.get("input_tokens", 0) + used.get("output_tokens", 0)
    active = time.time() - run.get("started", time.time()) - used.get("paused_seconds", 0)
    for over, text in (
            (used.get("model_calls", 0) >= limits.get("model_calls", 0),
             f"{limits.get('model_calls')} model calls"),
            (used.get("tool_calls", 0) > limits.get("tool_calls", 0), f"{limits.get('tool_calls')} tool calls"),
            (tokens >= limits.get("tokens", 0), f"{limits.get('tokens')} tokens"),
            (used.get("cost_usd", 0) > 0 and used.get("cost_usd", 0) >= limits.get("cost_usd", 0),
             f"{limits.get('cost_usd')} USD"),
            (active >= limits.get("seconds", 0), f"{limits.get('seconds')} seconds"),
    ):
        if over:
            return {"status": "budget", "end_reason": f"Stopped: this run used its budget of {text}."}
    return None


def tool_budget(run: dict, calls: list[dict]) -> dict[str, str]:
    """Tool calls in this pass that would go over the run's tool budget: {call_id: reason}."""
    limits, used = run.get("limits") or {}, run.get("used") or {}
    total, per = used.get("tool_calls", 0), dict(used.get("per_tool") or {})
    blocked = {}
    for call in calls:
        total += 1
        per[call["name"]] = per.get(call["name"], 0) + 1
        cap = (limits.get("per_tool") or {}).get(call["name"])
        if total > limits.get("tool_calls", 0):
            blocked[call["id"]] = f"this run may make at most {limits.get('tool_calls')} tool calls"
        elif cap is not None and per[call["name"]] > cap:
            blocked[call["id"]] = f"this run may call {call['name']} at most {cap} times"
    return blocked


def charge_tools(calls: list[dict]) -> dict:
    per: dict[str, int] = {}
    for call in calls:
        per[call["name"]] = per.get(call["name"], 0) + 1
    return {"used": {"tool_calls": len(calls), "per_tool": per}}


def close_run(ctx: SecurityContext, run: dict, answer: str | None) -> dict:
    """run.end in the audit trail; for a stopped run, an answer that says why."""
    status = run.get("status") if run.get("status") in STOPPED else "done"
    used = run.get("used") or {}
    # The person reads why an admin pressed the switch; the logs get its number (kill.pressed has the reason's digest).
    reason = f"kill switch #{run.get('kill_id')}" if status == "killed" else run.get("end_reason")
    audit.record(ctx, "run.end", {"run_id": run.get("id"), "status": status, "end_reason": reason,
                                  "used": used, "answer": digest(answer or "")}, thread_id=thread_id())
    if status != "done":
        logfire.warn("run stopped: {reason}", reason=reason, user=ctx.user, tenant=ctx.tenant,
                     used=used, status=status)
    update: dict[str, Any] = {"run": {"status": status}}
    if status != "done":
        text = (run.get("end_reason") or "Stopped.") + " Nothing more was done in this turn."
        update["messages"] = [AIMessage(content=text, additional_kwargs={"stopped": {
            "status": status, "reason": run.get("end_reason"), "used": used, "limits": run.get("limits")}})]
    return update
