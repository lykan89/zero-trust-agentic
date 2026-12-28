"""What one person and one company may use of the language model in a day (finding 23, ADR 0042).

A run has limits of its own (supervisor.py). They end one answer that goes on too long, not an account that asks all day
long. So every model call is also added to the person's day (seed/027_daily_model_use.sql), and no further call is made
once the person, or their company, is at the day's limit. The limits are policy: policy/data.json, "daily_budgets". A
day is a day in UTC.

Not counted: the scripted model, which costs nothing. MODEL_DAILY_LIMITS=off switches counting off, on your own machine
only: the red team and the evals ask more in an hour than a person does in a week.
"""
from __future__ import annotations

from typing import Any

from services import config, db, policy

RESET = "It starts again at midnight UTC."


def counting() -> bool:
    return config.MODEL_DAILY_LIMITS and config.MODEL_PROVIDER != "scripted"


def add(ctx, used: dict[str, Any]) -> None:
    """Adds one model call, right after it was made."""
    if counting():
        db.scoped_rows(ctx, "SELECT add_model_use(%s::bigint, %s::numeric)",
                       (used["input_tokens"] + used["output_tokens"], round(used["cost_usd"], 6)))


def reached(ctx) -> str | None:
    """Why this person gets no further model call today, or None."""
    if not counting():
        return None
    try:
        limits = policy.daily_budget(ctx.role)
    except policy.PolicyUnavailable:
        return "Stopped: today's limits cannot be checked right now."
    [(tokens, cost, company_tokens, company_cost)] = db.scoped_rows(ctx, "SELECT * FROM model_use_today()")
    for who, limit, so_far, spent in (("you have", limits["person"], tokens, cost),
                                      ("your company has", limits["company"], company_tokens, company_cost)):
        # The cost is 0 when no price is set (MODEL_PRICE_INPUT_PER_MTOK); the tokens always count.
        if so_far >= limit["tokens"] or spent and spent >= limit["cost_usd"]:
            return f"Stopped: {who} used up today's share of the assistant. {RESET}"
    return None
