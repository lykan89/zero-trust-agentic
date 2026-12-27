"""What the token service gives, and for what (ADR 0037). `asked` names the person a run belongs to and shows the run
ticket of whoever is there: a SecurityContext, or main.py's Asked. What it says about the person counts for nothing
where the ticket says it too."""
from __future__ import annotations

from typing import Any

import psycopg
from pydantic import SecretStr

from services import approval_grants, db
from services.auth import agent_tokens, tickets, tool_tokens

UPLOAD_NOTE_SECONDS = 300   # longer than writing one document takes


def ticket(access_token: str) -> tuple[SecretStr, int]:
    """A run ticket for a person's own access token, and how many seconds it lasts."""
    return tool_tokens.exchange_ticket(access_token)


def exchange(form: dict[str, str]) -> dict[str, Any]:
    """POST /oauth/token (RFC 8693): for the researcher's delegation token, and for other programs of a person."""
    return tool_tokens.exchange_http(form)


def tool_token(asked, tool: str, approval: str | None = None, args_sha256: str | None = None) -> str:
    """A token for one tool for one minute."""
    return tool_tokens.exchange_for(asked, tool, approval=approval, args_sha256=args_sha256)


def agent_token(asked, agent: str, skill: str, *, args_sha256: str, approval: str = "") -> tuple[str, str]:
    """A delegation token for another agent, and the token's id."""
    token, claims = agent_tokens.mint(asked, agent, skill, args_sha256=args_sha256, approval=approval)
    return token, claims["jti"]


def upload_note(asked) -> str:
    """Postgres's note for the upload login, which writes for this person's company only (seed/023)."""
    return db.scope_proof(tickets.owner(asked), "ingest", UPLOAD_NOTE_SECONDS)


def record_approval(asked, *, thread_id: str, run_id: str, call_id: str, tool: str, args_sha256: str,
                    approved_by: list[dict]) -> str | None:
    """An approval grant, or None when this call had one and used it. The last yes is the ticket holder's own; an
    earlier one of the person who asked is the API's word. For an email both have to sign as well (ADR 0038). Nobody
    else can be in the list."""
    there = tickets.holder(asked)
    person = there if asked.user == there.user else tickets.absent(asked, there)
    names = [a.get("by") if isinstance(a, dict) else None for a in approved_by] if isinstance(approved_by, list) else []
    if set(names) != {person.user, there.user}:
        raise tickets.ExchangeRefused("invalid_grant", "Not recorded: an approval counts only from who is here.")
    try:
        return approval_grants.record(person, thread_id=thread_id, run_id=run_id, call_id=call_id, tool=tool,
                                      args_sha256=args_sha256, approved_by=approved_by)
    except psycopg.errors.CheckViolation as exc:   # its text names people and accounts
        raise tickets.ExchangeRefused("invalid_grant",
                                      "Not recorded: the approvers are not the ones this action needs.") from exc
