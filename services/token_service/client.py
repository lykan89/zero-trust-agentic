"""How the rest of the app gets tokens, notes and approvals (ADR 0037).

TOKEN_SERVICE_URL set: over HTTP, from the token service's own process. This one then has the public key alone. Empty:
the same code (issue.py) runs right here. Every refusal is an ExchangeRefused; so is a service that can't be reached
("temporarily_unavailable"), because then nothing may go on.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any

import httpx
from pydantic import SecretStr

from services import config
from services.auth import tokens
from services.auth.tickets import NO_TICKET, ExchangeRefused

from . import issue

UNAVAILABLE = "The token service cannot be reached. Nothing was done."


def check_settings() -> None:
    """Refuses to start an API that could sign tokens next to the token service, or one where nobody can."""
    if config.TOKEN_SERVICE_URL and not tokens.verify_only():
        raise RuntimeError("TOKEN_SERVICE_URL is set, so this process must not hold the signing key: set "
                           "JWT_PUBLIC_KEY_PATH (.env.example, ADR 0037)")
    if tokens.verify_only() and not config.TOKEN_SERVICE_URL:
        raise RuntimeError("JWT_PUBLIC_KEY_PATH is set, so this process cannot sign tokens: set TOKEN_SERVICE_URL too")


@lru_cache(maxsize=1)
def _http() -> httpx.Client:
    """One pool of connections. On this machine or the private network, never through a proxy."""
    return httpx.Client(timeout=httpx.Timeout(15.0, connect=5.0), trust_env=False)


def _post(path: str, **body: Any) -> dict[str, Any]:
    try:
        r = _http().post(f"{config.TOKEN_SERVICE_URL.rstrip('/')}{path}", **body)
        answer = r.json()
        if r.status_code == 200:
            return dict(answer)
        error, description = str(answer["error"]), str(answer["error_description"])
    except (httpx.HTTPError, ValueError, TypeError, KeyError) as exc:
        raise ExchangeRefused("temporarily_unavailable", UNAVAILABLE) from exc
    raise ExchangeRefused(error, description)


def _asked(ctx) -> dict[str, Any]:
    """main.py's Asked."""
    if ctx.ticket is None:
        raise ExchangeRefused("invalid_grant", NO_TICKET)
    return {"ticket": ctx.ticket.get_secret_value(), "user": ctx.user, "role": ctx.role,
            "token_id": str(ctx.token_id), "issued_at": ctx.issued_at.isoformat() if ctx.issued_at else None,
            "session_id": ctx.session_id}


def ticket(access_token: str) -> SecretStr:
    """The run ticket for this access token, for SecurityContext.ticket."""
    if not config.TOKEN_SERVICE_URL:
        return issue.ticket(access_token)[0]
    return SecretStr(_post("/tickets", json={"access_token": access_token})["ticket"])


def tool_token(ctx, tool: str, approval: str | None = None, args_sha256: str | None = None) -> str:
    if not config.TOKEN_SERVICE_URL:
        return issue.tool_token(ctx, tool, approval, args_sha256)
    return _post("/tool-tokens", json={"asked": _asked(ctx), "tool": tool, "approval": approval,
                                       "args_sha256": args_sha256})["token"]


def agent_token(ctx, agent: str, skill: str, *, args_sha256: str, approval: str = "") -> tuple[str, str]:
    """A delegation token, and its id for the audit log."""
    if not config.TOKEN_SERVICE_URL:
        return issue.agent_token(ctx, agent, skill, args_sha256=args_sha256, approval=approval)
    answer = _post("/agent-tokens", json={"asked": _asked(ctx), "agent": agent, "skill": skill,
                                          "args_sha256": args_sha256, "approval": approval or None})
    return answer["token"], answer["token_id"]


def upload_note(ctx) -> str:
    if not config.TOKEN_SERVICE_URL:
        return issue.upload_note(ctx)
    return _post("/upload-notes", json={"asked": _asked(ctx)})["note"]


def record_approval(ctx, **call: Any) -> str | None:
    """call: thread_id, run_id, call_id, tool, args_sha256, approved_by (issue.record_approval)."""
    if not config.TOKEN_SERVICE_URL:
        return issue.record_approval(ctx, **call)
    return _post("/approvals", json={"asked": _asked(ctx), **call})["approval_id"]


def exchange(form: dict[str, str]) -> dict[str, Any]:
    """RFC 8693, as at POST /oauth/token."""
    if not config.TOKEN_SERVICE_URL:
        return issue.exchange(form)
    return _post("/oauth/token", data=form)
