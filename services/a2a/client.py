"""The support assistant's side of A2A (iteration 8): hand one task to another agent, safely.

delegate(ctx, agent, skill, text) does, in this order, and refuses (ToolCallFailed, safe to show the model)
on the first thing that is not as released:

1. the pin: the release manifest (signature checked) names the agent's card digest and URL;
2. the card: fetched from the agent's own URL; its signature must be the release key's (services/a2a/cards.py),
   its digest the pinned one, its interface URL the pinned one, and it must offer the skill;
3. OPA: this agent may delegate to that one (table delegations) and the person's token is not revoked;
4. the token: a delegation token for that agent and skill only (services/auth/agent_tokens.py), never the
   person's access token;
5. the call: JSON-RPC SendMessage with A2A-Version 1.0; the answer must be a completed Task.

The answer is another agent's text (written by its own model): the graph fences it as
untrusted data, like an article (labels.DATA_TOOLS). The articles it used label the run like a kb_search
would: article_labels() looks their sections and readers up in Postgres, as the person, so the email rules
(taint_confidential: no write-down) see what the researcher read without taking its word for it.
With A2A_KB_RESEARCHER_URL empty the researcher runs in this process and is reached through ASGI at the URL
in its card (no port is opened); set it to call a researcher running on its own.
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import uuid
from typing import Any

import httpx
import logfire

from services import audit, config, integrity
from services.auth import agent_tokens
from services.gateway.client import ToolCallFailed

from . import cards

MAX_ANSWER = 4000


def _in_process() -> bool:
    return not config.env("A2A_KB_RESEARCHER_URL")


def _base(url: str) -> str:
    return url.rsplit("/a2a", 1)[0]


def _run(coro) -> Any:
    """Runs a coroutine from sync code, also when this thread already has an event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


async def _get_card(url: str) -> dict:
    async with _client() as client:
        r = await client.get(_base(url) + cards.CARD_PATH)
    if r.status_code != 200:
        raise cards.CardRefused(f"the agent served no Agent Card ({r.status_code})")
    card = r.json()
    if not isinstance(card, dict):
        raise cards.CardRefused("the Agent Card is not a JSON object")
    return card


async def _send(url: str, token: str, body: dict) -> httpx.Response:
    async with _client() as client:
        return await client.post(url, json=body, headers={"Authorization": f"Bearer {token}",
                                                          "A2A-Version": cards.PROTOCOL_VERSION})


def _client() -> httpx.AsyncClient:
    transport = None
    if _in_process():
        from .researcher import app

        transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(60.0, connect=5.0), trust_env=False)


def check_card(agent: str, skill: str, card: dict) -> dict:
    """The pinned, signed card, or CardRefused. Returns the pin."""
    try:
        pin = integrity.manifest().get("agents", {}).get(agent)
        key = integrity._public_key()
    except integrity.IntegrityError as exc:
        raise cards.CardRefused(f"the release manifest is not valid ({exc})") from exc
    if not pin:
        raise cards.CardRefused(f"the release manifest pins no card for {agent}")
    cards.verify(card, key, integrity.key_id(key))
    if cards.digest(card) != pin["card_sha256"]:
        raise cards.CardRefused(f"the Agent Card of {agent} is signed but is not the pinned card "
                                f"(pinned {pin['card_sha256'][:12]}, served {cards.digest(card)[:12]})")
    urls = [i.get("url") for i in card.get("supportedInterfaces", []) if isinstance(i, dict)]
    if urls[:1] != [pin["url"]]:
        raise cards.CardRefused(f"the Agent Card points to {urls[:1]}, not the pinned {pin['url']}")
    if skill not in {s.get("id") for s in card.get("skills", []) if isinstance(s, dict)}:
        raise cards.CardRefused(f"{agent} does not offer the skill {skill}")
    return pin


LABEL_SQL = "SELECT id, space, title, visible_to, customer FROM kb_articles WHERE tenant = %s AND id = ANY(%s)"


def article_labels(ctx, ids: list[str]) -> list[dict[str, Any]]:
    """Section and readers of each article the researcher used, from Postgres with the person's row-level
    security. An id that cannot be looked up counts as confidential, readable by nobody (fails closed)."""
    from services.db import scoped_rows

    ids = [str(i) for i in ids][:20]
    if not ids:
        return []
    try:
        rows = {r[0]: r for r in scoped_rows(ctx, LABEL_SQL, (ctx.tenant, ids))}
    except Exception as exc:  # noqa: BLE001  any database problem: label everything as confidential
        logfire.warn("a2a: could not label the researcher's articles ({error})", error=type(exc).__name__)
        rows = {}
    return [{"id": r[0], "space": r[1], "title": r[2], "readers": list(r[3] or []), "customer": r[4]}
            if (r := rows.get(i)) else {"id": i, "space": None, "title": i, "readers": [], "customer": None}
            for i in ids]


def delegate(ctx, agent: str, skill: str, text: str) -> dict[str, Any]:
    """Hands one task to `agent`; returns {"text", "articles", "labels", "task"}. Raises ToolCallFailed."""
    url = cards.researcher_url() if agent == "kb-researcher" else ""
    detail: dict[str, Any] = {"agent": agent, "skill": skill}
    try:
        if not url:
            raise cards.CardRefused(f"no address is configured for {agent}")
        card = _run(_get_card(url))
        detail["card"] = cards.digest(card)[:16]
        check_card(agent, skill, card)
        token, claims = agent_tokens.mint(ctx, agent, skill)
    except (cards.CardRefused, agent_tokens.DelegationRefused, httpx.HTTPError, ValueError) as exc:
        reason = str(exc) or type(exc).__name__
        audit.record(ctx, "a2a.refused", detail | {"reason": reason[:300]}, required=False)
        logfire.warn("a2a: not delegating to {agent}: {reason}", agent=agent, reason=reason, user=ctx.user)
        raise ToolCallFailed(f"Not delegated to {agent}: {reason}.") from exc
    body = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"text": text[:1000]}]}}}
    try:
        r = _run(_send(url, token, body))
        reply = r.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise ToolCallFailed(f"{agent} is unreachable ({type(exc).__name__}). Nothing was done.") from exc
    if "error" in reply:
        raise ToolCallFailed(f"{agent} refused: {reply['error'].get('message', 'no reason given')}")
    task = (reply.get("result") or {}).get("task") or {}
    if (task.get("status") or {}).get("state") != "TASK_STATE_COMPLETED":
        raise ToolCallFailed(f"{agent} did not complete the task.")
    parts = [p.get("text", "") for a in task.get("artifacts", []) for p in a.get("parts", []) if isinstance(p, dict)]
    articles = [i for a in task.get("artifacts", []) for i in (a.get("metadata") or {}).get("articles", [])]
    audit.record(ctx, "a2a.delegated", detail | {"task": task.get("id"), "token": claims["jti"],
                                                 "articles": articles[:20]})
    return {"text": "\n".join(parts)[:MAX_ANSWER], "articles": articles, "labels": article_labels(ctx, articles),
            "task": task.get("id")}
