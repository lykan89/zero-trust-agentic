"""The support assistant's side of A2A (iteration 8): hand one task to another agent, safely.

delegate(ctx, agent, skill, text) does, in this order, and refuses (ToolCallFailed, safe to show the model)
on the first thing that is not as released:

1. the pin: the release manifest (signature checked) names the agent's card digest and URL;
2. the card: fetched from the agent's own URL; its signature must be the release key's (services/a2a/cards.py),
   its digest the pinned one, its interface URL the pinned one, and it must offer the skill;
3. OPA: this agent may delegate to that one (table delegations) and the person's token is not revoked;
4. the token: a delegation token for that agent, that skill and this one question (services/auth/agent_tokens.py),
   never the person's access token;
5. the call: JSON-RPC SendMessage with A2A-Version 1.0; the answer must be a completed Task.

The answer is another agent's text, written from web pages: the graph fences it as untrusted data, like an article
(labels.DATA_TOOLS). Its source list is checked entry by entry (services/web/sources.py), a citation with no source
behind it is removed, and when it refuses or fails, the model gets one of the sentences below (REFUSED), never the
other agent's own words. With A2A_WEB_RESEARCHER_URL empty the researcher runs in this process and is reached through
ASGI at the URL in its card (no port is opened); set it to call a researcher running on its own.
The setting says where the researcher is, the card who it is: in the cluster the two addresses differ (ADR 0040).
"""
from __future__ import annotations

import asyncio
import concurrent.futures
import uuid
from typing import Any

import httpx
import logfire

from services import approval_grants, audit, config, integrity, log_privacy
from services.auth.tickets import ExchangeRefused
from services.gateway.client import ToolCallFailed
from services.token_service import client as token_service
from services.web import sources

from . import cards

MAX_ANSWER = 4000
MAX_TOKENS = 100_000   # in one model call of the other agent; more is not believed
SECONDS = 90.0   # the web search may take 30, then the researcher's model writes

# What the model is told when the other agent gives a reason instead of an answer: by its reason code.
REFUSED = {
    "limit": "Web research has reached its limit for today. Do not try again; say so, and that nothing was searched.",
    "unreachable": "The web could not be reached. Say so; do not answer from memory as if it had been searched.",
    "not_set_up": "Web research is not set up here.",
    "question_changed": "Not done: the question that arrived is not the one that was allowed.",
    "kill_switch": "Not done: stopped by the kill switch.",
    "integrity": "Not done: the web researcher is not the released one.",
}
FAILED = "Web research failed. No page was read."


def _in_process() -> bool:
    return not config.env("A2A_WEB_RESEARCHER_URL")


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
        from .researcher import in_process_app

        transport = httpx.ASGITransport(app=in_process_app)
    return httpx.AsyncClient(transport=transport, timeout=httpx.Timeout(SECONDS, connect=5.0), trust_env=False)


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


def _refusal(reply: dict) -> str:
    """The reason code of an error answer, if it is one we know."""
    data = reply["error"].get("data") if isinstance(reply["error"], dict) else None
    reason = data.get("reason") if isinstance(data, dict) else None
    return reason if isinstance(reason, str) and reason in REFUSED else "failed"


def _usage(said: Any) -> dict[str, int]:
    """The tokens of the other agent's own model call, for this run's bill (ADR 0042). It is the other agent's word: a
    number that is too high counts as MAX_TOKENS, and what is no number as none."""
    said = said if isinstance(said, dict) else {}
    return {key: min(n, MAX_TOKENS) if type(n := said.get(key)) is int and n >= 0 else 0
            for key in ("input_tokens", "output_tokens")}


def _read_task(reply: Any) -> dict[str, Any]:
    """{"text", "sources", "dropped" (pages left out), "task" (its id), "usage"} of a completed Task. Raises ValueError
    for anything else."""
    try:
        task = reply["result"]["task"]
        if task["status"]["state"] != "TASK_STATE_COMPLETED":
            raise ValueError("the task is not completed")
        [artifact] = task["artifacts"]
        text = "\n".join(str(p["text"]) for p in artifact["parts"])
        metadata = artifact["metadata"]
        dropped = metadata["dropped"]
        listed = sources.checked(metadata["sources"])
        found = {"task": str(task["id"])[:64], "usage": _usage(metadata.get("usage"))}
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("not a Task as A2A 1.0 describes it") from exc
    if type(dropped) is not int or not 0 <= dropped <= sources.MAX_SOURCES:
        dropped = 0
    return found | {"text": sources.cite_only(text[:MAX_ANSWER], {s["n"] for s in listed}), "sources": listed,
                    "dropped": dropped}


def delegate(ctx, agent: str, skill: str, text: str, approval: str = "") -> dict[str, Any]:
    """Hands one question to `agent`; returns {"text", "sources", "dropped", "task", "usage"}. Raises ToolCallFailed.
    approval: the approval grant's id, when the person had to say yes to this question."""
    url = cards.researcher_url() if agent == "web-researcher" else ""
    detail: dict[str, Any] = {"agent": agent, "skill": skill}
    try:
        if not url:
            raise cards.CardRefused(f"no address is configured for {agent}")
        card = _run(_get_card(url))
        detail["card"] = cards.digest(card)[:16]
        check_card(agent, skill, card)
        digest = approval_grants.args_digest("research", {"question": text})
        token, token_id = token_service.agent_token(ctx, agent, skill, args_sha256=digest, approval=approval)
    except (cards.CardRefused, ExchangeRefused, httpx.HTTPError, ValueError) as exc:
        reason = str(exc) or type(exc).__name__
        audit.record(ctx, "a2a.refused", detail | {"reason": reason[:300]}, required=False)
        logfire.warn("a2a: not delegating to {agent}: {reason}", agent=agent, reason=log_privacy.safe_error(exc), user=ctx.user)
        raise ToolCallFailed(f"Not delegated to {agent}: {reason.rstrip('.')}.") from exc
    body = {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [{"text": text}]}}}
    try:
        r = _run(_send(url, token, body))
        reply = r.json()
        if isinstance(reply, dict) and "error" in reply:
            reason = _refusal(reply)
            audit.record(ctx, "a2a.refused", detail | {"reason": reason, "status": r.status_code}, required=False)
            raise ToolCallFailed(REFUSED.get(reason, FAILED))
        answer = _read_task(reply)
    except (httpx.HTTPError, ValueError) as exc:
        logfire.warn("a2a: no answer from {agent}: {error}", agent=agent, error=type(exc).__name__, user=ctx.user)
        audit.record(ctx, "a2a.refused", detail | {"reason": f"no usable answer ({type(exc).__name__})"}, required=False)
        raise ToolCallFailed(FAILED) from exc
    audit.record(ctx, "a2a.delegated", detail | {"task": answer["task"], "token": token_id, "approval": approval,
                                                 "hosts": [s["address"].split("/")[0] for s in answer["sources"]],
                                                 "dropped": answer["dropped"]})
    return answer
