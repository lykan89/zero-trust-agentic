"""The support assistant as an A2A 1.0 server (iteration 8): POST /a2a on the API, card at
GET /.well-known/agent-card.json (signed, from manifests/agent-cards/support-assistant.json).

Another agent (or a person's client) sends JSON-RPC SendMessage with the person's access token and the header
A2A-Version: 1.0. It is the same turn as POST /chat: the same route rule, kill switch, budgets, OPA and
approvals; the message's contextId is the conversation id. The answer is a Task:

    done                         TASK_STATE_COMPLETED, the answer as an artifact; when the web was searched for it,
                                 metadata.webSourcesNotVerified holds the pages (web_sources in POST /chat)
    an approval is needed        TASK_STATE_INPUT_REQUIRED: the person approves in the app; nothing ran
    stopped (kill, budget, ...)  TASK_STATE_FAILED, with the reason
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from fastapi import HTTPException
from fastapi.responses import JSONResponse

from services import disguise

from . import cards

STATES = {"done": "TASK_STATE_COMPLETED", "approval_required": "TASK_STATE_INPUT_REQUIRED",
          "waiting_for_approver": "TASK_STATE_INPUT_REQUIRED", "stopped": "TASK_STATE_FAILED"}


def _error(rpc_id, code: int, message: str, status: int = 200) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}},
                        status_code=status)


def _conversation(context_id: Any) -> uuid.UUID:
    try:
        return uuid.UUID(str(context_id))
    except ValueError:
        return uuid.uuid4()


def handle(body: Any, version: str | None, run_turn: Callable[[str, uuid.UUID], Any]):
    """run_turn(message, conversation_id) is the API's chat turn; returns its dict or a JSONResponse."""
    rpc_id = body.get("id") if isinstance(body, dict) else None
    if version != cards.PROTOCOL_VERSION:
        return _error(rpc_id, -32600, f"A2A-Version must be {cards.PROTOCOL_VERSION}.", 400)
    if not isinstance(body, dict) or body.get("jsonrpc") != "2.0" or body.get("method") != "SendMessage":
        return _error(rpc_id, -32601, "Only the JSON-RPC method SendMessage.")
    message = (body.get("params") or {}).get("message") or {}
    text = " ".join(str(p.get("text", "")) for p in message.get("parts", []) if isinstance(p, dict))
    text = disguise.visible(text).strip()   # as POST /chat does it: a message of letters nobody sees is an empty one
    if not text or len(text) > 4000:
        return _error(rpc_id, -32602, "Send one text part of 1 to 4000 characters.", 400)
    conversation = _conversation(message.get("contextId") or uuid.uuid4())
    try:
        out = run_turn(text, conversation)
    except HTTPException as exc:
        return _error(rpc_id, -32003, f"Refused ({exc.status_code}): {exc.detail}", exc.status_code)
    if isinstance(out, JSONResponse):
        return _error(rpc_id, -32603, "The turn failed; see the conversation in the app.", out.status_code)
    state = STATES.get(out.get("status"), "TASK_STATE_FAILED")
    text_out = out.get("answer") or {
        "TASK_STATE_INPUT_REQUIRED": "This needs an approval. Open the conversation in the app to see and approve it.",
    }.get(state, "No answer.")
    status: dict[str, Any] = {"state": state, "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if state != "TASK_STATE_COMPLETED":
        status["message"] = {"messageId": str(uuid.uuid4()), "role": "ROLE_AGENT", "parts": [{"text": text_out}]}
    artifact: dict[str, Any] = {"artifactId": str(uuid.uuid4()), "name": "answer", "parts": [{"text": text_out}]}
    if out.get("web_sources"):
        artifact["metadata"] = {"webSourcesNotVerified": out["web_sources"]}
    task = {"id": str(uuid.uuid4()), "contextId": str(conversation), "status": status,
            "artifacts": [artifact] if state == "TASK_STATE_COMPLETED" else []}
    return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "result": {"task": task}})
