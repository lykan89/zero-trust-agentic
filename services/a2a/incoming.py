"""What a SendMessage request holds, for both of our A2A servers (server.py, researcher.py). Everything in it is what
the other side chose to send, so every part may be missing or something else entirely: that gets an answer, not a crash
(B-186)."""
from __future__ import annotations

import uuid
from typing import Any


def rpc_id(body: Any) -> str | int | None:
    """The request's id, which its answer repeats. JSON-RPC allows a text or a number. Anything else is left out, and so
    is what can't be written into an answer: NaN, or a text with half a letter in it."""
    value = body.get("id") if isinstance(body, dict) else None
    if type(value) is int:
        return value
    return value if isinstance(value, str) and storable(value) else None


def message(body: dict[str, Any]) -> dict[str, Any]:
    """params.message, or nothing."""
    params = body.get("params")
    found = params.get("message") if isinstance(params, dict) else None
    return found if isinstance(found, dict) else {}


def texts(sent: dict[str, Any]) -> list[Any]:
    """The "text" of each part. It should be a text; whoever uses it checks that. None for a part without one."""
    parts = sent.get("parts")
    return [part.get("text") for part in parts if isinstance(part, dict)] if isinstance(parts, list) else []


def conversation(sent: dict[str, Any]) -> uuid.UUID:
    """The conversation to go on with, or a new one."""
    try:
        return uuid.UUID(str(sent.get("contextId")))
    except ValueError:
        return uuid.uuid4()


def storable(text: str) -> bool:
    """False for half a letter: JSON can name one half of a UTF-16 pair, and nothing can store or send that."""
    try:
        text.encode()
    except UnicodeEncodeError:
        return False
    return True
