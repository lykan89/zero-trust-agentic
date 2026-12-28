"""The answer to a request that does not have the form an endpoint expects (422), for the API and the approval page.

FastAPI's own answer repeats what was sent. Some of that can't be written into an answer (NaN, half a letter, thousands
of nested brackets), and then the refusal itself was a crash (B-187). So ours says where the mistake is and what was
expected, and repeats nothing.
"""
from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


def _where(loc: tuple[str | int, ...]) -> list[str | int]:
    """A field's name can be the sender's own, if they made it up."""
    return [part if isinstance(part, int) else part.encode("utf-8", "replace").decode()[:100] for part in loc]


async def _refused(_request: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse({"detail": [{"type": e["type"], "loc": _where(e["loc"]), "msg": e["msg"]}
                                    for e in exc.errors()[:20]]}, status_code=422)


def install(app: FastAPI) -> None:
    app.add_exception_handler(RequestValidationError, _refused)
