"""Test code for semgrep/exception-text.yaml. Semgrep reads these files; nothing runs them."""
import traceback

import logfire
from fastapi import HTTPException
from fastapi.responses import JSONResponse

from services import audit, log_privacy
from services.ingest import IngestRefused


def into_a_log(work):
    try:
        work()
    except OSError as exc:
        # ruleid: exception-text
        logfire.error("failed: {error}", error=str(exc))
        # ruleid: exception-text
        logfire.error("failed: {error}", error=f"{type(exc).__name__}: {exc}")
        # ruleid: exception-text
        logfire.error("failed: {error}", error=repr(exc)[:200])
        # ruleid: exception-text
        logfire.error("failed: {error}", error=str(exc)[:200])
        # ruleid: exception-text
        logfire.error("failed: {error}", error=f"it said {exc}"[:200])
        # ruleid: exception-text
        logfire.error("failed: {error}", error=exc)
        # ruleid: exception-text
        logfire.error("failed: {error}", error=traceback.format_exc())
        # ok: exception-text
        logfire.error("failed: {error}", error=log_privacy.safe_error(exc))
        # ok: exception-text
        logfire.error("failed: {error}", error=type(exc).__name__)
        # ok: exception-text
        logfire.error("failed: {error}", error=f"{type(exc).__name__} ({log_privacy.safe_error(exc)}, {exc.errno})")


def into_an_answer(work):
    try:
        return work()
    except KeyError as exc:
        text = str(exc)
        # ruleid: exception-text
        raise HTTPException(404, text) from exc
    except ValueError as exc:
        # ruleid: exception-text
        return JSONResponse(status_code=400, content={"error": str(exc)})
    except audit.AuditUnavailable as exc:
        # ok: exception-text
        return JSONResponse(status_code=503, content={"error": str(exc)})


def into_our_own_exception(work):
    try:
        work()
    except OSError as exc:
        # ruleid: exception-text
        raise IngestRefused("upload", f"Could not read it: {exc}") from exc
    except LookupError as exc:
        # ok: exception-text
        raise IngestRefused("upload", "Could not find it") from exc
