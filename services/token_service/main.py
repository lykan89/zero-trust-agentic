"""The token service as a process of its own (ADR 0037): issue.py over HTTP, for the API and the web researcher only.

    uvicorn services.token_service.main:app --host 127.0.0.1 --port 8516
    # this process:  VAULT_IDENTITY=tokens (with Vault), no JWT_PUBLIC_KEY_PATH: it is the one with the key
    # the API's:     TOKEN_SERVICE_URL=http://localhost:8516 and JWT_PUBLIC_KEY_PATH=.keys/jwt-ed25519.pub

It asks Postgres, OPA, Vault and Keycloak's public keys, and nothing else: it runs no agent, reads no message, ticket or
article and calls no model. Whoever calls it is not asked who they are: what counts is the ticket or the access token in
the request. In the cloud only the API's pod and the researcher's can reach it
(deploy/chart/templates/networkpolicies.yaml).

Every refusal is {"error", "error_description"} as in RFC 6749. Nothing that was sent is repeated, in no answer and in
no log.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime
from typing import Annotated, Any
from urllib.parse import parse_qs
from uuid import UUID

import logfire
import psycopg
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints
from starlette.concurrency import run_in_threadpool

from services import config, db, log_privacy, observability, policy, secrets
from services.auth import tokens
from services.auth.models import Role, SessionId, Username
from services.auth.tickets import ExchangeRefused

from . import issue

NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
STATUS = {"invalid_client": 401, "temporarily_unavailable": 503}   # the rest: 400

Name = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]
Id = Annotated[str, StringConstraints(min_length=1, max_length=200)]
Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    tokens._private_key()     # loads the key, or creates it on first start; refused where only the public key is set
    if secrets.vault_enabled() and secrets.runtime_identity() != "tokens":
        raise RuntimeError("The token service needs its own Vault identity: VAULT_IDENTITY=tokens (.env.example)")
    db.wait_for_schema(config.MIGRATION_WAIT_SECONDS)
    db.check_runtime_logins("tokens")
    yield


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Asked(Strict):
    """The run: whose it is, and the ticket of whoever is there."""
    ticket: SecretStr = Field(min_length=20, max_length=4096)
    user: Username    # nosemgrep: identity-from-request (issue.py takes who it is from the ticket)
    role: Role        # nosemgrep: identity-from-request
    token_id: UUID
    issued_at: datetime | None = None
    session_id: SessionId | None = None


class ForTicket(Strict):
    access_token: SecretStr = Field(min_length=20, max_length=8192)


class ForTool(Strict):
    asked: Asked
    tool: Name
    approval: UUID | None = None
    args_sha256: Digest | None = None


class ForAgent(Strict):
    asked: Asked
    agent: Name
    skill: Name
    args_sha256: Digest
    approval: UUID | None = None


class ForUpload(Strict):
    asked: Asked


class Approver(Strict):
    by: Username
    stage: Name


class ForApproval(Strict):
    asked: Asked
    thread_id: Id
    run_id: Id
    call_id: Id
    tool: Name
    args_sha256: Digest
    approved_by: list[Approver] = Field(min_length=1, max_length=4)


api = FastAPI(title="zero-trust-agentic: token service", lifespan=lifespan, max_body_size=64 * 1024, docs_url=None,
              redoc_url=None, openapi_url=None)


def _refused(error: str, description: str) -> JSONResponse:
    logfire.warn("token service refused: {error}", error=error)
    return JSONResponse({"error": error, "error_description": description}, status_code=STATUS.get(error, 400),
                        headers=NO_STORE)


@api.exception_handler(ExchangeRefused)
async def _exchange_refused(_request: Request, exc: ExchangeRefused) -> JSONResponse:
    return _refused(exc.error, exc.description)


@api.exception_handler(RequestValidationError)
async def _bad_request(_request: Request, _exc: RequestValidationError) -> JSONResponse:
    return _refused("invalid_request", "The request does not have the form this service expects.")


@api.exception_handler(psycopg.Error)
@api.exception_handler(policy.PolicyUnavailable)
@api.exception_handler(secrets.SecretsUnavailable)
async def _unavailable(_request: Request, exc: Exception) -> JSONResponse:
    """Fail closed: without its database, OPA or Vault it gives nothing."""
    logfire.error("token service: {error}", error=log_privacy.safe_error(exc))
    return _refused("temporarily_unavailable", "The token service cannot decide now. Nothing was done.")


@api.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@api.post("/tickets")
def ticket(req: ForTicket) -> JSONResponse:
    given, seconds = issue.ticket(req.access_token.get_secret_value())
    return _answer(ticket=given.get_secret_value(), expires_in=seconds)


@api.post("/tool-tokens")
def tool_token(req: ForTool) -> JSONResponse:
    token = issue.tool_token(req.asked, req.tool, str(req.approval) if req.approval else None, req.args_sha256)
    logfire.info("token service: {tool} for {user}", tool=req.tool, user=req.asked.user)
    return _answer(token=token)


@api.post("/agent-tokens")
def agent_token(req: ForAgent) -> JSONResponse:
    token, token_id = issue.agent_token(req.asked, req.agent, req.skill, args_sha256=req.args_sha256,
                                        approval=str(req.approval) if req.approval else "")
    logfire.info("token service: {agent} for {user}", agent=req.agent, user=req.asked.user)
    return _answer(token=token, token_id=token_id)


@api.post("/upload-notes")
def upload_note(req: ForUpload) -> JSONResponse:
    return _answer(note=issue.upload_note(req.asked))


@api.post("/approvals")
def record_approval(req: ForApproval) -> JSONResponse:
    return _answer(approval_id=issue.record_approval(
        req.asked, thread_id=req.thread_id, run_id=req.run_id, call_id=req.call_id, tool=req.tool,
        args_sha256=req.args_sha256, approved_by=[a.model_dump() for a in req.approved_by]))


@api.post("/oauth/token")
async def oauth_token(request: Request) -> JSONResponse:
    """The RFC 8693 endpoint. The API's route of the same name passes the form on."""
    raw = (await request.body()).decode("utf-8", "replace")
    form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
    return _answer(**await run_in_threadpool(issue.exchange, form))


def _answer(**body: Any) -> JSONResponse:
    return JSONResponse(body, headers=NO_STORE)


app = observability.Standalone(api, "zta-tokens", continue_trace=True)
