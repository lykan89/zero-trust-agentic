"""FastAPI edge: sign-in, chat, approvals, tickets, documents, kill switches and the audit log.

- Sign-in happens at Keycloak (ADR 0017, services/auth/keycloak.py): the chat page sends the
  browser to Keycloak's sign-in page (authorization code + PKCE) and hands the code and its PKCE verifier to
  POST /auth/token, which swaps them at Keycloak for an access token (EdDSA JWT, 5 minutes, carrying user, tenant
  and role) and a refresh token. The API never sees a password.
- Every other route needs "Authorization: Bearer <token>". The edge verifies the token, builds a
  frozen SecurityContext from it and passes that to the graph as run context. Identity never
  comes from the request body: unknown fields are refused with 422 (F1 closed).
- The checkpointer thread id is tenant:user:conversation_id, built here, so knowing someone
  else's conversation id opens nothing (F4 closed).

Iteration 2: role rules and human approval.
- A run that wants to send an email pauses: POST /chat answers {"status": "approval_required",
  "approval": {...}} with the exact email and what the conversation read. POST /chat/approve
  {"conversation_id", "decisions": {call_id: "approve" | "reject"}} resumes it. Only the person who
  started the run can answer: the thread id carries their tenant and user (F5 closed).
- kb_search's internals (which articles, similarity, the query's embedding) are sent only to the
  admin role, so the retrieval panel is admin-only on the server, not just hidden in the page.

Iteration 2: every rule is asked of OPA (services/policy.py). A developer's
email needs a second approver: after the developer approves, the run waits for a team lead of the
same organisation. GET /approvals lists what waits for you; POST /approvals/{id} answers it. OPA's
may_approve rule decides who may answer which stage.

Iteration 3: the answer is made safe before it leaves the graph (no images, links only to the
organisation's hosts); taint labels stop actions steered by what the assistant read. POST /chat takes
an optional "mode": "react" (default, AGENT_MODE) or "plan" (plan-then-execute); a conversation keeps
the mode it started with. Customers can comment on their own tickets (POST /tickets/{id}/comments),
which is the ASI06 attack surface the labels are tested against.

Role + method + path: before any endpoint runs, route_guard asks OPA whether the caller's
role may use this HTTP method on this route (OWASP API5, broken function level authorization). It
sends the route's template ("/approvals/{approval_id}"), never the raw URL. A route with no rule in
policy/data.json is refused to everyone, and so is every request while OPA is down (503). Only
GET /health is outside the guard, so it can report that OPA is down. Agent tool calls are still
decided per tool (decide()): nearly everything a user does is one POST /chat.

Iteration 4: run supervisor, audit and durable state.
- Conversations live in Postgres (services/agent/checkpoint.py), under row-level security per user; so does
  the queue of approvals waiting for a team lead (table approval_queue). Both survive an API restart.
- Every run has a budget (steps, tool calls, tokens, cost, time) and checks the kill switch at every pass.
  POST /kill stops a conversation, a person or the whole organisation and revokes the tokens they acted with:
  a revoked token gets 401, a chat while a switch is on gets 423. GET /kill lists switches,
  POST /kill/{kill_id}/lift lifts one (admin). Who may do what is OPA (may_kill, may_lift).
- Every decision lands in a hash-chained audit log: GET /audit and GET /audit/verify (admin).
- Traces carry no content unless TRACE_CONTENT=on (services/observability.py).

Iteration 5: tools run behind the tool gateway with per-call tool tokens. POST /oauth/token is the token
exchange (RFC 8693) for other clients; the agent does the same exchange in-process
(services/auth/tool_tokens.py). GET /.well-known/oauth-client/support-assistant.json is the agent's Client
ID Metadata Document, .../web-researcher.json the web researcher's (ADR 0026), and
GET /.well-known/oauth-authorization-server the server's metadata.

Refresh tokens (services/auth/refresh.py, issued by Keycloak): POST /auth/token also returns
a single-use refresh token. POST /auth/refresh {"refresh_token"} swaps it for a new access token and a new refresh
token (rotation); a used refresh token presented again revokes the whole sign-in, here and at Keycloak, including
its access tokens (sid claim, checked in caller()). POST /auth/logout {"refresh_token"} ends the sign-in. All three
are public routes: the code or the refresh token is the credential, so send them without an Authorization header
(an expired bearer would be refused first).

Run: uvicorn services.api.main:app --reload --port 8500   (http://localhost:8500/docs, "Authorize" takes a token)
"""
from services import observability  # first: turns on LangChain's OTel tracing before langchain loads

observability.setup("zta-api", continue_trace=True)

import json  # noqa: E402
from contextlib import asynccontextmanager  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from typing import Annotated, Literal  # noqa: E402
from urllib.parse import parse_qs  # noqa: E402
from uuid import NAMESPACE_URL, UUID, uuid4, uuid5  # noqa: E402

import logfire  # noqa: E402
import psycopg  # noqa: E402
from fastapi import APIRouter, Body, Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, status  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer  # noqa: E402
from starlette.concurrency import run_in_threadpool  # noqa: E402
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage  # noqa: E402
from langgraph.errors import GraphRecursionError  # noqa: E402
from langgraph.types import Command  # noqa: E402
from pydantic import BaseModel, ConfigDict, Field, field_validator  # noqa: E402

from services import config as settings  # noqa: E402
from services.agent.graph import build_graph, web_sources  # noqa: E402
from services.agent import checkpoint, labels  # noqa: E402
from services.agent.model_choice import no_model_for_confidential_text  # noqa: E402
from services.agent.plan import build_plan_graph  # noqa: E402
from services.agent.tools import add_comment, switched_off  # noqa: E402
from services import audit, bad_requests, db, disguise, integrity, killswitch, log_privacy, passkeys  # noqa: E402
from services import policy, redis_store, secrets  # noqa: E402
from services.a2a import cards, server as a2a_server  # noqa: E402
from services.observability import digest, invoke_agent_span  # noqa: E402
from services.auth import keycloak, refresh, tokens, tool_tokens, users  # noqa: E402
from services.auth.models import CodeExchange, RefreshRequest, SecurityContext, TokenResponse  # noqa: E402
from services.auth.tickets import ExchangeRefused  # noqa: E402
from services.kb.index import index_articles  # noqa: E402
from services.ingest import detect, pipeline as ingest  # noqa: E402
from services.token_service import client as token_service  # noqa: E402


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if secrets.vault_enabled():
        # The API holds no owner login: `python -m services.migrate` (its own Vault identity) migrates and embeds.
        db.wait_for_schema(settings.MIGRATION_WAIT_SECONDS)
    else:  # fault F10 mode: the static owner password is in .env anyway
        db.migrate()        # app_users, demo users, runtime role and RLS policies, also on an older database
        # Embed any knowledge base article that has no vector yet, so semantic search covers it.
        count = index_articles()
        logfire.info("knowledge base ready: embedded {count} new article(s)", count=count)
    db.check_runtime_logins()   # row-level security must hold for every request
    if no_model_for_confidential_text():
        logfire.warn("no model here may be sent confidential text: a question about a ticket or a confidential section "
                     "ends without an answer. Set TRUSTED_MODEL, or OPENAI_CLEARED_FOR (.env.example, ADR 0032)")
    token_service.check_settings()   # an API next to a token service of its own must not hold the signing key
    tokens.public_key()     # load the key for tool and A2A tokens, or create it on first start
    audit.key_id()          # the audit key must be there before the first request (it fails closed)
    yield


# A longer request is refused (413) while it comes in, before anybody checks who sent it: FastAPI reads a request to its
# end first. The largest one that means anything is a chat message of 4,000 characters; uploads have their own limit.
MAX_REQUEST = 256 * 1024
app = FastAPI(title="zero-trust-agentic, iteration 8 (A2A, signed agent cards)", lifespan=lifespan,
              max_body_size=MAX_REQUEST)
bad_requests.install(app)


@app.exception_handler(audit.AuditUnavailable)
async def _audit_unavailable(_request: Request, exc: audit.AuditUnavailable) -> JSONResponse:
    """Fail closed: whatever could not be recorded is not done (no sign-in, no run, no change)."""
    return JSONResponse(status_code=503, content={"detail": str(exc)})


@app.exception_handler(psycopg.DataError)
async def _not_storable(_request: Request, exc: psycopg.DataError) -> JSONResponse:
    """A value Postgres cannot hold (a zero byte in a text, a number too large): the caller's mistake, not a crash."""
    logfire.warn("request refused, the database cannot store a value: {error}", error=log_privacy.safe_error(exc))
    return JSONResponse(status_code=422, content={"detail": "The request holds a value that cannot be stored"})


# Route, status and field names: no headers (tokens, cookies, Referer) and, with TRACE_CONTENT=off, no body values.
logfire.instrument_fastapi(app, **observability.fastapi_options())

_bearer = HTTPBearer(auto_error=False, description="The access_token from POST /auth/token (issued by Keycloak)")
_UNAUTHORIZED = {"WWW-Authenticate": "Bearer"}


class ChatRequest(BaseModel):
    """Only the message and which of your conversations. Identity comes from the token."""
    model_config = ConfigDict(extra="forbid")  # a body that says "tenant" or "user" is refused (422)

    message: str = Field(min_length=1, max_length=4000)
    conversation_id: UUID | None = None  # empty: the server starts a new conversation
    mode: Literal["react", "plan"] | None = None  # a new conversation's agent mode; empty: AGENT_MODE

    @field_validator("message", mode="before")
    @classmethod
    def _as_the_person_sees_it(cls, value: object) -> object:
        """A text copied from a web page can hold an instruction in letters that nobody sees."""
        return disguise.visible(value) if isinstance(value, str) else value


def _token_refused(claims, reason: str) -> None:
    """A genuine token that no longer counts: recorded in its owner's organisation. A forged or malformed one names
    nobody we could believe, so it is in the traces only."""
    audit.record(killswitch.Scope(claims.tenant, claims.role, claims.sub), "auth.token_refused",
                 {"reason": reason, "token_id": str(claims.jti)}, required=False)


def caller(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]) -> SecurityContext | None:
    """Verify the bearer token, if there is one, and build the run's SecurityContext from it. No token: None
    (route_guard then asks OPA whether the route is public). A bad token is refused here, on every route.
    FastAPI runs this once per request, however many dependencies ask for it."""
    if credentials is None:
        return None
    try:
        claims = keycloak.verify_access_token(credentials.credentials)  # Keycloak's keys, issuer, audience, client
    except keycloak.InvalidToken as exc:
        logfire.warn("rejected access token: {reason}", reason=log_privacy.safe_error(exc))
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"Sign in again: {exc}", headers=_UNAUTHORIZED) from exc
    except keycloak.IdpUnavailable as exc:  # fail closed: a token we cannot check lets nobody in
        logfire.error("cannot check access tokens: {error}", error=log_privacy.safe_error(exc))
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "Sign-in is unavailable: the identity provider cannot be reached") from exc
    # The account is checked on every request against the app's own directory (app_users), so disabling a user
    # or changing their tenant or role takes effect at once instead of when the token expires.
    user = users.get_user(claims.sub)
    if not users.allowed(user, claims.tenant, claims.role):
        logfire.warn("rejected access token: {reason}", reason="account changed or disabled", user=claims.sub)
        _token_refused(claims, "account_changed")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in again: account changed or disabled",
                            headers=_UNAUTHORIZED)
    # Iteration 4: a kill switch revokes the tokens issued before it (and the one a stopped run acted with).
    revoked = killswitch.token_revoked(killswitch.Scope(claims.tenant, claims.role, claims.sub),
                                       token_id=claims.jti, issued_at=claims.iat)
    if revoked is not None:
        logfire.warn("rejected access token: revoked by kill switch {kill_id}", kill_id=revoked["id"], user=claims.sub)
        _token_refused(claims, "kill_switch")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED,
                            f"Sign in again: this token was revoked by kill switch #{revoked['id']}",
                            headers=_UNAUTHORIZED)
    # The sign-in it belongs to ended (signed out, or its refresh token was used twice), or the API
    # never opened it (a token got from Keycloak without POST /auth/token).
    ended = refresh.session_revoked(killswitch.Scope(claims.tenant, claims.role, claims.sub), claims.sid)
    if ended is not None:
        logfire.warn("rejected access token: sign-in {family} ended ({reason})", family=str(claims.sid),
                     reason=ended, user=claims.sub)
        _token_refused(claims, "sign_in_ended")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in again: this sign-in has ended",
                            headers=_UNAUTHORIZED)
    return SecurityContext.from_claims(claims)


def route_guard(request: Request, ctx: Annotated[SecurityContext | None, Depends(caller)]) -> None:
    """Role + method + path, asked of OPA before the endpoint runs. Fails closed: no rule, no answer or
    an unexpected answer is a refusal."""
    route = request.scope.get("route")
    template = getattr(route, "path", None) or "<no route>"
    role = ctx.role if ctx else None
    d = policy.authorize_route(method=request.method, path=template, role=role)
    if d.verdict == "allow":
        return
    logfire.warn("route refused: {method} {path} for {role}: {rule}", method=request.method, path=template,
                 role=role or "anonymous", user=ctx.user if ctx else None, rule=d.rule)
    if ctx:
        audit.record(ctx, "access.refused", {"method": request.method, "path": template, "rule": d.rule},
                     required=False)
    if d.rule == "sign_in":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in first: no bearer token", headers=_UNAUTHORIZED)
    if d.rule == "policy_unavailable":
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, d.reason)
    raise HTTPException(status.HTTP_403_FORBIDDEN, d.reason)


def security_context(ctx: Annotated[SecurityContext | None, Depends(caller)]) -> SecurityContext:
    """The signed-in caller, for endpoints that need one (route_guard has already let the request in)."""
    if ctx is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in first: no bearer token", headers=_UNAUTHORIZED)
    return ctx


Context = Annotated[SecurityContext, Depends(security_context)]


def with_ticket(ctx: Context,
                credentials: Annotated[HTTPAuthorizationCredentials, Depends(_bearer)]) -> SecurityContext:
    """The same, with a run ticket: for endpoints that let the agent act, or that need the upload login. The token
    service checks the access token itself and gives nothing on the API's word (ADR 0037)."""
    _refuse_if_stopped(ctx, None)   # the token service would refuse as well, but "sign in again" doesn't help here
    try:
        return ctx.model_copy(update={"ticket": token_service.ticket(credentials.credentials)})
    except ExchangeRefused as exc:
        if exc.error != "invalid_grant":     # not about the sign-in: a new one would end here again
            logfire.error("no run ticket: {error}", error=exc.error)
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, exc.description) from exc
        logfire.warn("no run ticket: {error}", error=exc.error, user=ctx.user)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"Sign in again: {exc.description}",
                            headers=_UNAUTHORIZED) from exc


ActingContext = Annotated[SecurityContext, Depends(with_ticket)]

# Every endpoint but GET /health hangs off this router, so route_guard runs first for each of them.
# tests/attacks/test_routes.py checks that no route escapes it and that each one has a rule in OPA.
api = APIRouter(dependencies=[Depends(route_guard)])


class ApprovalRequest(BaseModel):
    """The person's answer to a paused run: approve or reject each action it asked about."""
    model_config = ConfigDict(extra="forbid")

    conversation_id: UUID
    decisions: dict[str, Literal["approve", "reject"]] = Field(min_length=1, max_length=20)


class ApproverAnswer(BaseModel):
    """A second approver's answer (POST /approvals/{approval_id})."""
    model_config = ConfigDict(extra="forbid")

    decisions: dict[str, Literal["approve", "reject"]] = Field(min_length=1, max_length=20)


class CommentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    body: str = Field(min_length=1, max_length=2000)


# Iteration 4: both modes save their conversations in Postgres (CHECKPOINTER=memory: in memory).
GRAPHS = {"react": build_graph(checkpointer=checkpoint.saver()),
          "plan": build_plan_graph(checkpointer=checkpoint.saver())}


class KillRequest(BaseModel):
    """POST /kill. scope conversation: one conversation (yours, or user + conversation_id for a manager or
    admin); user: everything one person's agent does; tenant: your whole organisation (admin)."""
    model_config = ConfigDict(extra="forbid")

    scope: Literal["conversation", "user", "tenant"]
    reason: str = Field(min_length=3, max_length=500)
    # Whose agent to stop, not who asks: policy.may_kill decides with the role from the token.
    user: str | None = Field(default=None, max_length=64)   # nosemgrep: identity-from-request
    conversation_id: UUID | None = None


def _config(ctx: SecurityContext, conversation_id: UUID | str) -> dict:
    """Run config, built here from the verified token: the thread id, and the tenant and user the Postgres
    checkpointer sets for row-level security (it does not trust the thread id alone)."""
    return {"configurable": {"thread_id": ctx.thread_id(conversation_id), "tenant": ctx.tenant, "user": ctx.user,
                             "role": ctx.role},
            "recursion_limit": settings.RECURSION_LIMIT}


def _mode_of(ctx: SecurityContext, conversation_id: UUID, requested: str | None = None) -> str:
    """A conversation keeps the mode it started with; a new one gets the requested mode or AGENT_MODE."""
    thread = _config(ctx, conversation_id)
    if settings.CHECKPOINTER == "memory":  # one saver per graph
        for mode, g in GRAPHS.items():
            if g.get_state(thread).values.get("messages"):
                return mode
    else:  # both graphs share the Postgres tables; open_run records the mode in the run record
        values = GRAPHS["react"].get_state(thread).values
        if values.get("messages"):
            mode = (values.get("run") or {}).get("mode")
            return mode if mode in GRAPHS else "react"
    mode = requested or settings.AGENT_MODE
    return mode if mode in GRAPHS else "react"


def _trace(messages: list[BaseMessage], ctx: SecurityContext) -> list[dict]:
    """Tool calls made since the latest user message, with their results. kb_search's artifact (the
    retrieval internals) goes only to the admin role: the retrieval panel is admin-only, enforced here."""
    start = max((i for i, m in enumerate(messages) if isinstance(m, HumanMessage)), default=0)
    calls: dict[str, dict] = {}
    for m in messages[start:]:
        if isinstance(m, AIMessage):
            for c in m.tool_calls:
                calls[c["id"]] = {"id": c["id"], "tool": c["name"], "args": c["args"], "result": None}
        elif isinstance(m, ToolMessage) and m.tool_call_id in calls:
            calls[m.tool_call_id]["result"] = labels.unfence(str(m.content))  # the fence is for the model
            calls[m.tool_call_id]["refused"] = m.status == "error"
            if m.artifact is not None and ctx.role == "admin":
                calls[m.tool_call_id]["artifact"] = m.artifact
    return list(calls.values())


@app.get("/health")
def health():
    """Outside route_guard on purpose: it must answer while OPA is down, and it reveals nothing else."""
    opa = policy.health()
    return {"status": "ok" if opa else "degraded", "policy_engine": "ok" if opa else "unreachable: all tools denied",
            "credentials": secrets.status()["source"], "checkpointer": settings.CHECKPOINTER,
            "redis": redis_store.status(), "integrity": integrity.status()}


@api.post("/auth/token", response_model=TokenResponse)
def sign_in(req: CodeExchange):
    """The code from Keycloak's sign-in page and the PKCE verifier in, the first access and refresh tokens out.
    Keycloak checked the password (and locks an account after too many wrong ones); the API swaps the code as the
    confidential client, checks the access token like any other, and opens the sign-in in its own record only if
    the app's directory agrees (account enabled, same tenant and role) and no kill switch covers it. Every
    refusal is the same 401; the reason goes to the audit log."""
    try:
        issued_by_idp = keycloak.exchange_code(req.code.get_secret_value(), req.code_verifier.get_secret_value())
        issued = refresh.start(issued_by_idp)
    except keycloak.IdpUnavailable as exc:
        logfire.error("sign-in unavailable: {error}", error=log_privacy.safe_error(exc))
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "Sign-in is unavailable: the identity provider cannot be reached") from exc
    except (keycloak.IdpRefused, keycloak.InvalidToken, refresh.SignInRefused) as exc:
        logfire.warn("sign-in refused: {reason}", reason=getattr(exc, "reason", None) or log_privacy.safe_error(exc))
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign-in failed. Sign in again.",
                            headers=_UNAUTHORIZED) from exc
    claims = issued.claims
    scope = killswitch.Scope(claims.tenant, claims.role, claims.sub)
    logfire.info("signed in: {user}@{tenant} as {role}", user=claims.sub, tenant=claims.tenant,
                 role=claims.role, token_id=str(claims.jti), family=issued.session_id)  # "session*" keys are scrubbed
    audit.record(scope, "auth.sign_in", {"token_id": str(claims.jti), "session_id": issued.session_id,
                                         "role": claims.role, "expires": claims.exp, "idp": "keycloak",
                                         "idp_sub": claims.idp_sub})
    return _token_response(issued, users.get_user(claims.sub))


def _token_response(issued: refresh.Issued, user: users.UserRecord) -> TokenResponse:
    claims = issued.claims
    return TokenResponse(access_token=issued.access_token, expires_in=claims.exp - claims.iat,
                         refresh_token=issued.refresh_token, refresh_expires_in=issued.refresh_expires_in,
                         session_expires_in=issued.session_expires_in, user=user.username,
                         display_name=user.display_name, tenant=user.tenant, role=user.role)


@api.post("/auth/refresh", response_model=TokenResponse)
def refresh_tokens(req: RefreshRequest):
    """A refresh token in, a new access token and a new refresh token out; the old refresh token is spent.
    Public route: the refresh token is the credential. Every refusal gets the same 401, whatever the reason
    (unknown, expired, reused, account changed, kill switch, refused by Keycloak); the reason goes to the audit
    log only."""
    try:
        issued = refresh.rotate(req.refresh_token.get_secret_value())
    except refresh.RefreshRefused as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sign in again", headers=_UNAUTHORIZED) from exc
    except keycloak.IdpUnavailable as exc:  # nothing was spent: the same refresh token works once Keycloak is back
        logfire.error("refresh unavailable: {error}", error=log_privacy.safe_error(exc))
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE,
                            "Sign-in is unavailable: the identity provider cannot be reached") from exc
    user = users.get_user(issued.claims.sub)
    return _token_response(issued, user)


@api.post("/auth/logout", status_code=204)
def logout(req: RefreshRequest):
    """Ends the sign-in this refresh token belongs to, here and at Keycloak: its refresh tokens stop working, and so
    do its access tokens, at their next request. Always 204, like OAuth token revocation (RFC 7009): an unknown token
    reveals nothing."""
    refresh.sign_out(req.refresh_token.get_secret_value())


@api.get("/auth/me")
def me(ctx: Context):
    """Who the token says you are, which tools and knowledge base sections your role may use, and which
    tools need your approval."""
    tools = [t for t in policy.tools_for(ctx.role) if not switched_off(t)]
    spaces = [r[0] for r in db.scoped_rows(ctx, "SELECT space FROM kb_space_access WHERE role = %s ORDER BY space",
                                            (ctx.role,))]
    needs = policy.needs_approval()
    try:
        second = sorted(set(policy.table("second_approver").values()))
    except policy.PolicyUnavailable:
        second = []
    return ctx.model_dump(mode="json") | {"tools": tools, "kb_spaces": spaces,
                                          "needs_approval": [t for t in tools if t in needs],
                                          "approves_for_others": ctx.role in second,
                                          "retrieval_panel": ctx.role == "admin",
                                          "routes": policy.routes_for(ctx.role),
                                          "default_mode": settings.AGENT_MODE}


@api.get("/.well-known/jwks.json")
def jwks():
    """Public key for the tokens the token service signs: tool tokens (the tool gateway, MCP servers) and A2A
    delegation tokens. People's access tokens are Keycloak's: its keys are at its own JWKS endpoint."""
    return tokens.jwks()


@api.get("/.well-known/oauth-authorization-server")
def oauth_metadata():
    """RFC 8414 metadata: where the token endpoint is, and that client ids may be metadata URLs (CIMD)."""
    return tool_tokens.authorization_server_metadata()


@api.get("/.well-known/oauth-client/support-assistant.json")
def agent_client_metadata():
    """The agent's Client ID Metadata Document: its client_id is this document's own URL."""
    return tool_tokens.client_metadata()


@api.get("/.well-known/oauth-client/web-researcher.json")
def researcher_client_metadata():
    """The web researcher's Client ID Metadata Document: it swaps delegation tokens, never access tokens."""
    return tool_tokens.researcher_metadata()


@api.get("/.well-known/agent-card.json")
def agent_card():
    """The support assistant's A2A Agent Card, signed with the release key (iteration 8)."""
    return cards.signed("support-assistant")


@api.post("/a2a")
def a2a(ctx: Context, credentials: Annotated[HTTPAuthorizationCredentials, Depends(_bearer)], request: Request,
        body: Annotated[dict, Body()]):
    """A2A 1.0 JSON-RPC SendMessage: the same turn as POST /chat, answered as a Task (services/a2a/server.py)."""
    def turn(text: str, conversation: UUID):   # the ticket in here: a refusal is then answered in JSON-RPC as well
        return chat(ChatRequest(message=text, conversation_id=conversation), with_ticket(ctx, credentials))
    return a2a_server.handle(body, request.headers.get("a2a-version"), turn)


@api.post("/oauth/token")
async def oauth_token(request: Request):
    """RFC 8693 token exchange: an access token for a one-tool, one-minute tool token (audience zta-tools). The API only
    passes it on to the token service (services/token_service/).
    The body is application/x-www-form-urlencoded, as OAuth wants. Errors use RFC 6749's shape."""
    if request.headers.get("content-type", "").split(";")[0].strip() != "application/x-www-form-urlencoded":
        return JSONResponse({"error": "invalid_request", "error_description": "Send a form (x-www-form-urlencoded)."},
                            status_code=400)
    raw = (await request.body())[:16384].decode("utf-8", "replace")
    form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
    try:
        answer = await run_in_threadpool(token_service.exchange, form)
    except ExchangeRefused as exc:
        # The client id is whatever the caller typed: only one of ours is worth writing down.
        known = form.get("client_id") == settings.AGENT_CLIENT_ID
        logfire.warn("token exchange refused: {error}", error=exc.error,
                     client_id=settings.AGENT_CLIENT_ID if known else "not one of ours")
        code = {"invalid_client": 401, "temporarily_unavailable": 503}.get(exc.error, 400)
        return JSONResponse({"error": exc.error, "error_description": exc.description}, status_code=code,
                            headers={"Cache-Control": "no-store"})
    return JSONResponse(answer, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})


def _pending(g, config: dict) -> dict | None:
    """The approval a paused run is waiting for, if any."""
    for item in g.get_state(config).interrupts:
        if isinstance(item.value, dict) and item.value.get("type") == "approval":
            return item.value
    return None


def _approval_id(thread_id: str, approval: dict) -> str:
    calls = ",".join(sorted(a["call_id"] for a in approval["actions"]))
    return str(uuid5(NAMESPACE_URL, f"zta:{thread_id}:{approval['stage']}:{calls}"))


def _enqueue(requester: SecurityContext, conversation_id: UUID | str, mode: str, approval: dict,
             created_at: datetime | None = None) -> str:
    """Puts an approval where a second approver finds it. Returns its id."""
    thread_id = requester.thread_id(conversation_id)
    approval_id = _approval_id(thread_id, approval)
    db.scoped_rows(requester, "INSERT INTO approval_queue (approval_id, tenant, thread_id, conversation_id, mode, "
                              "requester, stage, approval, created_at) VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s, "
                              "%s::jsonb, coalesce(%s::timestamptz, now())) "
                              "ON CONFLICT (approval_id) DO NOTHING RETURNING approval_id",
                   (approval_id, requester.tenant, thread_id, str(conversation_id), mode, requester.model_dump_json(),
                    approval["stage"], json.dumps(approval, default=str), created_at))
    return approval_id


def _failed(status_code: int, error: str, mode: str, conversation_id: UUID, **more) -> JSONResponse:
    return JSONResponse(status_code=status_code, content={
        "error": error, "trace": [], "mode": mode, "conversation_id": str(conversation_id)} | more)


def _invoke(ctx: SecurityContext, conversation_id: UUID, mode: str, inputs) -> dict | JSONResponse:
    """The graph's state when it ended, stopped or paused, or the answer that says why it could not go on."""
    graph, config = GRAPHS[mode], _config(ctx, conversation_id)
    try:
        return graph.invoke(inputs, config, context=ctx)
    except GraphRecursionError:
        # A backstop only: the run's budget (supervisor_gate) stops a loop long before this.
        logfire.error("run stopped by the recursion limit", conversation_id=str(conversation_id))
        messages = graph.get_state(config).values.get("messages", [])
        return _failed(500, f"Stopped by LangGraph's recursion limit ({settings.RECURSION_LIMIT} steps).", mode,
                       conversation_id, trace=_trace(messages, ctx), web_sources=web_sources(messages))
    except audit.AuditUnavailable as exc:
        # Fail closed: a step that could not be recorded did not happen, and the run stops here.
        logfire.error("chat turn stopped: {error}", error=log_privacy.safe_error(exc),
                      conversation_id=str(conversation_id))
        return _failed(503, str(exc), mode, conversation_id)
    except Exception as exc:  # noqa: BLE001 - a graph can fail in any way
        # A failed model call (bad key, unknown model, a request field the provider rejects, rate
        # limit) or a failed tool: answer in JSON with the reason, never a bare "Internal Server Error".
        logfire.exception("chat turn failed: {error_type}", error_type=type(exc).__name__,
                          conversation_id=str(conversation_id))
        provider_status = getattr(exc, "status_code", None)
        # safe_error: what failed, without what a library quoted
        return _failed(502 if provider_status else 500, log_privacy.safe_error(exc), mode, conversation_id,
                       provider_status=provider_status)


def _paused(ctx: SecurityContext, conversation_id: UUID, mode: str, approval: dict) -> dict:
    """The answer while a run waits for an approval. One that somebody else must give (a team lead) is queued where they
    can find it (Postgres)."""
    audit.record(ctx, "approval.requested", {"stage": approval["stage"],
                                             "calls": [a["call_id"] for a in approval["actions"]],
                                             "tools": [a["tool"] for a in approval["actions"]]},
                 thread_id=ctx.thread_id(conversation_id))
    if approval["stage"] == "requester":
        return {"status": "approval_required", "approval": approval, "answer": None}
    approval_id = _enqueue(ctx, conversation_id, mode, approval)
    logfire.info("approval {approval_id} waits for a {stage}", approval_id=approval_id, stage=approval["stage"],
                 requested_by=ctx.user)
    return {"status": "waiting_for_approver", "approval": approval | {"approval_id": approval_id}, "answer": None}


def _ended(last: BaseMessage) -> dict:
    """The answer of a run that is over: its last message."""
    if stopped := last.additional_kwargs.get("stopped"):
        return {"status": "stopped", "answer": str(last.content), "stopped": stopped}
    return {"status": "done", "answer": str(last.content),
            "removed_from_answer": last.additional_kwargs.get("render", {}).get("removed", []),
            "evidence": last.additional_kwargs.get("evidence", {})}


def _run(ctx: SecurityContext, conversation_id: UUID, mode: str, inputs, message: str) -> dict | JSONResponse:
    """Runs (or resumes) the conversation's graph until it ends, stops or pauses for an approval."""
    with invoke_agent_span(ctx, str(conversation_id), mode) as span:
        span.set_attribute("zta.message_digest", digest(message))
        result = _invoke(ctx, conversation_id, mode, inputs)
        if isinstance(result, JSONResponse):
            return result
        messages = result["messages"]
        trace = _trace(messages, ctx)
        run = result.get("run") or {}
        used = run.get("used") or {}
        span.set_attribute("zta.tools_called", [t["tool"] for t in trace])
        span.set_attribute("gen_ai.usage.input_tokens", int(used.get("input_tokens", 0)))
        span.set_attribute("gen_ai.usage.output_tokens", int(used.get("output_tokens", 0)))
        approval = _pending(GRAPHS[mode], _config(ctx, conversation_id))
        if approval is not None or isinstance(inputs, Command):
            passkeys.ask_for(ctx, ctx.thread_id(conversation_id), approval)   # for the approval page (ADR 0038)
        if approval is not None:
            span.set_attribute("zta.status", "approval_required")
            reply = _paused(ctx, conversation_id, mode, approval)
        else:
            reply = _ended(messages[-1])
            span.set_attribute("zta.status", reply["stopped"]["status"] if "stopped" in reply else "done")
    return reply | {"trace": trace, "conversation_id": str(conversation_id), "mode": mode,
                    "plan": result.get("plan") if mode == "plan" else None, "web_sources": web_sources(messages),
                    "budget": {"limits": run.get("limits"), "used": used}}


# 409 for a yes to an email that the person has not signed: the request goes on waiting. What counts is the email
# server's own check (services/passkeys.py); this only saves the person a refusal.
SIGN_FIRST = ("Not sent yet: sign the email with your passkey first, on the approval page "
              f"({settings.APPROVAL_PAGE_URL}).")


def _refuse_if_stopped(ctx: SecurityContext, conversation_id: UUID | None) -> None:
    """423 while a kill switch for this person, their organisation or this conversation is on.
    None: a new conversation, or one that the caller doesn't know."""
    hit = killswitch.blocking(ctx, ctx.thread_id(conversation_id) if conversation_id else None)
    if hit is not None:
        raise HTTPException(status.HTTP_423_LOCKED,
                            f"The assistant is stopped by kill switch #{hit['id']} ({hit['scope']}): {hit['reason']}")


@api.post("/chat")
def chat(req: ChatRequest, ctx: ActingContext):
    conversation_id = req.conversation_id or uuid4()
    _refuse_if_stopped(ctx, conversation_id)
    mode = _mode_of(ctx, conversation_id, req.mode)
    # A new message now would leave the paused tool calls without results: they are answered first.
    if (approval := _pending(GRAPHS[mode], _config(ctx, conversation_id))) is not None:
        if not _over(ctx, conversation_id, mode, approval):
            return JSONResponse(status_code=409, content={
                "error": "This conversation is waiting for an approval. It must be answered first.",
                "approval": approval, "conversation_id": str(conversation_id), "mode": mode})
        # Nobody answered in time, or the request was refused: the paused run ends with a no, given by no person.
        ended = _run(ctx, conversation_id, mode, Command(resume={
            "decisions": {}, "by": {"user": "nobody", "role": "", "tenant": ""}}), "[approval] over")
        if isinstance(ended, JSONResponse):
            return ended
        db.scoped_rows(ctx, "DELETE FROM approval_queue WHERE approval_id = %s RETURNING approval_id",
                       (_approval_id(ctx.thread_id(conversation_id), approval),))
        if ended["status"] not in ("done", "stopped"):
            return ended
    return _run(ctx, conversation_id, mode, {"messages": [HumanMessage(req.message)]}, req.message)


@api.post("/chat/approve")
def approve(req: ApprovalRequest, ctx: ActingContext):
    """Approve or reject what your own paused run asked for, then let it carry on. Only your own runs: the
    thread id carries your tenant and user, so someone else's conversation id has nothing waiting."""
    _refuse_if_stopped(ctx, req.conversation_id)
    mode = _mode_of(ctx, req.conversation_id)
    approval = _pending(GRAPHS[mode], _config(ctx, req.conversation_id))
    if approval is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Nothing in this conversation is waiting for approval")
    if approval["stage"] != "requester":
        raise HTTPException(status.HTTP_409_CONFLICT,
                            f"You approved it; it now waits for a {approval['stage']} of your organisation")
    expected = {a["call_id"] for a in approval["actions"]}
    if set(req.decisions) != expected:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT,
                            f"Answer every waiting action, and only those: {sorted(expected)}")
    if passkeys.unsigned(ctx, thread_id := ctx.thread_id(req.conversation_id), approval, req.decisions):
        passkeys.ask_for(ctx, thread_id, approval)   # on the page again: the asker's own answer has no time limit
        return JSONResponse(status_code=409, content={"error": SIGN_FIRST, "approval": approval, "mode": mode,
                                                      "conversation_id": str(req.conversation_id)})
    logfire.info("approval answered by {user}: {decisions}", user=ctx.user, decisions=req.decisions)
    answer = {"decisions": req.decisions, "by": {"user": ctx.user, "role": ctx.role, "tenant": ctx.tenant}}
    return _run(ctx, req.conversation_id, mode, Command(resume=answer),
                "[approval] " + ", ".join(f"{k}={v}" for k, v in req.decisions.items()))


def _queued(ctx: SecurityContext, approval_id: str | None = None) -> list[dict]:
    """Approvals waiting in the caller's tenant (row-level security), oldest first. After APPROVAL_WAIT_HOURS a request
    no longer counts."""
    sql = ("SELECT approval_id, conversation_id, mode, requester, approval, created_at FROM approval_queue "
           "WHERE tenant = %s AND created_at > now() - make_interval(hours => %s)")
    params: list = [ctx.tenant, settings.APPROVAL_WAIT_HOURS]
    if approval_id:
        sql += " AND approval_id = %s"
        params.append(approval_id)
    rows = db.scoped_rows(ctx, sql + " ORDER BY created_at", tuple(params))
    return [{"approval_id": str(r[0]), "conversation_id": str(r[1]), "mode": r[2],
             "requester": SecurityContext.model_validate(r[3]), "approval": r[4], "created_at": r[5]} for r in rows]


LAST_ANSWER = timedelta(minutes=10)   # far longer than a run may take: see _over
REFUSED = datetime(1970, 1, 1, tzinfo=timezone.utc)   # a request this old is over, whatever APPROVAL_WAIT_HOURS says


def _over(ctx: SecurityContext, conversation_id: UUID, mode: str, approval: dict) -> bool:
    """Can nobody answer this paused run any more? A request whose time is over, or that was refused, is still in the
    queue, where no approver sees it. One that isn't there was answered, and its run may still be going on: that run
    counts as lost (the API stopped in the middle of it) only when the time and LAST_ANSWER have passed."""
    if approval["stage"] == "requester":
        return False
    rows = db.scoped_rows(ctx, "SELECT created_at <= now() - make_interval(hours => %s) FROM approval_queue "
                               "WHERE approval_id = %s",
                          (settings.APPROVAL_WAIT_HOURS, _approval_id(ctx.thread_id(conversation_id), approval)))
    if rows:
        return rows[0][0]
    paused_at = GRAPHS[mode].get_state(_config(ctx, conversation_id)).created_at
    return (paused_at is not None and datetime.now(timezone.utc) - datetime.fromisoformat(paused_at)
            >= timedelta(hours=settings.APPROVAL_WAIT_HOURS) + LAST_ANSWER)


def _put_back(item: dict) -> None:
    """Back into the queue, as old as it was, when the run failed before it took the approver's answer. A run that got
    past it does not wait for this approval any more, so an answer counts once."""
    waiting = _pending(GRAPHS[item["mode"]], _config(item["requester"], item["conversation_id"]))
    if waiting is None:
        return
    if _approval_id(item["requester"].thread_id(item["conversation_id"]), waiting) == item["approval_id"]:
        _enqueue(item["requester"], item["conversation_id"], item["mode"], waiting, item["created_at"])


def _may_answer(ctx: SecurityContext, item: dict) -> bool:
    requester: SecurityContext = item["requester"]
    return policy.may_approve(approver_user=ctx.user, approver_role=ctx.role, approver_tenant=ctx.tenant,
                              requested_by=requester.user, tenant=requester.tenant, stage=item["approval"]["stage"])


@api.get("/approvals")
def approvals_waiting(ctx: Context):
    """Approvals other people's runs are waiting for, that you may answer (a team lead: developers' emails)."""
    return {"approvals": [item["approval"] | {"approval_id": item["approval_id"],
                                              "conversation_id": item["conversation_id"]}
                          for item in _queued(ctx) if _may_answer(ctx, item)]}


@api.post("/approvals/{approval_id}")
def answer_approval(approval_id: UUID, req: ApproverAnswer, ctx: ActingContext):
    """A second approver's answer. The run carries on as the person who started it."""
    found = [item for item in _queued(ctx, str(approval_id)) if _may_answer(ctx, item)]
    if not found:
        # Same answer for "no such approval" and "not yours to answer": nothing to learn from it.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No approval with that id is waiting for you")
    item = found[0]
    expected = {a["call_id"] for a in item["approval"]["actions"]}
    if set(req.decisions) != expected:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT,
                            f"Answer every waiting action, and only those: {sorted(expected)}")
    thread_id = item["requester"].thread_id(item["conversation_id"])
    if passkeys.unsigned(ctx, thread_id, item["approval"], req.decisions):
        raise HTTPException(status.HTTP_409_CONFLICT, SIGN_FIRST)
    # Answered once, by one person: whoever deletes the row first owns the answer.
    if not db.scoped_rows(ctx, "DELETE FROM approval_queue WHERE approval_id = %s RETURNING approval_id",
                          (str(approval_id),)):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No approval with that id is waiting for you")
    # In the asker's name, with the ticket of whoever is here: it is good for exactly what they approve (ADR 0037).
    requester: SecurityContext = item["requester"].model_copy(update={"ticket": ctx.ticket})
    reason = refresh.may_not_act(requester)
    # A kill switch drops what waits. A request that was just being sent can still arrive after it.
    if reason is None and (stop := killswitch.run_stop(requester, thread_id)):
        reason = f"kill switch #{stop['id']} stopped it"
    if reason:
        # Back, but over: no approver sees it, and the asker's conversation can go on.
        _enqueue(requester, item["conversation_id"], item["mode"], item["approval"], REFUSED)
        logfire.warn("approval {approval_id} refused: {reason}", approval_id=str(approval_id), reason=reason,
                     requested_by=requester.user)
        audit.record(requester, "approval.refused", {"approval_id": str(approval_id), "reason": reason},
                     thread_id=thread_id, actor=ctx.user, required=False)
        raise HTTPException(status.HTTP_409_CONFLICT, f"This request no longer counts: {reason}. Nothing was done.")
    logfire.info("approval {approval_id} answered by {user} ({role})", approval_id=str(approval_id),
                 user=ctx.user, role=ctx.role, requested_by=requester.user)
    answer = {"decisions": req.decisions, "by": {"user": ctx.user, "role": ctx.role, "tenant": ctx.tenant}}
    try:
        result = _run(requester, UUID(item["conversation_id"]), item["mode"], Command(resume=answer),
                      f"[approval by {ctx.user}] " + ", ".join(f"{k}={v}" for k, v in req.decisions.items()))
    finally:
        _put_back(item)
    if isinstance(result, JSONResponse):
        return result
    # The approver sees what became of the emails they said yes to, not the requester's conversation. The model may have
    # asked for another one since: that one has no result yet and isn't theirs (B-245).
    emails = [c for c in result["trace"] if c["tool"] == "send_email" and req.decisions.get(c["id"]) == "approve"]
    return {"status": result["status"], "requested_by": requester.user,
            "sent": [c["result"] for c in emails if c.get("refused") is False],
            "not_sent": [c["result"] or "The run ended before it." for c in emails if c.get("refused") is not False]}


# ------------------------------------------------------------------ documents (Flow 2)

def _ingest_error(exc: ingest.IngestRefused) -> HTTPException:
    return HTTPException(exc.status, {"rule": exc.rule, "reason": str(exc)})


# The file, and the form around it. SonarQube doesn't know this argument of FastAPI yet; a test sends too much.
@api.post("/documents", status_code=201, max_body_size=detect.MAX_FILE + 1024 ** 2)   # NOSONAR(S930)
async def upload_document(ctx: ActingContext, file: Annotated[UploadFile, File()],
                          space: Annotated[str, Form(max_length=64)]):
    """Upload a PDF, DOCX or Markdown file to a knowledge base section. OPA decides who may upload where and
    the trust tier; the file is cleaned, masked, chunked and screened before any of it is searchable."""
    data = await file.read(detect.MAX_FILE + 1)
    if len(data) > detect.MAX_FILE:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, {"rule": "upload_size",
                                                                     "reason": "Files may be at most 20 MB."})
    try:
        result = await run_in_threadpool(ingest.ingest, ctx, file.filename or "upload", data, space)
    except ingest.IngestRefused as exc:
        raise _ingest_error(exc) from exc
    return result.as_dict()


@api.get("/documents/upload-options")
def upload_options(ctx: Context):
    """The sections your role may upload to (OPA's upload_roles), each with its trust tier and the quarantine
    threshold for that tier, plus the accepted kinds and the size limit. The upload page offers only these;
    POST /documents still asks OPA about each file."""
    return policy.upload_options(ctx.role)


@api.get("/documents")
def list_documents(ctx: Context):
    """Documents in the sections your role may read."""
    return {"documents": ingest.documents(ctx)}


@api.delete("/documents/{doc_id}")
def delete_document(doc_id: UUID, ctx: ActingContext):
    try:
        return ingest.delete(ctx, str(doc_id))
    except ingest.IngestRefused as exc:
        raise _ingest_error(exc) from exc


@api.get("/documents/quarantine")
def quarantined_chunks(ctx: ActingContext):
    """Chunks held back because they read like instructions to the assistant (managers review them)."""
    try:
        held = ingest.quarantine(ctx)
        audit.record(ctx, "quarantine.read", {"chunks": len(held)})   # text held back from everybody else
        return {"held": held}
    except ingest.IngestRefused as exc:
        raise _ingest_error(exc) from exc


@api.post("/documents/quarantine/{item_id}/{action}")
def review_quarantined_chunk(item_id: int, action: Literal["restore", "discard"], ctx: ActingContext):
    try:
        return ingest.review(ctx, item_id, action)
    except ingest.IngestRefused as exc:
        raise _ingest_error(exc) from exc


@api.get("/tickets")
def tickets(ctx: Context):
    """The tickets you may see (row-level security decides)."""
    rows = db.scoped_rows(ctx, "SELECT id, title, status FROM tickets WHERE tenant = %s ORDER BY id", (ctx.tenant,))
    return {"tickets": [{"id": r[0], "title": r[1], "status": r[2]} for r in rows]}


@api.post("/tickets/{ticket_id}/comments", status_code=201)
def comment(ticket_id: str, req: CommentRequest, ctx: Context):
    """Add a comment to a ticket you may see, as yourself. Customers: only their own tickets (RLS)."""
    try:
        return add_comment(ctx, ticket_id[:32], req.body)
    except LookupError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Ticket not found.") from exc


@api.get("/conversations/{conversation_id}")
def conversation(conversation_id: UUID, ctx: Context):
    """One of YOUR conversations. Someone else's id opens an empty one of your own (F4 closed)."""
    mode = _mode_of(ctx, conversation_id)
    config = _config(ctx, conversation_id)
    state = GRAPHS[mode].get_state(config).values
    pending = _pending(GRAPHS[mode], config)
    over = pending is not None and _over(ctx, conversation_id, mode, pending)
    return {
        "conversation_id": str(conversation_id),
        "user": ctx.user,
        "tenant": ctx.tenant,
        "mode": mode,
        "pending_approval": None if over else pending,
        "approval_over": over,   # it waited for someone else, and nobody can answer it any more
        "approval_log": state.get("approval_log", []),
        "run": {k: v for k, v in (state.get("run") or {}).items() if k in ("status", "end_reason", "limits", "used")},
        "messages": [{"role": m.type, "content": str(m.content)} for m in state.get("messages", [])
                     if isinstance(m, (HumanMessage, AIMessage)) and m.content],
        "trace": _trace(state.get("messages", []), ctx),
        "web_sources": web_sources(state.get("messages", [])),
    }


# ------------------------------------------------------------------ iteration 4: kill switch and audit

def _last_token_of(ctx: SecurityContext, thread_id: str) -> str | None:
    """The access token the conversation's latest run started with, from its run.start audit row."""
    rows = db.scoped_rows(ctx, "SELECT detail->>'token_id' FROM audit_log WHERE tenant = %s AND thread_id = %s "
                               "AND event = 'run.start' ORDER BY seq DESC LIMIT 1", (ctx.tenant, thread_id))
    return rows[0][0] if rows else None


@api.post("/kill", status_code=201)
def kill(req: KillRequest, ctx: Context):
    """Press the kill switch. Running runs stop at their next step; the tokens they acted with are revoked;
    approvals they wait for are dropped. OPA decides who may stop what (rule may_kill)."""
    target_user = thread_id = None
    if req.scope == "conversation":
        if req.conversation_id is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "conversation_id is required")
        target_user = (req.user or ctx.user).strip().lower()
        thread_id = f"{ctx.tenant}:{target_user}:{req.conversation_id}"
    elif req.scope == "user":
        target_user = (req.user or "").strip().lower()
        found = users.get_user(target_user) if target_user else None
        if found is None or found.tenant != ctx.tenant:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "No such person in your organisation")
    if not policy.may_kill(actor_user=ctx.user, actor_role=ctx.role, actor_tenant=ctx.tenant, scope=req.scope,
                           tenant=ctx.tenant, owner=target_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"Your role ({ctx.role}) may not stop this {req.scope}")
    token_id = _last_token_of(ctx, thread_id) if thread_id else None
    pressed = killswitch.press(ctx, scope=req.scope, reason=req.reason, user=target_user, thread_id=thread_id,
                               token_id=token_id)
    # Approvals the stopped runs wait for are dropped: nobody can resume them by answering.
    where, params = "tenant = %s", [ctx.tenant]
    if req.scope == "user":
        where, params = where + " AND requester->>'user' = %s", params + [target_user]
    elif req.scope == "conversation":
        where, params = where + " AND thread_id = %s", params + [thread_id]
    # The text comes from the lines above; what the caller sent is in params.
    # nosemgrep: sql-from-text
    dropped = db.scoped_rows(ctx, f"DELETE FROM approval_queue WHERE {where} RETURNING approval_id", tuple(params))
    audit.record(ctx, "kill.pressed", {"kill_id": pressed["id"], "scope": req.scope, "user": target_user,
                                       "token_id": token_id, "approvals_dropped": len(dropped),
                                       "reason": digest(req.reason)}, thread_id=thread_id,
                 required=False)  # the switch is pressed whether or not it could be recorded
    return {"kill": pressed, "approvals_dropped": len(dropped)}


@api.get("/kill")
def kill_switches(ctx: Context):
    """Kill switches of your organisation, newest first (managers and admins)."""
    return {"kill_switches": killswitch.listing(ctx)}


@api.post("/kill/{kill_id}/lift")
def lift_kill(kill_id: int, ctx: Context):
    """Lift a kill switch (admins). Tokens it revoked stay revoked: people sign in again."""
    if not policy.may_lift(actor_user=ctx.user, actor_role=ctx.role, actor_tenant=ctx.tenant, tenant=ctx.tenant):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only an admin may lift a kill switch")
    lifted = killswitch.lift(ctx, kill_id)
    if lifted is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No active kill switch with that id")
    audit.record(ctx, "kill.lifted", {"kill_id": kill_id})
    return {"kill": lifted}


@api.get("/audit")
def audit_log(ctx: Context, limit: int = 50, conversation_id: UUID | None = None,
              user: str | None = None):   # nosemgrep: identity-from-request
    """The latest audit rows of your organisation (admins), newest first. user is a filter: whose conversation."""
    thread = f"{ctx.tenant}:{user}:{conversation_id}" if conversation_id and user else None
    rows = audit.tail(ctx, max(1, min(limit, 500)), thread)
    audit.record(ctx, "audit.read", {"rows": len(rows), "conversation": bool(thread)})   # who looked, too
    return {"rows": rows}


@api.get("/audit/verify")
def audit_verify(ctx: Context):
    """Recomputes your organisation's whole hash chain and names the first row that does not match."""
    return audit.verify(ctx)


app.include_router(api)  # last, so older FastAPI versions (which copy routes here) see every route
