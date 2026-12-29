"""The approval page (ADR 0038): shows the person who signs in every email that waits for their approval, word for word,
and takes their signature for it.

    python -m services.approval_page        # http://localhost:8517 (APPROVAL_PAGE_URL)

It signs people in itself, as a client of its own at Keycloak: an access token of the chat page, which the API holds, is
refused here. The browser keeps this page's token in memory and sends it as a bearer token. There is no cookie: a
browser sends the cookies of localhost:8517 to localhost:8501 too, so the chat page's server would get them.

Setting up a passkey is the one step in which a person is taken at Keycloak's word, so it wants the password again, and
nobody gets a second passkey: `python -m services.approval_page forget <username>` ends the first one.

What the page shows comes from the API (emails_to_sign). The signature is over that same text, and the email server
compares it with the email that it is about to send (services/passkeys.py).
"""
from __future__ import annotations

import time
import unicodedata
from contextlib import asynccontextmanager
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

import logfire
import psycopg
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_registration_response,
)
from webauthn.helpers import options_to_json_dict
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    UserVerificationRequirement,
)

from services import approval_grants, bad_requests, config, db, killswitch, log_privacy, observability, passkeys
from services import secrets, tool_args
from services.auth import keycloak, users
from services.auth.models import CodeExchange
from services.auth.tickets import Person

LOGIN = "approval-page"
STATIC = Path(__file__).parent / "static"
PASSWORD_SECONDS = 300   # a passkey is set up at most this long after the password was typed
SHOWN_AT_ONCE = 20
KEY_KINDS = [COSEAlgorithmIdentifier.ECDSA_SHA_256, COSEAlgorithmIdentifier.EDDSA,
             COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256]   # phones and security keys, newer ones, Windows Hello
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'; "
                               "require-trusted-types-for 'script'; trusted-types 'none'",
    "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "publickey-credentials-get=(self), publickey-credentials-create=(self)",
    "Cache-Control": "no-store",
}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if secrets.vault_enabled() and secrets.runtime_identity() != LOGIN:
        raise RuntimeError("The approval page needs a Vault identity of its own: VAULT_IDENTITY=approval-page "
                           "(.env.example)")
    if not config.APPROVAL_CLIENT_SECRET:
        raise RuntimeError("The approval page signs people in as a client of its own: set APPROVAL_CLIENT_SECRET "
                           "(python -m services.env_file)")
    db.wait_for_schema(config.MIGRATION_WAIT_SECONDS)
    db.check_runtime_logins(LOGIN)
    yield


api = FastAPI(title="zero-trust-agentic: approval page", lifespan=lifespan, max_body_size=64 * 1024, docs_url=None,
              redoc_url=None, openapi_url=None)
bad_requests.install(api)


@api.middleware("http")
async def _headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update(HEADERS)
    return response


@api.exception_handler(psycopg.Error)
@api.exception_handler(secrets.SecretsUnavailable)
@api.exception_handler(keycloak.IdpUnavailable)
async def _unavailable(_request: Request, exc: Exception) -> JSONResponse:
    logfire.error("approval page: {error}", error=log_privacy.safe_error(exc))
    return JSONResponse({"detail": "This page cannot work right now. Nothing was signed."}, status_code=503,
                        headers=HEADERS)


# ------------------------------------------------------------------ who is there

@dataclass(frozen=True)
class SignedIn(Person):
    name: str = ""
    password_at: int = 0   # when they last typed their password

    @property
    def just_typed_password(self) -> bool:
        return time.time() - self.password_at <= PASSWORD_SECONDS


def _person(token: str) -> SignedIn:
    """The person of an access token that was made for this page, if they may do anything here now."""
    try:
        claims, password_at = keycloak.verify_approval_token(token)
    except keycloak.InvalidToken as exc:
        raise HTTPException(401, "Sign in again.") from exc
    who = SignedIn(tenant=claims.tenant, role=claims.role, user=claims.sub, token_id=str(claims.jti),
                   issued_at=claims.iat, session_id=claims.sid, name=claims.name, password_at=password_at)
    if not users.allowed(users.get_user(who.user), who.tenant, who.role):
        raise HTTPException(403, "This account is closed or has changed.")
    if killswitch.blocking(who) or killswitch.token_revoked(who, token_id=who.token_id, issued_at=who.issued_at):
        raise HTTPException(423, "The assistant is stopped by a kill switch. Nothing can be signed.")
    return who


def signed_in(sent: Annotated[HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))]) -> SignedIn:
    if sent is None:
        raise HTTPException(401, "Sign in first.")
    return _person(sent.credentials)


Here = Annotated[SignedIn, Depends(signed_in)]


@api.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@api.get("/")
def page() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@api.get("/page.js")
def script() -> FileResponse:
    return FileResponse(STATIC / "page.js", media_type="text/javascript")


@api.get("/page.css")
def style() -> FileResponse:
    return FileResponse(STATIC / "page.css")


Text43 = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$")]   # 32 bytes


@api.get("/sign-in")
def sign_in(state: Text43, code_challenge: Text43, password_again: bool = False) -> RedirectResponse:
    """On to Keycloak, to sign in. The page made both values and keeps the first and the verifier of the second."""
    return RedirectResponse(keycloak.authorize_url(state, code_challenge, client=keycloak.approval_page(),
                                                   password_again=password_again), status_code=303)


@api.post("/session")
def session(req: CodeExchange) -> dict[str, str]:
    """Keycloak's one-time code for an access token, which the browser keeps."""
    try:
        token, _claims, _at = keycloak.exchange_code_for_approvals(req.code.get_secret_value(),
                                                                   req.code_verifier.get_secret_value())
    except (keycloak.IdpRefused, keycloak.InvalidToken) as exc:
        logfire.warn("approval page: sign-in refused ({error_type})", error_type=type(exc).__name__)
        raise HTTPException(401, "That sign-in did not work. Sign in again.") from exc
    _person(token)
    return {"access_token": token}


# ------------------------------------------------------------------ passkeys

@dataclass(frozen=True)
class Passkey:
    id: UUID
    credential_id: bytes
    public_key: bytes


def _passkey(who: SignedIn) -> Passkey | None:
    rows = db.scoped_rows(who, "SELECT id, credential_id, public_key FROM passkeys WHERE removed_at IS NULL",
                          login=LOGIN)
    return Passkey(rows[0][0], bytes(rows[0][1]), bytes(rows[0][2])) if rows else None


def _setting_up(who: SignedIn) -> bytes:
    """The challenge for a new passkey. It holds for this one access token, so for five minutes at most."""
    if _passkey(who):
        raise HTTPException(409, "You have a passkey already. Whoever runs this service can end it "
                                 "(python -m services.approval_page forget), then you can set up another one.")
    if not who.just_typed_password:
        raise HTTPException(403, "Type your password again first.")
    return sha256(f"zta: new passkey|{who.tenant}|{who.user}|{who.token_id}".encode()).digest()


@api.post("/passkeys/options")
def new_passkey(who: Here) -> dict[str, Any]:
    """What the browser's navigator.credentials.create() wants."""
    return options_to_json_dict(generate_registration_options(
        rp_id=passkeys.rp_id(), rp_name="zero-trust-agentic", challenge=_setting_up(who),
        user_id=sha256(f"{who.tenant}|{who.user}".encode()).digest(), user_name=who.user, user_display_name=who.name,
        supported_pub_key_algs=KEY_KINDS,
        authenticator_selection=AuthenticatorSelectionCriteria(user_verification=UserVerificationRequirement.REQUIRED)))


@api.post("/passkeys", status_code=201)
def add_passkey(credential: dict[str, Any], who: Here) -> dict[str, str]:
    challenge = _setting_up(who)
    try:
        passkeys.from_the_page(passkeys.as_bytes(credential["response"]["clientDataJSON"]))
        made = verify_registration_response(
            credential=credential, expected_challenge=challenge, expected_rp_id=passkeys.rp_id(),
            expected_origin=passkeys.origin(), require_user_verification=True, supported_pub_key_algs=KEY_KINDS)
        db.scoped_rows(who, "INSERT INTO passkeys (tenant, username, credential_id, public_key) "
                            "VALUES (%s, %s, %s, %s) RETURNING id",
                       (who.tenant, who.user, made.credential_id, made.credential_public_key), login=LOGIN)
    except psycopg.errors.UniqueViolation as exc:   # set up twice at the same moment, or somebody else's
        raise HTTPException(409, "You have a passkey already.") from exc
    except (passkeys.SignatureRefused, *passkeys.BROKEN) as exc:
        logfire.warn("approval page: passkey refused ({error_type})", error_type=type(exc).__name__, user=who.user)
        raise HTTPException(400, "This passkey was not accepted. Try again.") from exc
    logfire.info("approval page: {user} set up a passkey", user=who.user)
    return {"status": "added"}


# ------------------------------------------------------------------ emails

def visible(text: str) -> tuple[str, int]:
    """The text with every character that a person would not see written out, and how many there are."""
    out, hidden = [], 0
    for ch in text:
        shown = ch
        if (unicodedata.category(ch) in ("Cc", "Cf", "Cn", "Co", "Cs", "Zl", "Zp") and ch not in "\n\t"
                or "\ufe00" <= ch <= "\ufe0f" or "\U000e0100" <= ch <= "\U000e01ef"
                or ch in "\u115f\u1160\u3164\uffa0"):
            hidden += 1
            shown = f"[U+{ord(ch):04X}]"
        out.append(shown)
    return "".join(out), hidden


@dataclass(frozen=True)
class Waiting:
    """An email that this person may sign and has not signed."""
    id: UUID
    email: passkeys.Email
    stage: str
    args: dict[str, str]
    asked_by: str

    def challenge(self, who: SignedIn) -> bytes:
        return passkeys.challenge(self.email, signer=who.user, stage=self.stage)


def _waiting(who: SignedIn, passkey: Passkey | None, only: UUID | None = None) -> list[Waiting]:
    """Newest first. Postgres shows a person their own emails and, to a second approver, those of the people they answer
    for (seed/026). A second approver's turn comes when the person who asked has signed. One's own signature counts here
    as long as it does for the answer in the chat (passkeys.unsigned); after that the email is back."""
    with db.scoped_connection(who, LOGIN) as conn:
        rows = conn.execute(
            "SELECT e.id, e.username, e.thread_id, e.run_id, e.call_id, e.args, u.display_name, "
            "signing_stage(e.tenant, e.username, %s) FROM emails_to_sign e JOIN app_users u ON u.username = e.username "
            "WHERE e.tenant = %s AND e.created_at > now() - make_interval(hours => %s) "
            "AND (%s::uuid IS NULL OR e.id = %s) ORDER BY e.created_at DESC, e.id",
            (who.user, who.tenant, config.APPROVAL_WAIT_HOURS, only, only)).fetchall()
        signed = conn.execute(
            "SELECT username, thread_id, run_id, call_id, args_sha256, signer, passkey_id, "
            "signed_at > now() - make_interval(hours => %s) FROM email_signatures "
            "WHERE tenant = %s AND thread_id = ANY(%s) AND signed_at > now() - make_interval(hours => %s)",
            (config.APPROVAL_WAIT_HOURS, who.tenant, [r[2] for r in rows], passkeys.counts_for_hours())).fetchall()
    by_asker = {s[:5] for s in signed if s[5] == s[0]}
    done = {s[:5] for s in signed if passkey and s[5:] == (who.user, passkey.id, True)}
    found = []
    for id_, asker, thread_id, run_id, call_id, written, name, stage in rows:
        try:
            args = tool_args.validate(passkeys.TOOL, written)
        except tool_args.BadArguments:
            continue   # nothing that the email server would send
        call = (asker, thread_id, run_id, call_id, approval_grants.args_digest(passkeys.TOOL, args))
        if call in done or stage != "requester" and call not in by_asker:
            continue
        found.append(Waiting(id_, passkeys.Email(who.tenant, *call), stage, args, name))
    return found[:SHOWN_AT_ONCE]


def _to_show(item: Waiting, who: SignedIn, passkey: Passkey | None) -> dict[str, Any]:
    shown = {k: visible(item.args[k]) for k in ("to", "subject", "body")}
    return {"id": str(item.id), "asked_by": item.asked_by, "own": item.stage == "requester",
            **{k: text for k, (text, _) in shown.items()}, "hidden_characters": sum(n for _, n in shown.values()),
            "options": options_to_json_dict(generate_authentication_options(
                rp_id=passkeys.rp_id(), challenge=item.challenge(who),
                allow_credentials=[PublicKeyCredentialDescriptor(id=passkey.credential_id)],
                user_verification=UserVerificationRequirement.REQUIRED)) if passkey else None}


@api.get("/emails")
def emails(who: Here) -> dict[str, Any]:
    """Who is there, and every email that waits for their signature, with what navigator.credentials.get() wants."""
    passkey = _passkey(who)
    return {"name": who.name, "user": who.user, "company": who.tenant, "has_passkey": passkey is not None,
            "may_add_passkey": passkey is None and who.just_typed_password,
            "emails": [_to_show(item, who, passkey) for item in _waiting(who, passkey)]}


class SignedParts(BaseModel):
    model_config = ConfigDict(extra="ignore")   # browsers add more fields (userHandle)
    authenticatorData: str = Field(max_length=4096)
    clientDataJSON: str = Field(max_length=8192)
    signature: str = Field(max_length=8192)


class Signature(BaseModel):
    model_config = ConfigDict(extra="ignore")
    response: SignedParts


@api.post("/emails/{email_id}/signature", status_code=201)
def sign(email_id: UUID, req: Signature, who: Here) -> dict[str, str]:
    """Keeps the signature if it is good. The email server checks it again."""
    passkey = _passkey(who)
    found = _waiting(who, passkey, email_id) if passkey else []
    if not found:
        raise HTTPException(404, "This email does not wait for your signature (any more).")
    email, stage = found[0].email, found[0].stage
    try:
        authenticator_data, client_data, signature = (
            passkeys.as_bytes(x) for x in (req.response.authenticatorData, req.response.clientDataJSON,
                                           req.response.signature))
        passkeys.check(found[0].challenge(who), credential_id=passkey.credential_id, public_key=passkey.public_key,
                       authenticator_data=authenticator_data, client_data=client_data, signature=signature)
    except passkeys.SignatureRefused as exc:
        logfire.warn("approval page: a signature of {user} was refused", user=who.user)
        raise HTTPException(400, "This signature was not accepted. Reload the page and try again.") from exc
    with db.scoped_connection(who, LOGIN) as conn:
        conn.execute("INSERT INTO email_signatures (tenant, username, thread_id, run_id, call_id, args_sha256, signer, "
                     "stage, passkey_id, authenticator_data, client_data, signature) "
                     "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                     (email.tenant, email.requester, email.thread_id, email.run_id, email.call_id, email.args_sha256,
                      who.user, stage, passkey.id, authenticator_data, client_data, signature))
    logfire.info("approval page: {user} signed an email", user=who.user, stage=stage, requested_by=email.requester)
    return {"status": "signed"}


# No continue_trace: the page is open to the internet, and a visitor must not name the trace of somebody else.
app = observability.Standalone(api, "zta-approval-page")
