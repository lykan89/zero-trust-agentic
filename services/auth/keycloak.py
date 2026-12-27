"""Keycloak, the identity provider (ADR 0017). Keycloak issues the access tokens; the API checks them.

Sign-in is OAuth 2.0 authorization code with PKCE (RFC 7636, S256), the flow OAuth 2.1 keeps:

1. The chat page makes a random `state` and a PKCE verifier, keeps both on its server, and sends the browser to
   Keycloak's sign-in page with the verifier's hash (authorize_url). The password goes to Keycloak only; neither
   the chat page nor the API ever sees it. Keycloak's brute-force detection locks an account after 5 wrong
   passwords (realm settings, keycloak/realm-zta.json; this closes F14).
2. Keycloak sends the browser back with a one-time code. The page checks `state` and `iss` (RFC 9207: the code
   came from our Keycloak) and hands code + verifier to the API, POST /auth/token.
3. The API swaps them at Keycloak's token endpoint as the confidential client zta-web (exchange_code): only a
   caller holding the client secret AND the verifier can redeem the code.

Access tokens: EdDSA (Ed25519) JWTs, 5 minutes, checked against Keycloak's published keys (JWKS, cached). The
algorithm is pinned (no "none", no HS256 with a public key), and the token must name this issuer, the audience
zta-api, the client zta-web (azp) and typ Bearer, so an ID token or a token minted for another client is refused.
Keycloak's own claims are turned into TokenClaims, the shape the rest of the code already uses:
preferred_username -> sub, tenant (a user attribute only Keycloak admins may edit), exactly one of our roles
(realm roles; zero or two is refused), name, iat/exp, jti, sid (the Keycloak session = our sign-in family).

The approval page (ADR 0038) signs people in as a client of its own, zta-approve, with its own secret, audience and
redirect address. A token of one client is refused by the other's service, so what the API holds opens nothing there.

Refresh tokens are Keycloak's (rotated on every use: revokeRefreshToken, refreshTokenMaxReuse 0). The API keeps
its own record of each one it handed out (services/auth/refresh.py), so reuse detection, the kill switch and
account checks still happen on our side, before Keycloak is even asked.
"""
from __future__ import annotations

import base64
import hashlib
import secrets as pysecrets
import uuid
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from pydantic import ValidationError

from services import config

from .models import ROLES, TokenClaims

ALGORITHMS = ["EdDSA"]   # the realm's signing algorithm (defaultSignatureAlgorithm); nothing else is accepted
LEEWAY_SECONDS = 10      # clock skew between machines
TIMEOUT = httpx.Timeout(10.0)


class InvalidToken(Exception):
    """The token is missing, malformed, badly signed, expired, or has the wrong claims."""


class IdpUnavailable(Exception):
    """Keycloak did not answer (down, or a network problem). Callers fail closed: 503, nothing is let in."""


class IdpRefused(Exception):
    """Keycloak answered with an OAuth error (RFC 6749 section 5.2), e.g. invalid_grant for a spent code."""

    def __init__(self, error: str, description: str = ""):
        super().__init__(f"{error}: {description}" if description else error)
        self.error = error
        self.description = description


@dataclass(frozen=True)
class Client:
    """One of our clients at Keycloak: who asks for a token, and what its tokens are for."""
    id: str
    secret: str = field(repr=False)
    redirect_uri: str
    audience: str


def chat_page() -> Client:
    """zta-web: the chat page and the API behind it."""
    return Client(config.KEYCLOAK_CLIENT_ID, config.KEYCLOAK_CLIENT_SECRET, config.KEYCLOAK_REDIRECT_URI,
                  config.JWT_AUDIENCE)


def approval_page() -> Client:
    """zta-approve: the page where approvers sign emails (services/approval_page/)."""
    return Client(config.APPROVAL_CLIENT_ID, config.APPROVAL_CLIENT_SECRET, f"{config.APPROVAL_PAGE_URL}/",
                  "zta-approval-page")


@dataclass(frozen=True)
class TokenSet:
    """What Keycloak's token endpoint returns, with the access token already verified."""
    access_token: str
    claims: TokenClaims
    expires_in: int
    refresh_token: str
    refresh_expires_in: int


# ------------------------------------------------------------------ endpoints

def realm_url(public: bool = False) -> str:
    return f"{config.KEYCLOAK_PUBLIC_URL if public else config.KEYCLOAK_URL}/realms/{config.KEYCLOAK_REALM}"


def _oidc(path: str, public: bool = False) -> str:
    return f"{realm_url(public)}/protocol/openid-connect/{path}"


def jwks_url() -> str:
    return _oidc("certs")


# ------------------------------------------------------------------ the browser leg (used by the chat page)

def new_pkce() -> tuple[str, str]:
    """A PKCE verifier (kept on the chat page's server) and its S256 challenge (sent to Keycloak)."""
    verifier = pysecrets.token_urlsafe(64)  # 86 characters, inside RFC 7636's 43..128
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def authorize_url(state: str, code_challenge: str, redirect_uri: str | None = None, *, client: Client | None = None,
                  password_again: bool = False) -> str:
    """Where the browser goes to sign in. Scope openid only: tenant, roles and name come from the client's mappers.
    password_again: also when the person is signed in at Keycloak already."""
    client = client or chat_page()
    query = {"client_id": client.id, "response_type": "code", "scope": "openid",
             "redirect_uri": redirect_uri or client.redirect_uri, "state": state,
             "code_challenge": code_challenge, "code_challenge_method": "S256"}
    if password_again:
        query["prompt"] = "login"
    return f"{_oidc('auth', public=True)}?{urlencode(query)}"


# ------------------------------------------------------------------ the back-channel leg (used by the API)

def _token_request(form: dict[str, str], client: Client | None = None) -> dict[str, Any]:
    """POST to Keycloak's token endpoint as the confidential client (HTTP Basic, client_secret_basic)."""
    client = client or chat_page()
    try:
        r = httpx.post(_oidc("token"), data=form, timeout=TIMEOUT, auth=(client.id, client.secret))
    except httpx.HTTPError as exc:
        raise IdpUnavailable(f"Keycloak is unreachable at {config.KEYCLOAK_URL}: {type(exc).__name__}") from exc
    if r.status_code >= 500:
        raise IdpUnavailable(f"Keycloak answered HTTP {r.status_code}")
    try:
        body = r.json()
    except ValueError as exc:
        raise IdpUnavailable(f"Keycloak answered HTTP {r.status_code} without JSON") from exc
    if r.status_code != 200:
        raise IdpRefused(str(body.get("error", "error"))[:100], str(body.get("error_description", ""))[:300])
    return body


def _token_set(body: dict[str, Any]) -> TokenSet:
    access, refresh = body.get("access_token"), body.get("refresh_token")
    if not isinstance(access, str) or not isinstance(refresh, str):
        raise IdpRefused("invalid_response", "Keycloak did not return an access token and a refresh token")
    return TokenSet(access_token=access, claims=verify_access_token(access), expires_in=int(body.get("expires_in", 0)),
                    refresh_token=refresh, refresh_expires_in=int(body.get("refresh_expires_in", 0)))


def exchange_code(code: str, code_verifier: str) -> TokenSet:
    """The code from the browser and the PKCE verifier from the chat page -> Keycloak's tokens, access token
    verified. The redirect URI is always the configured one: a caller cannot name another."""
    return _token_set(_token_request({"grant_type": "authorization_code", "code": code,
                                      "redirect_uri": config.KEYCLOAK_REDIRECT_URI, "code_verifier": code_verifier}))


def exchange_code_for_approvals(code: str, code_verifier: str) -> tuple[str, TokenClaims, int]:
    """The same for the approval page: its access token, who it is for, and when they last typed their password (0: not
    known). The page keeps no sign-in of its own: when the token is too old, the browser asks Keycloak again."""
    client = approval_page()
    token = _token_request({"grant_type": "authorization_code", "code": code, "redirect_uri": client.redirect_uri,
                            "code_verifier": code_verifier}, client).get("access_token")
    if not isinstance(token, str):
        raise IdpRefused("invalid_response", "Keycloak did not return an access token")
    return token, *verify_approval_token(token)


def refresh(refresh_token: str) -> TokenSet:
    """Keycloak's refresh grant: a new access token and a new refresh token; the old refresh token is spent."""
    return _token_set(_token_request({"grant_type": "refresh_token", "refresh_token": refresh_token}))


def logout(refresh_token: str) -> bool:
    """Ends the Keycloak session (and with it the browser's single sign-on there) that this refresh token belongs
    to. Best effort: the API's own record of the sign-in is what refuses its tokens; False when Keycloak did not
    confirm (already ended, unreachable)."""
    try:
        r = httpx.post(_oidc("logout"), data={"refresh_token": refresh_token}, timeout=TIMEOUT,
                       auth=(config.KEYCLOAK_CLIENT_ID, config.KEYCLOAK_CLIENT_SECRET))
    except httpx.HTTPError:
        return False
    return r.status_code in (200, 204)


# ------------------------------------------------------------------ access token checks

@lru_cache(maxsize=1)
def _jwks_client() -> jwt.PyJWKClient:
    # Keys are cached for 5 minutes; a token with an unknown kid makes the client fetch the set again (rotation).
    return jwt.PyJWKClient(jwks_url(), cache_keys=True, lifespan=300, timeout=5)


def _signing_key(token: str):
    try:
        return _jwks_client().get_signing_key_from_jwt(token).key
    except jwt.PyJWKClientConnectionError as exc:
        raise IdpUnavailable(f"Keycloak's keys are unreachable at {jwks_url()}") from exc
    except (jwt.PyJWKClientError, jwt.InvalidTokenError) as exc:
        raise InvalidToken(f"invalid token: {type(exc).__name__}") from exc


def token_uuid(value: str) -> uuid.UUID:
    """Keycloak's token ids look like "onrtac:6085aeef-...": the UUID after the prefix, else a stable UUID of it."""
    try:
        return uuid.UUID(value.rsplit(":", 1)[-1])
    except ValueError:
        return uuid.uuid5(uuid.NAMESPACE_URL, f"{config.KEYCLOAK_ISSUER}#{value}")


def verify_access_token(token: str) -> TokenClaims:
    """Keycloak access token of the chat page -> TokenClaims, or InvalidToken (IdpUnavailable when the keys cannot be
    fetched)."""
    client = chat_page()
    return _claims(_payload(token, client), client)


def verify_approval_token(token: str) -> tuple[TokenClaims, int]:
    """An access token of the approval page: who it is for, and when they last typed their password (0: not known)."""
    client = approval_page()
    payload = _payload(token, client)
    typed_at = payload.get("auth_time")
    return _claims(payload, client), typed_at if isinstance(typed_at, int) else 0


def _payload(token: str, client: Client) -> dict[str, Any]:
    """The claims of a good access token that was made for this client."""
    if not isinstance(token, str) or token.count(".") != 2:
        raise InvalidToken("invalid token: DecodeError")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError as exc:
        raise InvalidToken(f"invalid token: {type(exc).__name__}") from exc
    if header.get("alg") not in ALGORITHMS:
        raise InvalidToken("invalid token: InvalidAlgorithmError")
    key = _signing_key(token)
    try:
        payload = jwt.decode(
            token, key, algorithms=ALGORITHMS, audience=client.audience, issuer=config.KEYCLOAK_ISSUER,
            leeway=LEEWAY_SECONDS,
            options={"require": ["iss", "aud", "sub", "iat", "exp", "jti", "azp", "typ", "sid"], "verify_signature": True})
    except jwt.ExpiredSignatureError as exc:
        raise InvalidToken("token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise InvalidToken(f"invalid token: {type(exc).__name__}") from exc
    if payload.get("typ") != "Bearer":
        raise InvalidToken("invalid token: not an access token")
    if payload.get("azp") != client.id:
        raise InvalidToken("invalid token: issued to another client")
    return payload


def _claims(payload: dict[str, Any], client: Client) -> TokenClaims:
    roles = payload.get("roles")
    ours = sorted(set(roles) & set(ROLES)) if isinstance(roles, list) else []
    if len(ours) != 1:
        raise InvalidToken("invalid token: the account needs exactly one role")
    try:
        return TokenClaims(iss=payload["iss"], aud=client.audience, sub=payload.get("preferred_username"),
                           tenant=payload.get("tenant"), role=ours[0],
                           name=str(payload.get("name") or payload.get("preferred_username"))[:128],
                           iat=payload["iat"], nbf=payload.get("nbf", payload["iat"]), exp=payload["exp"],
                           jti=token_uuid(str(payload["jti"])), sid=payload.get("sid"), idp_sub=payload["sub"])
    except ValidationError as exc:
        raise InvalidToken(f"invalid token: {exc.errors()[0]['loc'][0]} is missing or malformed") from exc
