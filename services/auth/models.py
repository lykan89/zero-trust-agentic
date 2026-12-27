"""The shapes identity takes, as Pydantic models (iteration 1).

- CodeExchange / TokenResponse: the body of POST /auth/token (the code from Keycloak's sign-in page and the PKCE
  verifier) and its answer (also POST /auth/refresh's).
- RefreshRequest: the body of POST /auth/refresh and POST /auth/logout.
- TokenClaims: who an access token says the caller is, after services/auth/keycloak.py checked it and turned
  Keycloak's claims into this shape. Nothing else from the token reaches the rest of the code.
- SecurityContext: who is asking, built by the API edge from a verified token and handed to
  LangGraph as run context. It is frozen, it is never part of graph state (so it is never
  checkpointed), and no node, tool or model output can change it. Its ticket (services/auth/tickets.py) is left out
  of every dump and every repr.
"""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints

Role = Literal["manager", "hr", "tl", "developer", "customer", "admin"]  # tl = team lead; admin = platform admin (ada, omar)
ROLES: tuple[str, ...] = Role.__args__  # the same names are Keycloak realm roles (keycloak/realm-zta.json)
TenantId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9-]{1,62}$")]
Username = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9._-]{0,63}$")]
# Keycloak's session id (the sid claim), e.g. "PLbquvfaJrResoJ2J_3lbqH1"; one sign-in = one refresh family.
SessionId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{8,128}$")]

AGENT_ID = "support-assistant"  # the agent acting for the user; carried with every run from day one


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CodeExchange(Strict):
    """POST /auth/token: the one-time code Keycloak sent the browser back with, and the PKCE verifier the chat page
    kept. SecretStr: never printed in logs or traces."""
    code: SecretStr = Field(min_length=10, max_length=2048)
    code_verifier: SecretStr = Field(min_length=43, max_length=128)  # RFC 7636 section 4.1


class RefreshRequest(Strict):
    """The refresh token from sign-in or the last refresh (Keycloak's). It is the credential: no bearer header."""
    refresh_token: SecretStr = Field(min_length=20, max_length=4096)


class TokenResponse(Strict):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int  # seconds
    refresh_token: str          # Keycloak's, single use: swap it at POST /auth/refresh for a new pair
    refresh_expires_in: int     # seconds until this refresh token lapses unused
    session_expires_in: int     # seconds until the sign-in ends whatever happens (password again)
    user: str
    display_name: str
    tenant: str
    role: Role


class TokenClaims(Strict):
    """Registered JWT claims (RFC 7519) plus our own: tenant and role. sub is the username (Keycloak's
    preferred_username); Keycloak's own user id is kept as idp_sub."""
    iss: str
    aud: str
    sub: Username       # the user
    tenant: TenantId
    role: Role
    name: str = Field(max_length=128)
    iat: int
    nbf: int
    exp: int
    jti: UUID
    sid: SessionId | None = None  # the Keycloak session (sign-in) it belongs to; signing out or a reuse revokes it
    idp_sub: str | None = Field(default=None, max_length=64)  # Keycloak's user id (its sub claim)


class SecurityContext(Strict):
    """Run context for one request: who the agent acts for, and as which agent."""
    user: Username
    tenant: TenantId
    role: Role
    display_name: str
    agent_id: str = AGENT_ID
    token_id: UUID
    expires_at: datetime
    issued_at: datetime | None = None  # iteration 4: a kill switch revokes tokens issued before it
    session_id: SessionId | None = None  # the sign-in (Keycloak session) the token belongs to
    # The run ticket of whoever is there: this person, or the team lead whose answer lets the run go on (ADR 0037).
    ticket: SecretStr | None = Field(default=None, exclude=True, repr=False)

    @classmethod
    def from_claims(cls, claims: TokenClaims) -> SecurityContext:
        from datetime import timezone
        return cls(user=claims.sub, tenant=claims.tenant, role=claims.role, display_name=claims.name,
                   token_id=claims.jti, expires_at=datetime.fromtimestamp(claims.exp, tz=timezone.utc),
                   issued_at=datetime.fromtimestamp(claims.iat, tz=timezone.utc), session_id=claims.sid)

    def thread_id(self, conversation_id: UUID) -> str:
        """The checkpointer key, built server-side: one user's conversation id never opens another's chat."""
        return f"{self.tenant}:{self.user}:{conversation_id}"
