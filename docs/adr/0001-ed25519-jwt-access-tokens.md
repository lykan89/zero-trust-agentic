# ADR 0001: Ed25519 JWT access tokens issued by the API

Status: accepted (2026-12-15, Iteration 1). Superseded for people's access tokens on 2026-12-18 by ADR 0017:
Keycloak issues them (still EdDSA); the API's own Ed25519 key now signs only tool and A2A tokens.

## Context

Every request needs a verified identity (tenant, user, role) that the model cannot change. There was no
identity provider yet, and the tool gateway and MCP servers (later) must verify tokens without calling back.

## Decision

- The API issues its own JWTs on `POST /auth/login`: EdDSA (Ed25519), PyJWT, 30 minutes, claims
  sub/tenant/role/name/iss/aud/iat/nbf/exp/jti, `kid` header; public key at `/.well-known/jwks.json`.
- Passwords are Argon2id (pwdlib). Unknown users and wrong passwords cost the same and get the same answer.
- The accepted algorithm list is pinned to EdDSA and every claim is required (blocks `alg: none` and
  HS256-with-the-public-key).
- Keycloak replaces the issuer later; verifiers do not change.

## Why

- Asymmetric: only the API can mint; everyone else verifies. HS256 would hand every verifier the power to mint.
- Ed25519: small keys, fast, nothing to configure wrongly.

## Consequences

- No refresh tokens at first: a signed-out-after-30-minutes demo. Revocation is the kill switch (ADR 0008).
  Since 2026-12-17 refresh tokens keep people signed in and signing out ends the tokens too (ADR 0016).
- The private key file `.keys/jwt-ed25519.pem` is per machine and git-ignored.

## Where

services/auth/tokens.py, tests/attacks/test_iteration1_identity.py, tests/test_auth.py
