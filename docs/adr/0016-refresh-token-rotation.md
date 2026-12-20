# ADR 0016: Opaque refresh tokens, rotated on every use, with reuse detection

Status: accepted (2026-12-17). Changed on 2026-12-18 by ADR 0017: the refresh tokens are Keycloak's now (JWTs, rotated
by Keycloak too), the family id is Keycloak's session id, sign-in is `POST /auth/token`, and access tokens live
5 minutes. The API's own record, reuse detection, kill switch and account checks below are unchanged.

## Context

Access tokens live 30 minutes (ADR 0001), so the chat page signed people out every half hour. Making access
tokens longer would widen the window for a stolen token, and they cannot be ended early except by the kill
switch. Signing out only dropped the token in the browser session; the token itself stayed valid (F19).

## Decision

- The access token is unchanged (EdDSA JWT, 30 minutes), plus one new claim, `sid`: the sign-in it belongs to.
- `POST /auth/login` also returns an opaque refresh token, `zrt_` + 256 random bits. The database stores only
  its SHA-256 hash (`refresh_tokens`), in a family (`refresh_sessions`) per sign-in. seed/013_refresh_tokens.sql.
- `POST /auth/refresh {"refresh_token"}` uses a token once (row lock, `used_at`) and returns a new access token
  and a new refresh token in the same family (rotation, RFC 9700 section 4.14).
- A used refresh token presented again revokes the whole family (`revoked_reason = 'reuse'`). The API edge
  checks `sid` on every request, so the family's access tokens stop at once, not after 30 minutes.
- A refresh is also refused, and the family revoked, when the account is disabled or its tenant or role changed
  (`account_changed`), or when a kill switch covers the person at or after the token's issue time
  (`kill_switch`, the same rule as for access tokens, ADR 0008).
- Limits: a refresh token lapses after `REFRESH_TOKEN_TTL_MINUTES` (480) unused; a sign-in lasts at most
  `REFRESH_SESSION_MAX_HOURS` (12), then the password is asked again.
- `POST /auth/logout {"refresh_token"}` revokes the family (`sign_out`). It always answers 204.
- Both routes are public in OPA's route table: the refresh token in the body is the credential. Every refusal
  gets the same 401 "Sign in again"; the reason goes to the audit log (`auth.refresh`, `auth.refresh_refused`,
  `auth.refresh_reuse`, `auth.sign_out`).
- Row-level security: a row is visible only to its own tenant and user. To learn whose token was presented,
  the API calls `refresh_token_owner(hash)` (SECURITY DEFINER), which returns only tenant and user for a hash
  the caller already holds. The runtime role may insert and mark rows, never delete them.
- The Streamlit page refreshes a minute before the access token ends, and once on a 401 before giving up, so
  the person never sees it. Its Sign out button calls `/auth/logout`.

## Why

- Opaque, not a JWT: only the API reads it, it must be revocable, and a database lookup is needed anyway.
- Rotation plus reuse detection turns a stolen refresh token into a short-lived and noisy one: the first time
  the real user and the thief both use it, everyone in that family is signed out and the audit log says why.
- Hash only: a copy of the table signs nobody in. 256 random bits need no slow hash.
- A `sid` claim instead of a token deny-list: one indexed lookup per request ends every access token of a
  sign-in, which is what signing out and reuse detection need.

## Consequences

- One more database query per request (the session check), next to the account and kill-switch checks.
- Two refreshes racing with the same token (two tabs sharing it, a retry after a lost response, a Streamlit
  rerun interrupted between the call and storing the answer) count as reuse: the person signs in again. This
  fails safe; no grace period is allowed on purpose (break-it log B-24).
- Spent and expired rows stay in the table; a cleanup job (as the owner role) comes with the cloud phase.
- No rate limit on `/auth/refresh`: tokens cannot be guessed. Keycloak can take over refresh later with the
  same client behaviour (its refresh token rotation and reuse detection are equivalent).

## Where

services/auth/refresh.py, services/api/main.py (`/auth/refresh`, `/auth/logout`, `caller()`), services/ui/app.py,
seed/013_refresh_tokens.sql, policy/data.json, tests/attacks/test_refresh_tokens.py
