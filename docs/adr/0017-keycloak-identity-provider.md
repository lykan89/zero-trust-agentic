# ADR 0017: Keycloak issues the tokens; the API checks them and keeps its own record of each sign-in

Status: accepted (2026-12-18). Supersedes the "issued by the API" part of ADR 0001 for people's access tokens,
and the Redis sign-in limit of ADR 0011. Changes ADR 0016 (the refresh tokens are now Keycloak's).

## Context

Since iteration 1 the API checked passwords itself (`POST /auth/login`, Argon2id hashes in `app_users`) and
signed its own access tokens. That made the API an identity provider: it held password hashes, had to build its
own lockout (Redis), and nothing else (an admin console, other apps, MFA later) could share the sign-in. The build
guide puts identity in a dedicated provider, Keycloak, with the API as a resource server.

## Decision

- **Keycloak 26.8.3** runs in docker-compose (`keycloak` service, port 8180, dev mode), with the realm imported
  from `keycloak/realm-zta.json`: the twelve demo users (passwords `<username>-demo`), one realm role each
  (`manager`, `hr`, `tl`, `developer`, `customer`, `admin`) and a `tenant` user attribute that only Keycloak
  admins may see or edit (declarative user profile). Registration, password reset and username changes are off.
- **Sign-in: authorization code + PKCE (S256).** The chat page sends the browser to Keycloak's sign-in page with
  a random `state` and a PKCE challenge; the verifier stays on the page's server. Back on the page it checks
  `state` and `iss` (RFC 9207) and hands code + verifier to `POST /auth/token`. The API redeems them as the
  confidential client `zta-web` (client secret, `client_secret_basic`). The password grant is disabled
  (RFC 9700 forbids it), so neither the chat page nor the API ever sees a password. `POST /auth/login` is gone.
- **Access tokens are Keycloak's:** EdDSA (Ed25519, the realm's default signature algorithm), 5 minutes. The API
  verifies them against Keycloak's JWKS (cached 5 minutes, re-fetched for an unknown `kid`), with the algorithm
  pinned, issuer `http://localhost:8180/realms/zta`, audience `zta-api` (an audience mapper), `azp = zta-web` and
  `typ = Bearer`, so an ID token, a refresh token or a token for another client is refused. Mappers put `tenant`
  and `roles` in the token; the API requires exactly one of our roles. `preferred_username` becomes `sub` in our
  `TokenClaims`, so `SecurityContext`, RLS, OPA and the tools did not change. Keycloak unreachable: 503 (fails
  closed), never "let in".
- **The app keeps its own directory.** `app_users` (no passwords any more) must agree with every token: account
  enabled, same tenant and role. A Keycloak account the app does not know, or a role a Keycloak admin grants that
  the app never did, gets nothing. Disabling someone in `app_users` works at their next request.
- **The API keeps its own record of every sign-in** (`refresh_sessions`, keyed by Keycloak's session id `sid`;
  seed/014) and the SHA-256 hash of every refresh token it handed out (`refresh_tokens`). So the guarantees of
  ADR 0016 stay ours, checked before Keycloak is asked:
  - a refresh token the API never handed out is refused without calling Keycloak;
  - reuse of a spent refresh token revokes the family here, and the API also ends the Keycloak session
    (Keycloak's own `revokeRefreshToken` + `refreshTokenMaxReuse 0` is a second, independent check);
  - account changes and the kill switch end the sign-in on refresh, as before;
  - the edge refuses any access token whose `sid` is revoked here or unknown here, so a token got from Keycloak
    past the API (someone holding the client secret) is refused, and a revoked sign-in's 5-minute access tokens
    stop at once (Keycloak cannot take back a JWT it signed);
  - if Keycloak refuses a refresh (admin ended the session, user disabled or locked there), the family is
    revoked here too (`idp_refused`).
  `POST /auth/logout` revokes the family and ends the Keycloak session (its single sign-on cookie stops working).
- **Brute force (F14):** Keycloak's brute-force detection: 5 wrong passwords lock the account (300 s, growing,
  at most 15 minutes), two wrong passwords within a second lock it for a minute, and a locked account shows the
  same page as a wrong password. The Redis sign-in limiter (`services/auth/rate_limit.py`) is removed.
- **What the API still signs itself:** tool tokens (RFC 8693, ADR 0009) and A2A delegation tokens (ADR 0015), with
  its own Ed25519 key and issuer `zta-auth`. `POST /oauth/token` now takes a Keycloak access token as the subject
  token, with the same checks as the edge.

## Why

- A dedicated identity provider is where passwords, lockout, MFA and session management belong; the API stops
  holding password hashes at all.
- Authorization code + PKCE with a confidential client is the flow OAuth 2.1 and RFC 9700 recommend; the code
  is worth nothing without both the verifier and the client secret.
- Keeping the API's own sign-in record means reuse detection, the kill switch and immediate revocation do not
  depend on one product's settings, and they keep working if the identity provider changes.
- EdDSA kept the token format of ADR 0001; only who signs changed.

## Consequences

- One more container to run. Tests that sign in skip without it; the rest of the suite does not need it.
- Access tokens now live 5 minutes instead of 30; the chat page refreshes them quietly (a minute early).
- Changing someone's tenant or role needs both places (Keycloak and `app_users`); until both agree, they are
  refused. That is deliberate (two keys), and an admin page could do both later.
- Gap: Keycloak locks accounts, not client addresses. Password spraying (one guess each for many accounts) is slowed
  down per address by the firewall on AWS, and not at all locally (an xfail test).
- Keycloak fails before it counts a wrong password when the client's address is longer than 255 characters (B-122).
  So whatever stands in front of it must remove `X-Forwarded-For`, not add to it. The price: on AWS Keycloak's events
  hold the load balancer's address, and the client's is in the firewall's log.
- No client may use the password grant, the built-in ones included (client policy in the realm, B-123).
- A sign-in ends only in the browser that started it (B-163, 2026-12-26). `state` alone does not say that, because the page
  keeps it on the server for all browsers: Keycloak sends the browser back into a new Streamlit session. The page knows a
  browser by the random number in `_streamlit_xsrf`, the cookie that Streamlit gives each one anyway. A cookie of our own
  would need a web server around the page, because a Streamlit page can read cookies but not set them. The price: we read
  the cookie with a function of Streamlit that is not part of its public interface (a test signs in with it, so an update
  that changes it shows up), and without that cookie nobody can sign in (`server.enableXsrfProtection` must stay on, which
  is the default). Scripts on the page could read the cookie, but they could act as the person anyway. The approval page
  (ADR 0038) keeps its `state` in the browser tab, so it never had this gap.
- Dev mode keeps Keycloak's data in the container (an H2 file): `docker compose rm -sf keycloak` resets it to the
  realm file. The client secret, the admin password (`admin`/`admin`) and plain HTTP are dev settings: in the
  cloud, Keycloak runs in production mode with its own Postgres, TLS, random secrets and a second factor (ADR 0044).
- An `auth.sign_in` audit row now records `idp: keycloak` and Keycloak's user id (`idp_sub`).

## Where

`docker-compose.yml` (keycloak), `keycloak/realm-zta.json`, `services/auth/keycloak.py`,
`services/auth/refresh.py`, `services/auth/users.py`, `services/api/main.py` (`POST /auth/token`, `caller()`),
`services/ui/app.py` (sign-in page), `seed/004_users.sql`, `seed/014_keycloak_sessions.sql`, `policy/data.json`
(public route `POST /auth/token`), `tests/keycloak_login.py`, `tests/test_auth.py`,
`tests/attacks/test_refresh_tokens.py`, `tests/attacks/test_iteration1_identity.py`.
