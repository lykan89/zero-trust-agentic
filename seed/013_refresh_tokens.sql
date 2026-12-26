-- Refresh tokens: stay signed in without long-lived access tokens.
-- services/auth/refresh.py; ADR docs/adr/0016-refresh-token-rotation.md; fault F19 in docs/faults.md.
--
-- A sign-in opens a refresh session (one "family"). Each refresh token is opaque (zrt_ + 256 random bits) and
-- is stored only as its SHA-256 hash. POST /auth/refresh uses a token once: it is marked used and a new one is
-- issued in the same family (rotation). A used token presented again means it was copied: the whole family is
-- revoked, and so is every access token carrying its session id (sid claim), at the next request.
--
-- The runtime role zta_app may add rows and mark them used or revoked, never delete or rewrite them.
-- Row-level security: a row is visible only to its own tenant and user. To find whose token was presented
-- (before anyone is signed in) the API calls refresh_token_owner(hash), which returns only the owner of the
-- token whose hash you already hold.

CREATE TABLE IF NOT EXISTS refresh_sessions (
    id              uuid PRIMARY KEY,
    tenant          text NOT NULL,
    username        text NOT NULL,
    role            text NOT NULL,                 -- the role at sign-in; a role change ends the session
    created_at      timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at      timestamptz NOT NULL,          -- absolute end (REFRESH_SESSION_MAX_HOURS): sign in again
    revoked_at      timestamptz,
    revoked_reason  text CHECK (revoked_reason IN ('sign_out', 'reuse', 'account_changed', 'kill_switch'))
);
CREATE INDEX IF NOT EXISTS refresh_sessions_user ON refresh_sessions (tenant, username);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash       text PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),   -- SHA-256 of the token, never the token
    session_id       uuid NOT NULL REFERENCES refresh_sessions (id),
    tenant           text NOT NULL,
    username         text NOT NULL,
    issued_at        timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at       timestamptz NOT NULL,         -- idle limit (REFRESH_TOKEN_TTL_MINUTES), never past the session's end
    used_at          timestamptz,                  -- set once, when it is exchanged; a second use is a reuse
    access_token_id  uuid                          -- the access token issued together with it
);
CREATE INDEX IF NOT EXISTS refresh_tokens_session ON refresh_tokens (session_id);

REVOKE ALL ON refresh_sessions, refresh_tokens FROM zta_app;
GRANT SELECT, INSERT ON refresh_sessions, refresh_tokens TO zta_app;
GRANT UPDATE (revoked_at, revoked_reason) ON refresh_sessions TO zta_app;
GRANT UPDATE (used_at) ON refresh_tokens TO zta_app;

ALTER TABLE refresh_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_sessions NO FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS own_sessions ON refresh_sessions;
CREATE POLICY own_sessions ON refresh_sessions
    USING (tenant = current_setting('app.tenant_id', true) AND username = current_setting('app.user_id', true))
    WITH CHECK (tenant = current_setting('app.tenant_id', true) AND username = current_setting('app.user_id', true));

ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens NO FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS own_tokens ON refresh_tokens;
CREATE POLICY own_tokens ON refresh_tokens
    USING (tenant = current_setting('app.tenant_id', true) AND username = current_setting('app.user_id', true))
    WITH CHECK (tenant = current_setting('app.tenant_id', true) AND username = current_setting('app.user_id', true));

-- Whose token is this? Only the tenant and user, only for a hash you present (holding the token), nothing else.
CREATE OR REPLACE FUNCTION refresh_token_owner(p_hash text) RETURNS TABLE (tenant text, username text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
    SELECT t.tenant, t.username FROM refresh_tokens t WHERE t.token_hash = p_hash
$$;
REVOKE ALL ON FUNCTION refresh_token_owner(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION refresh_token_owner(text) TO zta_app;
