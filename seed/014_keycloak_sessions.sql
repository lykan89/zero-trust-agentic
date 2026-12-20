-- Keycloak issues the tokens (ADR 0017; services/auth/keycloak.py, services/auth/refresh.py).
--
-- A sign-in (refresh family) is now keyed by Keycloak's session id, the sid claim of every access token, which is
-- an opaque string such as 'PLbquvfaJrResoJ2J_3lbqH1', not a UUID. Refresh tokens are Keycloak's (JWTs); the API
-- still stores only their SHA-256 hash. New reason 'idp_refused': Keycloak refused a refresh (its session was
-- ended by an admin, the account was disabled or locked there, or its own reuse check fired).
-- Runs at every API start (services/db.py), so it must be safe to run again.

ALTER TABLE refresh_tokens DROP CONSTRAINT IF EXISTS refresh_tokens_session_id_fkey;
ALTER TABLE refresh_sessions ALTER COLUMN id TYPE text USING id::text;
ALTER TABLE refresh_tokens ALTER COLUMN session_id TYPE text USING session_id::text;
ALTER TABLE refresh_tokens ADD CONSTRAINT refresh_tokens_session_id_fkey
    FOREIGN KEY (session_id) REFERENCES refresh_sessions (id);

ALTER TABLE refresh_sessions DROP CONSTRAINT IF EXISTS refresh_sessions_revoked_reason_check;
ALTER TABLE refresh_sessions ADD CONSTRAINT refresh_sessions_revoked_reason_check
    CHECK (revoked_reason IN ('sign_out', 'reuse', 'account_changed', 'kill_switch', 'idp_refused'));
ALTER TABLE refresh_sessions DROP CONSTRAINT IF EXISTS refresh_sessions_id_check;
ALTER TABLE refresh_sessions ADD CONSTRAINT refresh_sessions_id_check CHECK (id ~ '^[A-Za-z0-9_-]{8,128}$');
