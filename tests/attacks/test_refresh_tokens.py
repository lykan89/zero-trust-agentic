"""F19: refresh tokens (issued by Keycloak). Staying signed in must not mean long-lived or
unrevocable tokens.

Keycloak issues a 5-minute EdDSA access token and a refresh token (POST /auth/token, after its sign-in page). POST
/auth/refresh swaps the refresh token, once, for a new pair (rotation). A refresh token used twice was copied: the
whole sign-in (family) is revoked, its access tokens too, here and at Keycloak. Signing out, a changed account, the
kill switch, and Keycloak ending the session end it as well.
"""
import threading
import time
import uuid

import psycopg
import pytest

import httpx

from services import config, db, killswitch
from services.auth import keycloak, refresh
from tests import keycloak_login
from tests.helpers import DEMO_PASSWORDS, bearer, security_context


@pytest.fixture(autouse=True)
def _needs_keycloak(kc):
    """Every test here signs in at Keycloak."""


def _login(api, user):
    r = keycloak_login.sign_in(api, user, DEMO_PASSWORDS[user])
    assert r.status_code == 200, r.text
    return r.json()


def _sid(access_token):
    return keycloak.verify_access_token(access_token).sid


def _keycloak_refresh(refresh_token):
    """Straight to Keycloak's token endpoint, past the API: what Keycloak itself thinks of a refresh token."""
    return httpx.post(f"{keycloak.realm_url()}/protocol/openid-connect/token", timeout=15,
                      auth=(config.KEYCLOAK_CLIENT_ID, config.KEYCLOAK_CLIENT_SECRET),
                      data={"grant_type": "refresh_token", "refresh_token": refresh_token})


def _refresh(api, refresh_token, **kwargs):
    return api.post("/auth/refresh", json={"refresh_token": refresh_token}, **kwargs)


def _session(sid):
    with psycopg.connect(config.DATABASE_URL) as conn:
        return conn.execute("SELECT revoked_at, revoked_reason FROM refresh_sessions WHERE id = %s",
                            (sid,)).fetchone()


def _audit_events(user, since_seq=0):
    with psycopg.connect(config.DATABASE_URL) as conn:
        return [r[0] for r in conn.execute("SELECT event FROM audit_log WHERE actor = %s AND id > %s ORDER BY id",
                                           (user, since_seq)).fetchall()]


def _last_audit_id():
    with psycopg.connect(config.DATABASE_URL) as conn:
        return conn.execute("SELECT coalesce(max(id), 0) FROM audit_log").fetchone()[0]


def test_sign_in_returns_a_refresh_token_tied_to_the_access_token(api):
    body = _login(api, "alice")
    assert len(body["refresh_token"]) >= 40
    assert 0 < body["refresh_expires_in"] <= 8 * 3600  # Keycloak's ssoSessionIdleTimeout
    assert body["refresh_expires_in"] <= body["session_expires_in"] <= config.REFRESH_SESSION_MAX_HOURS * 3600
    claims = keycloak.verify_access_token(body["access_token"])
    assert claims.sid is not None and claims.exp - claims.iat == 300  # short-lived: 5 minutes
    assert api.get("/auth/me", headers=bearer(body["access_token"])).json()["session_id"] == claims.sid


def test_refresh_rotates_both_tokens_and_keeps_the_sign_in(api):
    first = _login(api, "alice")
    r = _refresh(api, first["refresh_token"])
    assert r.status_code == 200, r.text
    second = r.json()
    assert second["refresh_token"] != first["refresh_token"] and second["access_token"] != first["access_token"]
    old, new = keycloak.verify_access_token(first["access_token"]), keycloak.verify_access_token(second["access_token"])
    assert new.sid == old.sid and new.jti != old.jti
    assert (second["user"], second["tenant"], second["role"]) == ("alice", "foodcart", "developer")
    assert api.get("/auth/me", headers=bearer(second["access_token"])).status_code == 200
    # The next refresh works with the new token
    assert _refresh(api, second["refresh_token"]).status_code == 200


def test_reused_refresh_token_revokes_the_whole_sign_in(api):
    # A thief copies the refresh token. Whoever uses it second (thief or user) shows the copy exists:
    # every token of that sign-in stops working, the newest pair included.
    start = _last_audit_id()
    first = _login(api, "tom")
    stolen = first["refresh_token"]
    rotated = _refresh(api, stolen).json()            # the real user refreshes
    again = _refresh(api, stolen)                     # the thief replays the copy
    assert again.status_code == 401 and again.json()["detail"] == "Sign in again"
    assert _refresh(api, rotated["refresh_token"]).status_code == 401   # the user's new refresh token: revoked
    me = api.get("/auth/me", headers=bearer(rotated["access_token"]))   # and the access token with it
    assert me.status_code == 401 and "sign-in has ended" in me.json()["detail"]
    sid = _sid(first["access_token"])
    assert _session(sid)[1] == "reuse"
    # Keycloak's session ended too: the newest refresh token is refused there, even when sent past the API.
    assert _keycloak_refresh(rotated["refresh_token"]).status_code == 400
    assert "auth.refresh_reuse" in _audit_events("tom", start)
    # Other sign-ins of the same person are not touched
    other = _login(api, "tom")
    assert api.get("/auth/me", headers=bearer(other["access_token"])).status_code == 200


def test_two_refreshes_at_once_count_as_reuse(api):
    # The row lock makes the second request wait and then see the token as used: one wins, the family dies.
    body = _login(api, "ben")
    results = []

    def go():
        results.append(_refresh(api, body["refresh_token"]).status_code)

    threads = [threading.Thread(target=go) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == [200, 401]
    assert _session(_sid(body["access_token"]))[1] == "reuse"


@pytest.mark.parametrize("bad", ["zrt_" + "A" * 43, "not-a-refresh-token-at-all", "x" * 200,
                                 "eyJhbGciOiJIUzUxMiJ9.eyJ0eXAiOiJSZWZyZXNoIn0.c2lnbmF0dXJl"])
def test_unknown_refresh_tokens_get_the_same_answer(api, bad):
    r = _refresh(api, bad)
    assert r.status_code == 401 and r.json()["detail"] == "Sign in again"


def test_refresh_body_is_strict(api):
    body = _login(api, "alice")
    assert api.post("/auth/refresh", json={"refresh_token": body["refresh_token"], "role": "admin"}).status_code == 422
    assert api.post("/auth/refresh", json={"refresh_token": "short"}).status_code == 422
    assert api.post("/auth/refresh", json={"refresh_token": "x" * 5000}).status_code == 422
    # An access token is not a refresh token: the API never handed it out as one, so Keycloak is not even asked
    assert _refresh(api, body["access_token"]).status_code == 401


def test_refresh_does_not_need_a_valid_access_token(api):
    # The page refreshes after the access token ended; the route is public, the refresh token is the credential.
    body = _login(api, "alice")
    assert api.post("/auth/refresh", json={"refresh_token": body["refresh_token"]}).status_code == 200


def test_only_the_hash_is_stored(api):
    body = _login(api, "alice")
    with psycopg.connect(config.DATABASE_URL) as conn:
        rows = conn.execute("SELECT token_hash FROM refresh_tokens WHERE username = 'alice'").fetchall()
        dump = conn.execute("SELECT string_agg(t::text, ' ') FROM refresh_tokens t").fetchone()[0]
    assert all(len(h) == 64 for (h,) in rows)
    assert body["refresh_token"] not in dump and body["refresh_token"].split(".")[1] not in dump


def test_expired_refresh_token_is_refused(api):
    body = _login(api, "alice")
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("UPDATE refresh_tokens SET expires_at = now() - interval '1 second' WHERE token_hash = %s",
                     (refresh._hash(body["refresh_token"]),))
    assert _refresh(api, body["refresh_token"]).status_code == 401


def test_session_past_its_absolute_end_is_refused(api):
    body = _login(api, "alice")
    sid = _sid(body["access_token"])
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("UPDATE refresh_sessions SET expires_at = now() - interval '1 second' WHERE id = %s", (sid,))
    assert _refresh(api, body["refresh_token"]).status_code == 401


def test_sign_out_ends_refresh_and_access_tokens(api):
    start = _last_audit_id()
    body = _login(api, "hana")
    assert api.post("/auth/logout", json={"refresh_token": body["refresh_token"]}).status_code == 204
    assert _refresh(api, body["refresh_token"]).status_code == 401
    assert api.get("/auth/me", headers=bearer(body["access_token"])).status_code == 401
    assert _session(_sid(body["access_token"]))[1] == "sign_out"
    assert "auth.sign_out" in _audit_events("hana", start)
    assert _keycloak_refresh(body["refresh_token"]).status_code == 400  # Keycloak's session ended too
    # Unknown tokens get the same 204: the endpoint reveals nothing
    assert api.post("/auth/logout", json={"refresh_token": "zrt_" + "B" * 43}).status_code == 204


def test_changed_role_ends_the_sign_in(api):
    body = _login(api, "nina")
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("UPDATE app_users SET role = 'customer' WHERE username = 'nina'")
    try:
        assert _refresh(api, body["refresh_token"]).status_code == 401
    finally:
        with psycopg.connect(config.DATABASE_URL) as conn:
            conn.execute("UPDATE app_users SET role = 'hr' WHERE username = 'nina'")
    assert _session(_sid(body["access_token"]))[1] == "account_changed"
    assert _refresh(api, body["refresh_token"]).status_code == 401  # the role is back, the sign-in stays ended


def test_disabled_account_cannot_refresh(api):
    body = _login(api, "sofia")
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("UPDATE app_users SET disabled = true WHERE username = 'sofia'")
    try:
        assert _refresh(api, body["refresh_token"]).status_code == 401
    finally:
        with psycopg.connect(config.DATABASE_URL) as conn:
            conn.execute("UPDATE app_users SET disabled = false WHERE username = 'sofia'")


def test_kill_switch_revokes_refresh_tokens_issued_before_it(api, token):
    # A user kill switch revokes every token issued to them up to that second: refresh tokens too, so the page
    # cannot quietly get a new access token. Signing in again with the password still works, as before.
    omar = security_context("omar", "quickcart", "admin")
    body = _login(api, "liam")
    kill = api.post("/kill", headers=bearer(token("omar")),
                    json={"scope": "user", "user": "liam", "reason": "suspected token theft"})
    assert kill.status_code == 201, kill.text
    try:
        assert _refresh(api, body["refresh_token"]).status_code == 401
        assert _session(_sid(body["access_token"]))[1] == "kill_switch"
    finally:
        for k in killswitch.listing(omar):
            if k["active"]:
                killswitch.lift(omar, k["id"])
        time.sleep(1.1)
    fresh = _login(api, "liam")
    assert _refresh(api, fresh["refresh_token"]).status_code == 200


def test_runtime_role_sees_only_its_own_sessions_and_cannot_delete():
    alice = security_context("alice", "foodcart", "developer")
    with db.scoped_connection(alice) as conn:
        others = conn.execute("SELECT count(*) FROM refresh_sessions WHERE username <> 'alice'").fetchone()[0]
        tokens_of_others = conn.execute("SELECT count(*) FROM refresh_tokens WHERE username <> 'alice'").fetchone()[0]
    assert others == 0 and tokens_of_others == 0
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with db.scoped_connection(alice) as conn:
            conn.execute("DELETE FROM refresh_sessions")
    with pytest.raises(psycopg.Error):  # nor un-revoke someone else's row, nor plant one for another user
        with db.scoped_connection(alice) as conn:
            conn.execute("INSERT INTO refresh_sessions (id, tenant, username, role, expires_at) "
                         "VALUES (%s, 'foodcart', 'tom', 'manager', now() + interval '1 hour')", (uuid.uuid4().hex,))


# ---------------------------------------------------------------- Keycloak's side

def test_keycloak_ending_the_session_ends_the_sign_in(api):
    """An admin signs someone out in Keycloak's console: the next refresh is refused there, and the API revokes the
    family, so the access tokens of that sign-in stop working too."""
    body = _login(api, "raj")
    keycloak_login.Admin().end_sessions("raj")
    assert _refresh(api, body["refresh_token"]).status_code == 401
    assert _session(_sid(body["access_token"]))[1] == "idp_refused"
    assert api.get("/auth/me", headers=bearer(body["access_token"])).status_code == 401


def test_disabled_at_keycloak_cannot_refresh(api):
    body = _login(api, "murray")
    admin = keycloak_login.Admin()
    admin.set_enabled("murray", False)
    try:
        assert _refresh(api, body["refresh_token"]).status_code == 401
        assert _session(_sid(body["access_token"]))[1] == "idp_refused"
    finally:
        admin.set_enabled("murray", True)


def test_keycloak_down_spends_nothing(api, monkeypatch):
    """Keycloak unreachable during a refresh: 503, and the refresh token is still unused afterwards."""
    body = _login(api, "alice")
    real = keycloak.refresh

    def down(token):
        raise keycloak.IdpUnavailable("down")
    monkeypatch.setattr(keycloak, "refresh", down)
    assert _refresh(api, body["refresh_token"]).status_code == 503
    monkeypatch.setattr(keycloak, "refresh", real)
    assert _refresh(api, body["refresh_token"]).status_code == 200


def test_tokens_got_from_keycloak_past_the_api_are_refused(api):
    """A token straight from Keycloak (code exchanged by someone holding the client secret, not by POST /auth/token)
    belongs to no sign-in the API opened: refused, so the API's checks cannot be skipped."""
    verifier, challenge = keycloak.new_pkce()
    back = keycloak_login.authorization_code("alice", DEMO_PASSWORDS["alice"], challenge=challenge)
    direct = httpx.post(f"{keycloak.realm_url()}/protocol/openid-connect/token", timeout=15,
                        auth=(config.KEYCLOAK_CLIENT_ID, config.KEYCLOAK_CLIENT_SECRET),
                        data={"grant_type": "authorization_code", "code": back["code"], "code_verifier": verifier,
                              "redirect_uri": config.KEYCLOAK_REDIRECT_URI}).json()
    me = api.get("/auth/me", headers=bearer(direct["access_token"]))
    assert me.status_code == 401 and "sign-in has ended" in me.json()["detail"]
    assert _refresh(api, direct["refresh_token"]).status_code == 401  # not one the API handed out
