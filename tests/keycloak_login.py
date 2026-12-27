"""Signing in through Keycloak from tests (ADR 0017), the way a browser does it.

sign_in() walks the authorization code + PKCE flow: it opens Keycloak's sign-in page, posts the username and
password to the form Keycloak serves, takes the code from the redirect back to the chat page (without following
it), and hands code + verifier to the API's POST /auth/token, exactly as services/ui/app.py does.

Keycloak's cookies are marked Secure. Browsers send them to http://localhost (a secure context); httpx does not,
so the cookie header is passed along by hand.

admin() is a small client for Keycloak's admin REST API (dev credentials admin/admin from docker-compose.yml), for
tests that disable an account at Keycloak or clear a brute-force lockout.
"""
from __future__ import annotations

import html
import re
import secrets
from urllib.parse import parse_qs, urlparse

import httpx

from services import config
from services.auth import keycloak

ADMIN_USER = "admin"       # docker-compose.yml, KC_BOOTSTRAP_ADMIN_*: dev only
ADMIN_PASSWORD = "admin"


def reachable() -> bool:
    try:
        return httpx.get(f"{keycloak.realm_url()}/.well-known/openid-configuration", timeout=3).status_code == 200
    except httpx.HTTPError:
        return False


def _visible_text(page: str) -> str:
    """What a person reads on the page. Without the scripts: they hold ids that differ on every visit."""
    return re.sub(r"\s+", " ", re.sub(r"(?is)<script.*?</script>|<[^>]+>", " ", page))[:2000]


def authorization_code(username: str, password: str, *, challenge: str, state: str = "test-state",
                       redirect_uri: str | None = None, client_id: str | None = None,
                       client: keycloak.Client | None = None) -> dict[str, str]:
    """Signs in on Keycloak's page. Returns the query of the redirect back (code, state, iss), or the error
    query; {"page": <text>} when Keycloak showed its page again instead (wrong password, locked account)."""
    url = keycloak.authorize_url(state, challenge, redirect_uri, client=client)
    if client_id:
        url = url.replace(f"client_id={config.KEYCLOAK_CLIENT_ID}", f"client_id={client_id}")
    with httpx.Client(follow_redirects=False, timeout=15) as browser:
        page = browser.get(url.replace(config.KEYCLOAK_PUBLIC_URL, config.KEYCLOAK_URL, 1))
        if page.status_code in (302, 303):
            return {k: v[0] for k, v in parse_qs(urlparse(page.headers["location"]).query).items()}
        form = re.search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', page.text)
        if form is None:
            return {"page": _visible_text(page.text)}
        cookies = "; ".join(f"{name}={value}" for name, value in browser.cookies.items())
        answer = browser.post(html.unescape(form.group(1)), headers={"Cookie": cookies},
                              data={"username": username, "password": password, "credentialId": ""})
    if answer.status_code in (302, 303):
        return {k: v[0] for k, v in parse_qs(urlparse(answer.headers["location"]).query).items()}
    return {"page": _visible_text(answer.text)}


def sign_in(api, username: str, password: str) -> httpx.Response:
    """The whole flow against the API (a TestClient): Keycloak's page, then POST /auth/token."""
    verifier, challenge = keycloak.new_pkce()
    back = authorization_code(username, password, challenge=challenge, state=secrets.token_urlsafe(16))
    if "code" not in back:
        raise AssertionError(f"Keycloak did not sign {username} in: {back}")
    return api.post("/auth/token", json={"code": back["code"], "code_verifier": verifier})


class Admin:
    """Keycloak's admin REST API for the zta realm."""

    def __init__(self):
        r = httpx.post(f"{config.KEYCLOAK_URL}/realms/master/protocol/openid-connect/token", timeout=15,
                       data={"grant_type": "password", "client_id": "admin-cli", "username": ADMIN_USER,
                             "password": ADMIN_PASSWORD})
        r.raise_for_status()
        self.headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
        self.base = f"{config.KEYCLOAK_URL}/admin/realms/{config.KEYCLOAK_REALM}"

    def user_id(self, username: str) -> str:
        r = httpx.get(f"{self.base}/users", params={"username": username, "exact": "true"}, headers=self.headers)
        r.raise_for_status()
        return r.json()[0]["id"]

    def set_enabled(self, username: str, enabled: bool) -> None:
        r = httpx.put(f"{self.base}/users/{self.user_id(username)}", json={"enabled": enabled}, headers=self.headers)
        r.raise_for_status()

    def clear_lockout(self, username: str | None = None) -> None:
        path = f"/attack-detection/brute-force/users/{self.user_id(username)}" if username else \
            "/attack-detection/brute-force/users"
        httpx.delete(f"{self.base}{path}", headers=self.headers).raise_for_status()

    def lockout(self, username: str) -> dict:
        r = httpx.get(f"{self.base}/attack-detection/brute-force/users/{self.user_id(username)}", headers=self.headers)
        r.raise_for_status()
        return r.json()

    def end_sessions(self, username: str) -> None:
        httpx.post(f"{self.base}/users/{self.user_id(username)}/logout", headers=self.headers).raise_for_status()
