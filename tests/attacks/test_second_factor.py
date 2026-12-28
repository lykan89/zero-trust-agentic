"""Keycloak for production (ADR 0044, B-194 to B-198): on AWS a stolen password alone opens nothing.

These tests run against the real Keycloak of docker compose, in a realm of their own that is built the way
infra/session/app.tf builds the one on AWS: the repository's realm file, the two settings Terraform changes (read from
that file) and long random passwords. The demo realm on this PC keeps its short passwords and asks for nothing more.
"""
import html
import json
import re
import secrets as pysecrets
import time
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
import pytest
from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.twofactor.totp import TOTP

from services import config
from tests.attacks.test_encrypted_connections import _blocks, _terraform
from tests.attacks.test_security_review import ROOT, _pods, _rendered_chart

REALM_FILE = json.loads((ROOT / "keycloak/realm-zta.json").read_text(encoding="utf-8"))
REALM = "zta-second-factor-test"
PASSWORD = pysecrets.token_urlsafe(18)
CHAT = "http://localhost:8501/"


def on_aws(setting: str) -> str:
    """What infra/session/app.tf writes over the realm file."""
    found = re.search(rf'^    {setting}\s*= "([^"]+)"', _terraform("app.tf"), flags=re.MULTILINE)
    assert found, f"infra/session/app.tf no longer sets {setting}"
    return found.group(1)


# ------------------------------------------------------------------ a person with a browser and a phone

class Phone:
    """The authenticator app: holds the secret from the set-up page and shows six digits that change every 30 s."""

    def __init__(self, secret: str):
        self.app, self.last = TOTP(secret.encode(), 6, SHA1(), 30), ""

    def code(self, later: int = 0) -> str:
        self.last = self.app.generate(time.time() + later).decode()
        return self.last


class Browser:
    """Keeps cookies by hand (Keycloak marks them Secure, httpx then doesn't send them over http) and follows Keycloak's
    own redirects. `text` is the page it stopped at, `back` the query of the redirect to the chat page."""

    def __init__(self):
        self.cookies: dict[str, str] = {}
        self.text, self.back, self.status = "", None, 0

    def go(self, method: str, url: str, **form) -> "Browser":
        cookie = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        r = httpx.request(method, url, headers={"Cookie": cookie}, data=form or None, timeout=20)
        for name, value in (c.split(";")[0].split("=", 1) for c in r.headers.get_list("set-cookie")):
            self.cookies[name] = value
        self.text, self.status = r.text, r.status_code
        if (to := r.headers.get("location", "")).startswith(CHAT):
            self.back = {k: v[0] for k, v in parse_qs(urlparse(to).query).items()}
        elif to:
            return self.go("GET", to.replace(config.KEYCLOAK_PUBLIC_URL, config.KEYCLOAK_URL, 1))
        return self

    def open(self, **more: str) -> "Browser":
        self.back = None
        query = {"client_id": "zta-web", "response_type": "code", "scope": "openid", "redirect_uri": CHAT, "state": "s",
                 "code_challenge": "A" * 43, "code_challenge_method": "S256", **more}
        return self.go("GET", f"{config.KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/auth?{urlencode(query)}")

    def send(self, **form: str) -> "Browser":
        """Fills in the page's form."""
        action = html.unescape(re.search(r'<form[^>]+action="([^"]+)"', self.text).group(1))
        return self.go("POST", action.replace(config.KEYCLOAK_PUBLIC_URL, config.KEYCLOAK_URL, 1), **form)

    def password(self, user: str, password: str = PASSWORD) -> "Browser":
        return self.open().send(username=user, password=password)

    @property
    def form(self) -> str:
        found = re.search(r'<form[^>]+id="([^"]+)"', self.text)
        return found.group(1) if found else ""


SET_UP, ASKS_FOR_CODE, SIGN_IN = "kc-totp-settings-form", "kc-otp-login-form", "kc-form-login"


def set_up_phone(user: str) -> Phone:
    browser = Browser().password(user)
    assert browser.form == SET_UP
    secret = re.search(r'name="totpSecret" value="([^"]+)"', browser.text).group(1)
    phone = Phone(secret)
    browser.send(totp=phone.code(), totpSecret=secret, userLabel="phone")
    assert "code" in browser.back
    return phone


@pytest.fixture(scope="module")
def realm(kc):
    """The cloud's realm. Yields the admin client's calls into it."""
    def call(method: str, path: str = f"/{REALM}", **more) -> httpx.Response:   # an admin's token lasts one minute
        return httpx.request(method, f"{config.KEYCLOAK_URL}/admin/realms{path}", headers=kc.Admin().headers,
                             timeout=60, **more)

    changed = {k: on_aws(k) for k in ("browserFlow", "passwordPolicy")}
    users = [{**u, "credentials": [{"type": "password", "value": PASSWORD, "temporary": False}]}
             for u in REALM_FILE["users"]]
    call("DELETE")
    r = call("POST", "", json={**REALM_FILE, "realm": REALM, "users": users, **changed})
    assert r.status_code == 201, r.text
    yield call
    call("DELETE")


# ------------------------------------------------------------------ the second factor

def test_a_password_alone_opens_nothing(realm):
    for _ in range(2):                                       # going away and coming back doesn't skip the page
        browser = Browser().password("liam")
        assert (browser.back, browser.form) == (None, SET_UP)
        assert browser.open().back is None                   # nor does the cookie of the half-finished sign-in
    set_up_phone("liam")
    thief = Browser().password("liam")
    assert (thief.back, thief.form) == (None, ASKS_FOR_CODE)
    assert "totpSecret" not in thief.text                    # once a phone is set up, nobody can add one here


def test_a_code_opens_the_app_once(realm):
    phone = set_up_phone("alice")
    again = Browser().password("alice").send(otp=phone.last)   # set_up_phone used it a moment ago
    assert (again.back, again.form) == (None, ASKS_FOR_CODE) and "Invalid authenticator code" in again.text
    assert "code" in again.send(otp=phone.code(later=30)).back
    assert Browser().password("alice").send(otp=phone.last).back is None
    assert "code" in again.open().back                       # signed in: no question until the session ends
    again.open(prompt="login")                               # the approval page asks this way: from the start
    assert (again.back, again.form) == (None, SIGN_IN)
    assert again.send(password=PASSWORD).form == ASKS_FOR_CODE


def test_guessing_codes_locks_the_account(realm):
    phone = set_up_phone("ben")
    thief = Browser().password("ben")
    for _ in range(REALM_FILE["failureFactor"]):
        if thief.form == ASKS_FOR_CODE:
            thief.send(otp="000000")
    assert thief.back is None
    assert Browser().password("ben").send(otp=phone.code(later=30)).back is None


def test_the_steps_of_the_sign_in_leave_no_way_around_the_code():
    """An ALTERNATIVE or CONDITIONAL step beside the code would be one. The cookie comes from a finished sign-in."""
    flows = {f["alias"]: f for f in REALM_FILE.get("authenticationFlows", [])}
    steps = flows[on_aws("browserFlow")]["authenticationExecutions"]
    assert [(s.get("authenticator"), s["requirement"]) for s in steps] == [
        ("auth-cookie", "ALTERNATIVE"), (None, "ALTERNATIVE")]
    both = flows[steps[1]["flowAlias"]]["authenticationExecutions"]
    assert [(s["authenticator"], s["requirement"]) for s in both] == [
        ("auth-username-password-form", "REQUIRED"), ("auth-otp-form", "REQUIRED")]
    # This PC: scripts sign in with the published demo passwords (tests, red team), so the password is enough here.
    assert REALM_FILE["browserFlow"] == "browser" and "browser" not in flows


# ------------------------------------------------------------------ other doors into the same realm

@pytest.mark.parametrize("path, form", [
    ("protocol/openid-connect/token", {"grant_type": "password", "client_id": "admin-cli"}),
    ("protocol/openid-connect/token", {"grant_type": "password", "client_id": "zta-web",
                                       "client_secret": config.KEYCLOAK_CLIENT_SECRET}),
    ("protocol/openid-connect/auth/device", {"client_id": "zta-web", "client_secret": config.KEYCLOAK_CLIENT_SECRET}),
    ("protocol/openid-connect/ext/ciba/auth", {"client_id": "zta-web", "client_secret": config.KEYCLOAK_CLIENT_SECRET,
                                               "login_hint": "dana", "scope": "openid"})])
def test_no_other_door_takes_a_password(realm, path, form):
    r = httpx.post(f"{config.KEYCLOAK_URL}/realms/{REALM}/{path}", timeout=20,
                   data={"username": "dana", "password": PASSWORD, "scope": "openid", **form})
    assert 400 <= r.status_code < 500 and "error" in r.json() and "token\"" not in r.text, r.text


def test_a_forgotten_password_page_or_a_new_account_is_no_door(realm):
    for page in ("reset-credentials", "registration"):
        browser = Browser().open()
        login = html.unescape(re.search(r'<form[^>]+action="([^"]+)"', browser.text).group(1))
        browser.go("GET", re.sub(r"/login-actions/\w+", f"/login-actions/{page}", login))
        assert browser.back is None and "not allowed" in browser.text, page


def test_nobody_registers_an_app_without_signing_in(realm):
    """B-195: Keycloak said no only because it crashed over an empty setting of ours."""
    evil = {"client_name": "evil", "redirect_uris": ["https://evil.example/"]}
    r = httpx.post(f"{config.KEYCLOAK_URL}/realms/{REALM}/clients-registrations/openid-connect", json=evil,
                   timeout=20)
    assert r.status_code == 403, r.text
    # The administrator can, and it still takes no passwords.
    made = realm("POST", f"/{REALM}/clients",
                 json={"clientId": "new", "secret": "s", "directAccessGrantsEnabled": True})
    assert made.status_code == 201, made.text
    r = httpx.post(f"{config.KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/token", timeout=20,
                   data={"grant_type": "password", "client_id": "new", "client_secret": "s", "username": "dana",
                         "password": PASSWORD})
    assert r.status_code == 400, r.text


# ------------------------------------------------------------------ passwords people choose themselves

def test_a_weak_password_is_refused_when_somebody_changes_theirs(realm):
    phone = set_up_phone("tom")
    page = Browser().password("tom").send(otp=phone.code(later=30)).open(kc_action="UPDATE_PASSWORD")
    assert page.form == "kc-passwd-update-form"
    for weak in (pysecrets.token_hex(4), pysecrets.token_hex(7), "tom@foodcart.test"):   # 8 and 14 letters
        page.send(**{"password-new": weak, "password-confirm": weak})
        assert page.back is None and "Invalid password" in page.text, weak
    good = pysecrets.token_urlsafe(18)
    assert "code" in page.send(**{"password-new": good, "password-confirm": good}).back


# ------------------------------------------------------------------ what the internet reaches, and what is written down

def test_the_load_balancer_passes_on_only_the_sign_in_pages():
    """B-196. Everything else under /auth is refused: the admin console, the master realm and the token endpoint."""
    rules = {}
    for block in _blocks(_terraform("alb.tf"), 'resource "aws_lb_listener_rule"'):
        kind = re.search(r'type\s*= "([\w-]+)"', block).group(1)
        rules[int(re.search(r"priority\s*= (\d+)", block).group(1))] = (
            kind, re.findall(r'"(/[^"]*)"', re.search(r"values = \[(.*?)\]", block, flags=re.DOTALL).group(1)))
    assert rules == {
        10: ("forward", ["/auth/realms/zta/protocol/openid-connect/auth", "/auth/realms/zta/login-actions/*",
                         "/auth/resources/*"]),
        20: ("fixed-response", ["/auth", "/auth/*"])}


def test_a_new_phone_and_a_sign_in_are_written_down():
    """Keycloak logs failures only, unless told otherwise. A phone that somebody else added would leave no trace."""
    [keycloak] = _pods(_rendered_chart())["keycloak"]["containers"]
    env = {e["name"]: e.get("value") for e in keycloak["env"]}
    assert env["KC_SPI_EVENTS_LISTENER__JBOSS_LOGGING__SUCCESS_LEVEL"] == "info"
    assert {"LOGIN", "UPDATE_CREDENTIAL", "REMOVE_CREDENTIAL"} <= set(REALM_FILE["enabledEventTypes"])
