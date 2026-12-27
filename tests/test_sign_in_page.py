"""The chat page's sign-in (ADR 0017), end to end: the page's "Sign in with Keycloak" link, Keycloak's
real sign-in page, the redirect back with code, state and iss, and POST /auth/token on the in-process API.
Links that somebody else prepared: tests/attacks/test_sign_in_links.py.
"""
import time
from urllib.parse import parse_qs, urlparse

import pytest

from services import config
from tests.helpers import DEMO_PASSWORDS
from tests.sign_in_page import Browser, answer_in_process, sign_in_link, through_keycloak


@pytest.fixture
def browser(api, kc, monkeypatch):
    answer_in_process(api, monkeypatch)
    return Browser(monkeypatch)


@pytest.fixture
def page(browser):
    return browser.open()


def test_the_link_goes_to_keycloak_with_pkce_and_state(page):
    link = sign_in_link(page)
    assert link.startswith(f"{config.KEYCLOAK_ISSUER}/protocol/openid-connect/auth?")
    query = {k: v[0] for k, v in parse_qs(urlparse(link).query).items()}
    assert query["client_id"] == config.KEYCLOAK_CLIENT_ID and query["response_type"] == "code"
    assert query["code_challenge_method"] == "S256" and len(query["code_challenge"]) == 43
    assert query["redirect_uri"] == config.KEYCLOAK_REDIRECT_URI and len(query["state"]) >= 32
    assert "password" not in " ".join(w.label for w in page.text_input)  # no password field on this page
    assert sign_in_link(page.run()) == link  # one sign-in per browser session, not one per rerun


def test_signing_in_through_keycloak_lands_on_the_chat(page, browser, kc):
    back = through_keycloak(kc, sign_in_link(page))
    back = browser.open(**{key: back[key] for key in ("code", "state", "iss", "session_state")})
    assert not back.error
    auth = back.session_state.auth
    assert (auth["user"], auth["tenant"], auth["role"]) == ("alice", "foodcart", "developer")
    assert auth["claims"]["iss"] == config.KEYCLOAK_ISSUER and auth["expires_at"] > time.time()
    assert "send_email" in auth["tools"]
    assert "code" not in back.query_params  # the code leaves the address bar


def test_two_tabs_of_one_browser_can_both_sign_in(browser, kc):
    tabs = [browser.open(), browser.open()]
    for tab, user in zip(tabs, ("alice", "ben"), strict=True):
        back = through_keycloak(kc, sign_in_link(tab), user)
        assert browser.open(code=back["code"], state=back["state"], iss=back["iss"]).session_state.auth["user"] == user


def test_a_code_is_refused_without_the_state_this_page_made(browser, kc):
    from services.auth import keycloak
    _, challenge = keycloak.new_pkce()
    back = kc.authorization_code("alice", DEMO_PASSWORDS["alice"], challenge=challenge, state="made-elsewhere")
    page = browser.open(code=back["code"], state=back["state"])
    assert "auth" not in page.session_state
    assert "not started here" in page.error[0].value


def test_a_code_from_another_issuer_is_refused(page, browser, kc):
    back = through_keycloak(kc, sign_in_link(page))
    page = browser.open(code=back["code"], state=back["state"], iss="https://live.test/realms/zta")
    assert "auth" not in page.session_state
    assert "does not trust" in page.error[0].value


def test_keycloak_errors_are_shown(page, browser):
    state = parse_qs(urlparse(sign_in_link(page)).query)["state"][0]
    page = browser.open(error="access_denied", error_description="The user said no", state=state)
    assert "auth" not in page.session_state and "The user said no" in page.error[0].value


def test_a_browser_without_cookies_is_told_so_and_gets_no_link(browser, monkeypatch):
    page = Browser(monkeypatch, takes_cookies=False).open()
    assert "cookies" in page.error[0].value
    assert not [m for m in page.markdown if 'class="zta-signin"' in m.value]
