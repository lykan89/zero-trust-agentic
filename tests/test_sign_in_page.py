"""The chat page's sign-in (ADR 0017), end to end: the page's "Sign in with Keycloak" link, Keycloak's
real sign-in page, the redirect back with code, state and iss, and POST /auth/token on the in-process API.

The page runs in streamlit.testing; its calls to the API go to the FastAPI TestClient instead of the network.
"""
import time
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from services import config
from tests.helpers import DEMO_PASSWORDS


def _login_page():
    """Runs as its own Streamlit script: the sign-in page of services/ui/app.py."""
    from services.ui import app
    app.login_page()


@pytest.fixture
def page(api, kc, monkeypatch):
    """The sign-in page, with the API answered in-process (the API's own calls to Keycloak go out as usual)."""
    real_post, real_get = httpx.post, httpx.get

    def post(url, **kwargs):
        if not str(url).startswith(config.API_URL):
            return real_post(url, **kwargs)
        kwargs.pop("timeout", None)
        return api.post(url.removeprefix(config.API_URL), **kwargs)

    def get(url, **kwargs):
        if not str(url).startswith(config.API_URL):
            return real_get(url, **kwargs)
        kwargs.pop("timeout", None)
        return api.get(url.removeprefix(config.API_URL), **kwargs)

    monkeypatch.setattr(httpx, "post", post)
    monkeypatch.setattr(httpx, "get", get)
    at = AppTest.from_function(_login_page, default_timeout=30)
    at.run()
    assert not at.exception
    return at


def _sign_in_link(at) -> str:
    html = next(m.value for m in at.markdown if 'class="zta-signin"' in m.value)
    return html.split('href="')[1].split('"')[0].replace("&amp;", "&")


def _keycloak_redirect(kc, link, user="alice", password=None):
    query = {k: v[0] for k, v in parse_qs(urlparse(link).query).items()}
    return kc.authorization_code(user, password or DEMO_PASSWORDS[user], challenge=query["code_challenge"],
                                 state=query["state"])


def test_the_link_goes_to_keycloak_with_pkce_and_state(page):
    link = _sign_in_link(page)
    assert link.startswith(f"{config.KEYCLOAK_ISSUER}/protocol/openid-connect/auth?")
    query = {k: v[0] for k, v in parse_qs(urlparse(link).query).items()}
    assert query["client_id"] == config.KEYCLOAK_CLIENT_ID and query["response_type"] == "code"
    assert query["code_challenge_method"] == "S256" and len(query["code_challenge"]) == 43
    assert query["redirect_uri"] == config.KEYCLOAK_REDIRECT_URI and len(query["state"]) >= 32
    assert "password" not in " ".join(w.label for w in page.text_input)  # no password field on this page
    assert _sign_in_link(page.run()) == link  # one sign-in per browser session, not one per rerun


def test_signing_in_through_keycloak_lands_on_the_chat(page, kc):
    back = _keycloak_redirect(kc, _sign_in_link(page))
    for key in ("code", "state", "iss", "session_state"):
        page.query_params[key] = back[key]
    page.run()
    assert not page.exception and not page.error
    auth = page.session_state.auth
    assert (auth["user"], auth["tenant"], auth["role"]) == ("alice", "foodcart", "developer")
    assert auth["claims"]["iss"] == config.KEYCLOAK_ISSUER and auth["expires_at"] > time.time()
    assert "send_email" in auth["tools"]
    assert "code" not in page.query_params  # the code leaves the address bar


def test_a_code_is_refused_without_the_state_this_page_made(page, kc):
    from services.auth import keycloak
    _, challenge = keycloak.new_pkce()
    back = kc.authorization_code("alice", DEMO_PASSWORDS["alice"], challenge=challenge, state="made-elsewhere")
    page.query_params["code"], page.query_params["state"] = back["code"], back["state"]
    page.run()
    assert "auth" not in page.session_state
    assert "not started here" in page.error[0].value


def test_a_code_from_another_issuer_is_refused(page, kc):
    back = _keycloak_redirect(kc, _sign_in_link(page))
    page.query_params.update(code=back["code"], state=back["state"], iss="https://live.test/realms/zta")
    page.run()
    assert "auth" not in page.session_state
    assert "does not trust" in page.error[0].value


def test_keycloak_errors_are_shown(page):
    page.query_params.update(error="access_denied", error_description="The user said no")
    page.run()
    assert "auth" not in page.session_state and "The user said no" in page.error[0].value
