"""The chat page's sign-in page in one or several browsers, for tests: streamlit.testing runs the page, its calls to
the API go to the FastAPI TestClient, and each Browser has the cookie that Streamlit's server gives a real one."""
import os
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import httpx
import streamlit.runtime.context
from streamlit.testing.v1 import AppTest
from streamlit.web.server.starlette.starlette_app_utils import generate_xsrf_token_string
from streamlit.web.server.starlette.starlette_server_config import XSRF_COOKIE_NAME

from services import config
from tests.helpers import DEMO_PASSWORDS


def _login_page():
    """Runs as its own Streamlit script: the sign-in page of services/ui/app.py."""
    from services.ui import app
    app.login_page()


def _inside(real, in_process):
    """`real` for every address but the API's; those go to `in_process`."""
    def call(url, **kwargs):
        if not str(url).startswith(config.API_URL):
            return real(url, **kwargs)
        kwargs.pop("timeout", None)
        return in_process(url.removeprefix(config.API_URL), **kwargs)
    return call


def answer_in_process(api, monkeypatch) -> None:
    """The page's calls to the API stay in this process; the API's own calls to Keycloak go out as usual."""
    monkeypatch.setattr(httpx, "post", _inside(httpx.post, api.post))
    monkeypatch.setattr(httpx, "get", _inside(httpx.get, api.get))


class Browser:
    """One browser. Its cookie keeps the same random number and looks different on every page load, as in Streamlit."""

    def __init__(self, monkeypatch, *, takes_cookies: bool = True):
        self._monkeypatch = monkeypatch
        self._number = os.urandom(16) if takes_cookies else None

    def open(self, **query: str) -> AppTest:
        """Opens the sign-in page in a new tab, with these values in the address."""
        cookies = {XSRF_COOKIE_NAME: generate_xsrf_token_string(self._number)} if self._number else {}
        at = AppTest.from_function(_login_page, default_timeout=30)
        at.query_params.update(query)
        run = at.run

        def run_in_this_browser(**kwargs):
            self._monkeypatch.setattr(streamlit.runtime.context, "_get_client_context",
                                      lambda: SimpleNamespace(cookies=cookies, headers=[]))
            return run(**kwargs)

        at.run = run_in_this_browser
        at.run()
        assert not at.exception
        return at


def sign_in_link(at) -> str:
    html = next(m.value for m in at.markdown if 'class="zta-signin"' in m.value)
    return html.split('href="')[1].split('"')[0].replace("&amp;", "&")


def through_keycloak(kc, link: str, user: str = "alice") -> dict[str, str]:
    """Signs `user` in on Keycloak's real page and returns what Keycloak puts in the address on the way back."""
    query = {k: v[0] for k, v in parse_qs(urlparse(link).query).items()}
    return kc.authorization_code(user, DEMO_PASSWORDS[user], challenge=query["code_challenge"], state=query["state"])
