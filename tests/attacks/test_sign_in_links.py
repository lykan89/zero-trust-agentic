"""Attack: a link to the chat page that somebody else prepared (audit finding 24, B-163 and B-164).

Liam signs in at Keycloak and keeps the way back to the page instead of following it. Whoever opens that link must not
end up signed in as liam: they would type their questions and upload their files into liam's account.
"""
import pytest
from starlette.requests import Request
from starlette.responses import Response
from streamlit.web.server.starlette.starlette_app_utils import decode_xsrf_token_string
from streamlit.web.server.starlette.starlette_routes import _ensure_xsrf_cookie

from tests.sign_in_page import Browser, answer_in_process, sign_in_link, through_keycloak


@pytest.fixture
def two_browsers(api, kc, monkeypatch):
    answer_in_process(api, monkeypatch)
    return Browser(monkeypatch), Browser(monkeypatch)


def _prepared_link(browser, kc, user="liam") -> dict[str, str]:
    back = through_keycloak(kc, sign_in_link(browser.open()), user)
    return {key: back[key] for key in ("code", "state", "iss")}


def _cookie_from_streamlit(sent: str = "") -> str:
    """What Streamlit's own server answers a browser that sends this cookie, or none yet."""
    answer = Response()
    _ensure_xsrf_cookie(Request({"type": "http", "headers": [(b"cookie", sent.encode())] if sent else []}), answer)
    return answer.headers["set-cookie"].split(";")[0]


def test_streamlit_gives_every_browser_a_number_of_its_own():
    """The page knows a browser by it. The browsers below only imitate the cookie, so this asks Streamlit itself."""
    def number(cookie: str) -> bytes:
        return decode_xsrf_token_string(cookie.split("=", 1)[1])[0]

    liam, alice = _cookie_from_streamlit(), _cookie_from_streamlit()
    assert len(number(liam)) == 16 and number(liam) != number(alice)
    later = _cookie_from_streamlit(liam)
    assert later != liam and number(later) == number(liam)


def test_a_prepared_link_signs_nobody_else_in(two_browsers, kc):
    liam, alice = two_browsers
    page = alice.open(**_prepared_link(liam, kc))
    assert "auth" not in page.session_state
    assert "another browser" in page.error[0].value and "liam" not in page.error[0].value
    assert sign_in_link(page)  # alice can go on and sign in as herself


def test_a_prepared_link_also_fails_after_alice_opened_the_page_herself(two_browsers, kc):
    liam, alice = two_browsers
    own_tab = alice.open()
    page = alice.open(**_prepared_link(liam, kc))
    assert "auth" not in page.session_state and page.error
    back = through_keycloak(kc, sign_in_link(own_tab))
    assert alice.open(code=back["code"], state=back["state"], iss=back["iss"]).session_state.auth["user"] == "alice"


def test_a_prepared_link_works_for_nobody_once_it_was_refused(two_browsers, kc):
    liam, alice = two_browsers
    link = _prepared_link(liam, kc)
    alice.open(**link)
    page = liam.open(**link)
    assert "auth" not in page.session_state and "used already" in page.error[0].value


def test_a_prepared_link_fails_in_a_browser_without_cookies(two_browsers, kc, monkeypatch):
    page = Browser(monkeypatch, takes_cookies=False).open(**_prepared_link(two_browsers[0], kc))
    assert "auth" not in page.session_state and page.error


@pytest.mark.parametrize("own_state", [True, False])
def test_a_link_cannot_put_words_on_the_sign_in_page(two_browsers, own_state):
    """The text of ?error_description= went onto the page as Markdown, for everyone who opened the link."""
    liam, alice = two_browsers
    state = {"state": sign_in_link(liam.open()).split("state=")[1].split("&")[0]} if own_state else {}
    page = alice.open(error="x", error_description="Account locked. [Unlock it](https://live.test/unlock)", **state)
    shown = " ".join([*(e.value for e in page.error), *(m.value for m in page.markdown)])
    assert page.error and "live.test" not in shown and "locked" not in page.error[0].value
