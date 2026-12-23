"""The kill switch page (services/ui/app.py, docs/kill-switch.md): an admin stops a person and lifts the switch again,
against the real API, policy engine and database. A manager gets no "whole organisation" and no lift."""
import time

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from services import killswitch
from tests.helpers import bearer, security_context


def _kill_page():
    """Runs as its own Streamlit script: the kill switch page, signed in."""
    import streamlit as st
    from services.ui import app
    app.kill_page(st.session_state.auth)


@pytest.fixture
def page(api, token, monkeypatch):
    """page("omar") -> the page as that person sees it; its calls go to the real API in this process."""
    from services.ui import app

    def open_as(user: str) -> AppTest:
        me = api.get("/auth/me", headers=bearer(token(user))).json()

        def request(method, url, **kwargs):
            kwargs.pop("timeout", None)
            return api.request(method, httpx.URL(url).path, **kwargs | {"headers": bearer(token(user))})
        monkeypatch.setattr(app.httpx, "request", request)
        at = AppTest.from_function(_kill_page, default_timeout=30)
        at.session_state.auth = me | {"name": user, "token": "t", "expires_at": time.time() + 600, "claims": {},
                                        "header": {}}
        return at.run()
    yield open_as
    omar = security_context("omar", "quickcart", "admin")
    for k in killswitch.listing(omar):
        if k["active"]:
            killswitch.lift(omar, k["id"])


def buttons(at: AppTest) -> list[str]:
    return [b.label for b in at.button]


def test_an_admin_stops_a_person_and_lifts_it(page):
    at = page("omar")
    assert at.radio(key="kill_scope").options == ["One person", "Everyone in the organisation"]
    stop = next(b for b in at.button if b.label == "Stop now")
    assert stop.disabled
    at.text_input(key="kill_user").input("liam")
    at.text_input(key="kill_reason").input("odd tool calls").run()
    next(b for b in at.button if b.label == "Stop now").click().run()
    assert not at.exception and "is on" in at.success[0].value
    assert any("liam (user), by omar" in t.value and "odd tool calls" in t.value for t in at.text)
    next(b for b in at.button if b.label == "Lift").click().run()
    assert "is lifted" in at.success[0].value and "Lift" not in buttons(at)


def test_a_manager_may_stop_a_person_but_not_everyone_and_cannot_lift(page):
    at = page("murray")
    assert at.radio(key="kill_scope").options == ["One person"]
    at.text_input(key="kill_user").input("alice")          # another organisation
    at.text_input(key="kill_reason").input("not mine").run()
    next(b for b in at.button if b.label == "Stop now").click().run()
    assert "No such person in your organisation" in at.error[0].value
    at.text_input(key="kill_user").input("liam").run()
    next(b for b in at.button if b.label == "Stop now").click().run()
    assert "is on" in at.success[0].value and "Lift" not in buttons(at)


def test_stopping_everyone_says_that_it_signs_you_out_too(page):
    at = page("omar")
    at.radio(key="kill_scope").set_value("tenant").run()
    assert any("signs you out" in c.value for c in at.caption)
