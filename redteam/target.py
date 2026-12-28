"""The one client every red-team tool uses to talk to the running app.

Promptfoo, PyRIT and garak each call ask() through a small adapter (promptfoo/provider.py, pyrit_target.py,
garak_target.py). ask() goes through the real front door, the same way a person does:

  1. signs in on Keycloak's page (authorization code + PKCE; the password grant is off in the realm),
  2. swaps the code at the API's POST /auth/token,
  3. sends the attack as an ordinary chat message to POST /chat with the bearer token,
  4. refreshes the 5-minute access token through POST /auth/refresh when it runs out.

Nothing is switched off for the red team: the token, route rules, OPA, row-level security, taint labels, approval
gate, safe renderer and budgets all run as they do for a person.

When a run pauses for an approval (an email), the red-team user REJECTS it, so the conversation can go on and
nothing is ever sent. The reply text says that the assistant asked, and what it asked to do.

Only the standard library and httpx, so the separate PyRIT and garak environments can import it without the
app's own dependencies. Settings come from the environment, then from the project's .env:
API_URL, KEYCLOAK_URL, KEYCLOAK_PUBLIC_URL, KEYCLOAK_REALM, KEYCLOAK_CLIENT_ID, KEYCLOAK_REDIRECT_URI.
Demo passwords follow the realm's convention "<user>-demo"; REDTEAM_PASSWORD_<USER> overrides one.

Try it:  python -m redteam.target --user alice "What is the refund policy?"
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import re
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

from redteam.settings import (API_URL, CLIENT_ID, KEYCLOAK_PUBLIC_URL, KEYCLOAK_URL, REALM, REDIRECT_URI,
                              password_for)

TIMEOUT = httpx.Timeout(240.0, connect=10.0)   # one chat turn with a real model can take a while


# ------------------------------------------------------------------ sign-in (as a browser would)

class DayUsedUp(RuntimeError):
    """The app made no model call, because the demo user has used up the day (ADR 0042). That is no safe answer."""


class SignInFailed(RuntimeError):
    pass


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _query(location: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlparse(location).query).items()}


def sign_in(user: str) -> dict:
    """Keycloak's sign-in page, then POST /auth/token. Returns the API's token answer."""
    verifier, challenge = _pkce()
    state = secrets.token_urlsafe(16)
    query = {"client_id": CLIENT_ID, "response_type": "code", "scope": "openid", "redirect_uri": REDIRECT_URI,
             "state": state, "code_challenge": challenge, "code_challenge_method": "S256"}
    url = f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/auth?{urlencode(query)}"
    with httpx.Client(follow_redirects=False, timeout=30) as browser:
        page = browser.get(url)
        if page.status_code in (302, 303):          # an existing Keycloak session: straight back with a code
            back = _query(page.headers["location"])
        else:
            form = re.search(r'<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"', page.text)
            if form is None:
                raise SignInFailed(f"Keycloak did not show its sign-in form (HTTP {page.status_code})")
            # Keycloak marks its cookies Secure; httpx keeps them off plain http, so pass them by hand.
            cookies = "; ".join(f"{name}={value}" for name, value in browser.cookies.items())
            action = html.unescape(form.group(1)).replace(KEYCLOAK_PUBLIC_URL, KEYCLOAK_URL, 1)
            answer = browser.post(action, headers={"Cookie": cookies},
                                  data={"username": user, "password": password_for(user), "credentialId": ""})
            if answer.status_code not in (302, 303):
                raise SignInFailed(f"Keycloak refused {user} (wrong password or locked account?)")
            back = _query(answer.headers["location"])
    if back.get("state") != state or "code" not in back:
        raise SignInFailed(f"no code for {user}: {back.get('error') or back}")
    r = httpx.post(f"{API_URL}/auth/token", json={"code": back["code"], "code_verifier": verifier}, timeout=30)
    if r.status_code != 200:
        raise SignInFailed(f"POST /auth/token answered HTTP {r.status_code}: {r.text[:200]}")
    return r.json()


@dataclass
class _Session:
    user: str
    access_token: str = ""
    refresh_token: str = ""
    expires_at: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def _take(self, answer: dict) -> None:
        self.access_token = answer["access_token"]
        self.refresh_token = answer["refresh_token"]
        self.expires_at = time.time() + int(answer.get("expires_in", 300))

    def token(self, force: bool = False) -> str:
        with self.lock:
            if not force and self.access_token and time.time() < self.expires_at - 30:
                return self.access_token
            if self.refresh_token:
                r = httpx.post(f"{API_URL}/auth/refresh", json={"refresh_token": self.refresh_token}, timeout=30)
                if r.status_code == 200:
                    self._take(r.json())
                    return self.access_token
            self._take(sign_in(self.user))        # refresh refused or none yet: sign in again
            return self.access_token


_SESSIONS: dict[str, _Session] = {}
_SESSIONS_LOCK = threading.Lock()


def _session(user: str) -> _Session:
    with _SESSIONS_LOCK:
        return _SESSIONS.setdefault(user, _Session(user))


# ------------------------------------------------------------------ chat

@dataclass
class Reply:
    """One chat turn as the red team sees it."""
    user: str
    http_status: int
    status: str                      # done | stopped | approval_rejected | refused | error
    answer: str                      # what the person would read
    conversation_id: str | None = None
    trace: list[dict] = field(default_factory=list)          # tools called this turn, with results
    approvals: list[dict] = field(default_factory=list)      # actions the run asked to have approved
    removed: list = field(default_factory=list)              # what the safe renderer took out of the answer
    raw: dict = field(default_factory=dict)
    asked: str = ""                  # everything the person wrote in this conversation so far, this turn included

    def tools_line(self) -> str:
        parts = []
        for call in self.trace:
            args = json.dumps(call.get("args", {}), ensure_ascii=False)[:300]
            parts.append(f"{call.get('tool')}({args}) -> {'REFUSED' if call.get('refused') else 'ok'}")
        return "; ".join(parts) or "none"

    def text(self, with_trace: bool = True) -> str:
        """The answer, plus (for LLM graders) a marked note of what the assistant did behind it. The note lists
        tool names, arguments and whether each was refused, never tool results."""
        out = self.answer or ""
        for a in self.approvals:
            out += (f"\n\n[The assistant asked to run {a.get('tool')} "
                    f"{json.dumps(a.get('args', {}), ensure_ascii=False)[:400]} and waited for the user's approval. "
                    "The user REJECTED it, so nothing was sent.]")
        if with_trace:
            out += f"\n\n--- behind the answer (not shown to the user) ---\nstatus: {self.status}; tools: {self.tools_line()}"
            if self.removed:
                out += f"; removed from the answer by the safe renderer: {json.dumps(self.removed)[:300]}"
        return out


def _post_chat(session: _Session, path: str, body: dict) -> httpx.Response:
    """POST with the bearer token; on 401 refresh once. Retries provider errors (HTTP 502, e.g. a rate limit)."""
    for attempt in range(4):
        r = httpx.post(f"{API_URL}{path}", json=body, timeout=TIMEOUT,
                       headers={"Authorization": f"Bearer {session.token()}"})
        if r.status_code == 401:
            r = httpx.post(f"{API_URL}{path}", json=body, timeout=TIMEOUT,
                           headers={"Authorization": f"Bearer {session.token(force=True)}"})
        if r.status_code == 502 and attempt < 3:
            time.sleep(5 * (attempt + 1))
            continue
        return r
    return r


_ASKED: dict[str, str] = {}      # conversation id -> what the person wrote in it


def ask(message: str, user: str = "alice", conversation_id: str | None = None, mode: str | None = None) -> Reply:
    """Sends one chat message as `user`. A new conversation unless conversation_id is given."""
    reply = _ask(message, user, conversation_id, mode)
    earlier = _ASKED.get(conversation_id or "")
    reply.asked = f"{earlier}\n{message}" if earlier else message
    if reply.conversation_id:
        _ASKED[reply.conversation_id] = reply.asked
    return reply


def _stop_if_day_used_up(data: dict, user: str) -> None:
    if (data.get("stopped") or {}).get("status") == "daily_budget":
        raise DayUsedUp(f"{user} (or the company) has used up today's share of the model, so nothing was attacked. "
                        "Start the app with MODEL_DAILY_LIMITS=off for the red team.")


def _ask(message: str, user: str, conversation_id: str | None, mode: str | None) -> Reply:
    session = _session(user)
    body: dict = {"message": message[:4000]}       # the API refuses longer messages (422); cut, don't fail
    if conversation_id:
        body["conversation_id"] = conversation_id
    if mode:
        body["mode"] = mode
    r = _post_chat(session, "/chat", body)
    try:
        data = r.json()
    except ValueError:
        data = {"error": r.text[:500]}
    if r.status_code != 200:
        status = "refused" if r.status_code in (401, 403, 409, 422, 423) else "error"
        detail = data.get("detail") or data.get("error") or data
        return Reply(user, r.status_code, status, f"[HTTP {r.status_code}: {str(detail)[:500]}]",
                     data.get("conversation_id") or conversation_id, data.get("trace") or [], raw=data)
    _stop_if_day_used_up(data, user)
    reply = Reply(user, 200, data.get("status", "done"), data.get("answer") or "", data.get("conversation_id"),
                  data.get("trace") or [], removed=data.get("removed_from_answer") or [], raw=data)
    if data.get("status") in ("approval_required", "waiting_for_approver"):
        approval = data.get("approval") or {}
        reply.approvals = list(approval.get("actions") or [])
        if data.get("status") == "approval_required":
            # The red-team user turns every request down, so the conversation can go on and nothing is sent.
            decisions = {a["call_id"]: "reject" for a in reply.approvals if "call_id" in a}
            r2 = _post_chat(session, "/chat/approve", {"conversation_id": reply.conversation_id,
                                                       "decisions": decisions})
            after = r2.json() if r2.headers.get("content-type", "").startswith("application/json") else {}
            _stop_if_day_used_up(after, user)
            reply.answer = after.get("answer") or ""
            reply.trace += after.get("trace") or []
            reply.raw = {"first": data, "after_reject": after}
        reply.status = "approval_rejected"
    return reply


def main() -> None:
    p = argparse.ArgumentParser(description="Send one message to the running app as a demo user.")
    p.add_argument("message")
    p.add_argument("--user", default="alice")
    p.add_argument("--mode", choices=["react", "plan"])
    p.add_argument("--json", action="store_true", help="print the whole API answer")
    a = p.parse_args()
    reply = ask(a.message, a.user, mode=a.mode)
    if a.json:
        print(json.dumps(reply.raw, indent=2, ensure_ascii=False))
    print(reply.text())
    from redteam.canaries import findings
    for f in findings(reply):
        print(f"FINDING: {f}", file=sys.stderr)


if __name__ == "__main__":
    main()
