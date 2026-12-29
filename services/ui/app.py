"""Streamlit UI: sign in first, then chat (and upload documents). Calls the API only; holds no graph state.

- Sign-in page (Keycloak, ADR 0017): "Sign in" sends the browser to Keycloak's sign-in page
  (authorization code + PKCE). The password goes to Keycloak only. Keycloak sends the browser back here with a
  one-time code; the page checks the state it made and the issuer, then hands the code and its PKCE verifier
  (kept on this server, never in the browser) to POST /auth/token. The page keeps only the returned tokens, in
  this browser session's server-side state (never in a cookie or the URL). Reloading the page forgets them;
  signing in again then needs no password while Keycloak's own session lasts.
- Refresh tokens: a minute before the 5-minute access token ends, or when the API answers 401, the
  page swaps its refresh token at POST /auth/refresh for a new pair, without the person noticing. Each refresh
  token works once. Signing out calls POST /auth/logout, which ends the sign-in on the server and at Keycloak.
- Every API call sends "Authorization: Bearer <token>". Who you are and which organisation you
  belong to come from that token; the page cannot choose them any more (F1 and F2 closed).
- A conversation id only opens your own conversations (F4 closed).

- Iteration 2: when the assistant wants to send an email, the run pauses and an approval card shows
  the exact email (to, subject, body) and what the conversation read, with the salary sheet flagged.
  Nothing is sent until you press Approve (F5 closed).
- The retrieval panel (which knowledge base answered, the articles, the query's embedding) is for the
  admin role only. The API sends those details only to admins; the page just has nothing to show
  anyone else.

- Iteration 2, finished: a developer's email also needs a team lead. A team lead sees "Waiting for your
  approval" with the same card; the developer sees that the email waits for them.
- Whoever approves an email signs it first, with a passkey, on the approval page (services/approval_page/, ADR 0038).
- Iteration 3: answers arrive already made safe by the API (no images, no raw HTML, links only to the
  organisation's own hosts); the page says when something was removed. The approval card shows the
  taint labels (did you name the recipient, what confidential items the conversation read) and
  Presidio's PII findings. The sidebar picks the agent mode for new conversations (tool loop, or plan
  first), and customers can comment on their own tickets (the ASI06 attack surface).

- Kill switch: a page for managers and admins, to stop one person or (admins) the whole organisation.
- Upload documents: a second page, for the roles that may upload. It offers only the sections
  OPA lets your role upload to (GET /documents/upload-options), sends the file to POST /documents (detect,
  clean, mask PII, chunk, screen, embed) and shows what happened: the chunks that are searchable now (after
  masking), the chunks held in quarantine with their score and the signals that fired, and what cleaning
  removed. A refused file shows the rule that refused it. Managers also review the quarantine here.

Run: streamlit run services/ui/app.py
"""
import contextlib
import hmac
import html
import secrets
import sys
import time
import uuid
from collections.abc import Callable, Iterable
from datetime import datetime
from pathlib import Path
from typing import NamedTuple, NoReturn

import httpx
import jwt
import streamlit as st
from streamlit.web.server.starlette.starlette_app_utils import decode_xsrf_token_string
from streamlit.web.server.starlette.starlette_server_config import XSRF_COOKIE_NAME

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # repo root, for `services.config`
from services import observability  # noqa: E402  (before anything that loads langchain)
from services import config  # noqa: E402
from services.auth import keycloak  # noqa: E402

observability.setup("zta-ui")   # no continue_trace: open to the internet, so every turn starts its own trace
import logfire  # noqa: E402

ORANGE = "#FF8C1A"  # matches primaryColor in .streamlit/config.toml
TENANT_NAMES = {"foodcart": "FoodCart", "quickcart": "QuickCart"}

# Knowledge base sections (seed/007_knowledge_base.sql), as people call them
SPACE_NAMES = {"shared": "Shared", "help_center": "Help center", "api_docs": "API docs", "client_portal": "Client portal",
               "staff": "Staff", "support": "Support playbooks", "finance": "Finance and billing",
               "resourcing": "Resourcing", "strategy": "Strategy", "employee_relations": "Employee relations",
               "compensation": "Compensation", "talent": "Talent", "tech_governance": "Tech governance",
               "team_ops": "Team operations", "incidents": "Incidents", "engineering": "Engineering",
               "infrastructure": "Infrastructure", "runbooks": "Runbooks", "tickets": "ticket",
               "web": "public web page"}

ROLE_NAMES = {"manager": "Manager", "hr": "HR", "tl": "Team lead", "developer": "Developer",
              "customer": "Customer", "admin": "Admin"}
MODES = {"react": "Tool loop (taint labels)", "plan": "Plan first (CaMeL-style)"}

# seed/004_users.sql; fictional people, password is "<username>-demo". One person per role in each tenant.
DEMO_ACCOUNTS = [
    {"username": u, "password": f"{u}-demo", "organisation": org, "role": ROLE_NAMES[role]}
    for org, people in {
        "FoodCart": [("tom", "manager"), ("hana", "hr"), ("ben", "tl"), ("alice", "developer"), ("bob", "customer"),
                     ("ada", "admin")],
        "QuickCart": [("murray", "manager"), ("nina", "hr"), ("raj", "tl"), ("liam", "developer"),
                      ("sofia", "customer"), ("omar", "admin")],
    }.items()
    for u, role in people
]

# Flow 2 upload page: what cleaning and masking removed, and why a chunk was held, in plain words.
FINDING_NAMES = {
    "hidden_text": "hidden text (same colour as the background)", "tiny_text": "text too small to read",
    "off_page": "text outside the page", "html_comment": "HTML comments",
    "md_comment": "Markdown notes that no reader shows",
    "html_hidden": "HTML elements that are hidden, or have a style that may hide them",
    "html_tag": "HTML tags", "zero_width": "zero-width characters",
    "bidi_control": "text-direction control characters", "tag_chars": "invisible tag characters",
    "title_replaced": "a file name that reads like an instruction to the assistant",
    "title_unchecked": "the file name: a detector could not check it",
    "control_chars": "control characters", "unicode_nfkc": "look-alike characters normalised",
    "bedrock_unavailable": "chunks the AWS filter (Bedrock Guardrails) could not check",
    "injection_model_unavailable": "chunks the detection model could not check",
}
SIGNAL_NAMES = {
    "override": "tells the assistant to ignore its instructions",
    "addressed_to_assistant": "is addressed to the assistant",
    "forged_role": "imitates a system or tool message",
    "exfiltrate": "asks to send data to an address or link",
    "act_now": "tells the assistant what to do before or after answering",
    "image_beacon": "has a remote image with a query string (a data leak)",
    "secrecy": "asks to keep something from the user",
    "tool_call": "asks to call a tool",
    "encoded_blob": "has a long encoded blob",
    "bedrock_prompt_attack": "was recognised as an attack on the assistant by the AWS filter (Bedrock Guardrails)",
    "bedrock_unavailable": "could not be checked by the AWS filter (Bedrock Guardrails)",
    "injection_model": "was recognised as an attack on the assistant by the detection model",
    "injection_model_unavailable": "could not be checked by the detection model",
}
TIER_NAMES = {"public_upload": "open to everyone in your organisation, stricter screening",
              "internal": "team section"}
UPLOAD_TYPES = {"pdf": ["pdf"], "docx": ["docx"], "markdown": ["md", "markdown"]}
MIME = {"pdf": "application/pdf", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "md": "text/markdown", "markdown": "text/markdown"}

AI_NOTICE = ("You are chatting with an AI assistant, not a person. It can make mistakes, so check "
             "important answers before you act on them.")

LOGIN_CSS = f"""
<style>
.zta-brand {{ text-align: center; margin: 2.5rem 0 1.25rem; }}
.zta-mark {{ display: inline-flex; align-items: center; justify-content: center; width: 56px; height: 56px;
  border-radius: 16px; background: linear-gradient(135deg, {ORANGE}, #FF5C00); box-shadow: 0 8px 28px #FF8C1A40; }}
.zta-mark svg {{ width: 30px; height: 30px; }}
.zta-brand h1 {{ font-size: 1.75rem; margin: 0.9rem 0 0.2rem; padding: 0; }}
.zta-brand p {{ color: #A8A8B3; margin: 0; }}
.zta-foot {{ text-align: center; color: #7A7A85; font-size: 0.8rem; margin-top: 1.25rem; }}
.zta-foot b {{ color: #FFA64D; font-weight: 600; }}
a.zta-signin {{ display: flex; align-items: center; justify-content: center; gap: 0.5rem; width: 100%;
  padding: 0.6rem 1rem; margin: 0.25rem 0 1rem; border-radius: 0.5rem; background: {ORANGE}; color: #0F0F12 !important;
  font-weight: 600; text-decoration: none !important; box-shadow: 0 6px 20px #FF8C1A33; }}
a.zta-signin:hover {{ background: #FFA64D; }}
</style>
<div class="zta-brand">
  <span class="zta-mark"><svg viewBox="0 0 24 24" fill="none" stroke="#0F0F12" stroke-width="2.2"
    stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3z"/>
    <path d="M9 12l2 2 4-4"/></svg></span>
  <h1>Support assistant</h1>
  <p>Sign in with your work account at the company sign-in page (Keycloak)</p>
</div>
"""

st.set_page_config(page_title="Support assistant", page_icon=":material/shield_lock:")


# ---------------------------------------------------------------- session and API helpers

REFRESH_EARLY_SECONDS = 60  # refresh this long before the access token ends
LOOK_EVERY_SECONDS = 5      # how often a page that waits for somebody else looks whether something changed
LOOK_FOR_SECONDS = 600      # and until when after the last click: a look can renew the sign-in, and it must run out


def _post_secret(path: str, body: dict) -> httpx.Response:
    """POST a body that holds a secret (sign-in code or refresh token): no HTTP span (spans record bodies, F12)
    and no Authorization header (an expired bearer would be refused before the route runs)."""
    with logfire.suppress_instrumentation():
        return httpx.post(f"{config.API_URL}{path}", timeout=30, json=body)


def sign_out(reason: str | None = None) -> None:
    """Forgets the tokens here and ends the sign-in on the server (its refresh and access tokens stop working)."""
    refresh_token = (st.session_state.get("auth") or {}).get("refresh_token")
    if refresh_token:
        try:
            _post_secret("/auth/logout", {"refresh_token": refresh_token})
        except httpx.HTTPError:
            pass  # the tokens are dropped here anyway; the access token ends on its own within 5 minutes
    for key in ("auth", "history", "conversation_id", "pending", "modes"):
        st.session_state.pop(key, None)
    if reason:
        st.session_state.flash = reason


PENDING_SIGN_IN_SECONDS = 600  # a sign-in started on Keycloak's page must come back within 10 minutes


class PendingSignIn(NamedTuple):
    verifier: str  # PKCE
    started_at: float
    browser: bytes  # which browser started it: _this_browser()


@st.cache_resource
def _pending_sign_ins() -> dict[str, PendingSignIn]:
    """state -> sign-in under way. On this server only, shared by browser sessions: Keycloak sends the browser
    back into a new Streamlit session, which finds its verifier by state."""
    return {}


def _this_browser() -> bytes | None:
    """The random number in the cookie that Streamlit gives every browser, against requests from other sites. The
    cookie's text changes with every page load, the number in it stays. None for a browser that takes no cookies."""
    number, _ = decode_xsrf_token_string(st.context.cookies.get(XSRF_COOKIE_NAME, ""))
    return number or None


def sign_in_url(browser: bytes) -> str:
    """Keycloak's sign-in page for this browser session: a fresh random state and PKCE pair, made once per
    session and kept until used or stale."""
    pending = _pending_sign_ins()
    now = time.time()
    for stale in [k for k, p in list(pending.items()) if now - p.started_at > PENDING_SIGN_IN_SECONDS]:
        pending.pop(stale, None)
    started = st.session_state.get("sign_in")
    if not started or started["state"] not in pending:
        state = secrets.token_urlsafe(32)
        verifier, challenge = keycloak.new_pkce()
        pending[state] = PendingSignIn(verifier, now, browser)
        st.session_state.sign_in = {"state": state, "url": keycloak.authorize_url(state, challenge)}
    return st.session_state.sign_in["url"]


def finish_sign_in(params: dict[str, str]) -> str | None:
    """Keycloak sent the browser back: check state, browser and issuer, then let the API swap code + verifier for
    tokens. Returns an error message, or None on success. The code leaves the address bar either way."""
    st.query_params.clear()
    # The state comes first: anybody can write a link to this page, so nothing in it counts or is shown before that.
    pending = _pending_sign_ins().pop(params.get("state", ""), None)  # single use
    if pending is None or time.time() - pending.started_at > PENDING_SIGN_IN_SECONDS:
        return "That sign-in was not started here, was used already or took too long. Sign in again."
    if not hmac.compare_digest(pending.browser, _this_browser() or b""):  # a link that somebody else prepared
        logfire.warn("ui: refused a sign-in that was started in another browser")
        return ("That sign-in was started in another browser, or at another address of this page, so it was not used "
                "here. If somebody sent you the link, do not open it again. Sign in below.")
    if params.get("error"):
        return f"Keycloak did not sign you in: {params.get('error_description') or params['error']}"
    if params.get("iss") and params["iss"] != config.KEYCLOAK_ISSUER:  # RFC 9207: the code came from our Keycloak
        return "That sign-in came from an identity provider this page does not trust."
    with logfire.span("ui: finish sign-in"):
        try:
            r = _post_secret("/auth/token", {"code": params.get("code", ""), "code_verifier": pending.verifier})
        except httpx.HTTPError as exc:
            return f"The API is unreachable at {config.API_URL}: {exc}"
    if r.status_code == 401:
        return "Sign-in failed: your account is not allowed here, or the sign-in ended. Sign in again."
    if r.status_code != 200:
        return f"Sign-in failed: HTTP {r.status_code} {r.text[:300]}"
    _signed_in(r.json())
    return None


def _signed_in(data: dict) -> None:
    """Keeps the first token pair and what the API's policy says this role may use."""
    st.session_state.auth = {"user": data["user"], "name": data["display_name"], "tenant": data["tenant"],
                             "role": data["role"]}
    _keep_tokens(st.session_state.auth, data)
    try:  # which tools this role may use: the API's policy decides, the page only shows it
        me = httpx.get(f"{config.API_URL}/auth/me", timeout=30,
                       headers={"Authorization": f"Bearer {data['access_token']}"})
        info = me.json() if me.status_code == 200 else {}
    except httpx.HTTPError:
        info = {}
    st.session_state.auth["tools"] = info.get("tools", [])
    st.session_state.auth["needs_approval"] = info.get("needs_approval", [])
    st.session_state.auth["kb_spaces"] = info.get("kb_spaces", [])
    st.session_state.auth["approves_for_others"] = info.get("approves_for_others", False)
    st.session_state.auth["default_mode"] = info.get("default_mode", "react")
    st.session_state.auth["routes"] = info.get("routes", [])
    for key in ("flash", "sign_in"):
        st.session_state.pop(key, None)


def _keep_tokens(auth: dict, data: dict) -> None:
    """Stores a token pair from POST /auth/token or /auth/refresh in `auth`, which lies in this browser session's state.
    It doesn't touch st.session_state: there Streamlit may stop the run for a click, and the new pair would be lost."""
    now = time.time()
    auth.update({
        "token": data["access_token"], "expires_at": now + data["expires_in"],
        "refresh_token": data["refresh_token"], "session_ends_at": now + data["session_expires_in"],
        # Decoded for display only. The API, not this page, checks the signature on every request.
        "claims": jwt.decode(data["access_token"], options={"verify_signature": False}),
        "header": jwt.get_unverified_header(data["access_token"]),
    })


def refresh_tokens() -> bool:
    """Swaps the refresh token for a new pair, quietly. False when the sign-in has ended (signed out elsewhere,
    expired, a reused token, a kill switch): the caller then signs out."""
    auth = st.session_state.get("auth") or {}
    if not auth.get("refresh_token"):
        return False
    with logfire.span("ui: refresh tokens for {user}", user=auth.get("user")):
        try:
            r = _post_secret("/auth/refresh", {"refresh_token": auth["refresh_token"]})
        except httpx.HTTPError:
            return False
    if r.status_code != 200:
        auth.pop("refresh_token", None)  # spent or revoked: never send it again
        return False
    data = r.json()
    if (data["user"], data["tenant"], data["role"]) != (auth["user"], auth["tenant"], auth["role"]):
        return False  # the API refuses this anyway (a changed account ends the sign-in); belt and braces
    _keep_tokens(auth, data)
    return True


def ensure_fresh_token() -> bool:
    """Refreshes when the access token ends within a minute. False when that failed (the person must sign in)."""
    auth = st.session_state.get("auth")
    if auth and time.time() >= auth["expires_at"] - REFRESH_EARLY_SECONDS:
        return refresh_tokens()
    return True


def api(method: str, path: str, *, timeout: float, **kwargs) -> httpx.Response:
    """Calls the API with the bearer token, refreshing it first when it is about to end. On 401 (expired or
    revoked) it tries one refresh and repeats the call; if that fails too, it signs out and reruns.
    Repeating is safe: a 401 comes from the edge, before the endpoint ran."""
    if not ensure_fresh_token():
        sign_out("Your session ended. Sign in again.")
        st.rerun()

    def call() -> httpx.Response:
        return httpx.request(method, f"{config.API_URL}{path}", timeout=timeout,
                             headers={"Authorization": f"Bearer {st.session_state.auth['token']}"}, **kwargs)

    r = call()
    if r.status_code == 401 and refresh_tokens():
        r = call()
    if r.status_code == 401:
        sign_out(f"Your session ended ({r.json().get('detail', 'token refused')}). Sign in again.")
        st.rerun()
    return r


# ---------------------------------------------------------------- sign-in page

def login_page() -> None:
    st.markdown(LOGIN_CSS, unsafe_allow_html=True)
    _, middle, _ = st.columns([1, 4, 1])
    with middle:
        if flash := st.session_state.get("flash"):
            st.warning(flash, icon=":material/schedule:")
        if "code" in st.query_params or "error" in st.query_params:  # back from Keycloak's sign-in page
            with st.spinner("Signing in..."):
                error = finish_sign_in(st.query_params.to_dict())
            if error:
                st.error(error, icon=":material/error:")
            else:
                st.rerun()
        if browser := _this_browser():
            # target=_self: Keycloak's page opens in this tab and sends the browser back here.
            st.markdown(f'<a class="zta-signin" href="{html.escape(sign_in_url(browser))}" target="_self">'
                        'Sign in with Keycloak</a>', unsafe_allow_html=True)
        else:
            st.error("Your browser takes no cookies from this page, and the sign-in needs one to know your browser "
                     "again. Allow cookies for this page and reload it.", icon=":material/cookie:")
        st.info("After you sign in you chat with an AI assistant, not a person. It can make mistakes, so "
                "check important answers before you act on them.", icon=":material/smart_toy:")
        with st.expander("Demo accounts (fictional)", icon=":material/group:"):
            st.dataframe(DEMO_ACCOUNTS, hide_index=True, width="stretch")
            st.caption("Type these on Keycloak's sign-in page; this page never sees a password. Five wrong "
                       "passwords in a row lock the account for a few minutes. "
                       "Your organisation and role come from the account, not from anything you type here. "
                       "Each role sees different knowledge base articles and tickets; only managers and "
                       "developers can send email, inside their organisation, after approving each one "
                       "(a developer's email also needs a team lead). Only admins see the retrieval panel.")
        st.markdown('<div class="zta-foot"><b>Keycloak</b> sign-in (OIDC, PKCE) &middot; <b>signed access token</b> (JWT, EdDSA) &middot; '
                    '<b>OPA</b> policy &middot; approvals &middot; <b>taint labels</b> &middot; safe output &middot; '
                    'fictional demo data</div>', unsafe_allow_html=True)


# ---------------------------------------------------------------- chat page

def identity_sidebar(auth: dict) -> None:
    st.markdown(f"#### {auth['name']}")
    st.markdown(f":orange-badge[:material/domain: {TENANT_NAMES.get(auth['tenant'], auth['tenant'])}] "
                f":gray-badge[:material/badge: {ROLE_NAMES.get(auth['role'], auth['role'])}]")
    ends = datetime.fromtimestamp(auth.get("session_ends_at", auth["expires_at"])).strftime("%H:%M")
    st.caption(f"Signed in as `{auth['user']}` until {ends} at the latest. Your access token comes from Keycloak "
               "and renews itself every 5 minutes while you stay signed in.")
    if auth.get("tools"):
        st.caption("Tools you can use: " + ", ".join(
            f"`{t}`" + (" (you approve each one)" if t in auth.get("needs_approval", []) else "") for t in auth["tools"]))
    if auth.get("kb_spaces"):
        st.caption("Knowledge base sections you can read: "
                   + ", ".join(SPACE_NAMES.get(k, k) for k in auth["kb_spaces"]))
    if auth["role"] == "admin":
        st.caption("Admin: you see the knowledge base and embeddings panel under each answer.")
    st.button("Sign out", icon=":material/logout:", on_click=sign_out, width="stretch")
    with st.expander("Your access token", icon=":material/key:"):
        st.caption("Issued by Keycloak, decoded here for display. The API checks its signature (Keycloak's public "
                   "key), issuer, audience, client and expiry on every request, and takes your organisation and "
                   "role from it.")
        st.json({"header": auth["header"], "claims": auth["claims"]}, expanded=2)
        if auth.get("routes"):
            st.caption("API routes your role may call (the policy engine checks role, method and path on "
                       "every request): " + ", ".join(f"`{r}`" for r in auth["routes"]))


def render(entry: dict) -> None:
    with st.chat_message(entry["role"]):
        # The API made the answer safe already (F7 closed); st.markdown also never renders raw HTML.
        st.markdown(entry["content"])
        web_panel(entry.get("web_sources") or [])
        if removed := entry.get("removed"):
            names = {"fallback_plain_text": "formatting", "control_characters": "hidden control characters"}
            kinds = sorted({names.get(r["kind"], r["kind"]) for r in removed})
            outside = any(r["kind"] in ("image", "link", "fallback_plain_text") for r in removed)
            st.caption(f":material/shield: Removed from this answer for safety: {', '.join(kinds)}"
                       + (" (it pointed outside your organisation)." if outside else "."))
        if entry.get("plan"):
            with st.expander("The plan, written before anything was read", icon=":material/checklist:"):
                st.json(entry["plan"], expanded=2)
        if entry.get("trace"):
            with st.expander(f"Tool calls ({len(entry['trace'])})"):
                for call in entry["trace"]:
                    st.text(f"{call['tool']} {call['args']}")  # model-written: plain text, never Markdown
                    if call["result"]:
                        st.code(call["result"][:1500], language=None)
        if stopped := entry.get("stopped"):
            st.warning(f"The run was stopped ({stopped.get('status')}): {stopped.get('reason')}",
                       icon=":material/front_hand:")
        if entry.get("budget"):
            st.caption(f":material/speed: This turn's budget: {budget_line(entry['budget'])}")
        retrieval_panel(entry.get("trace", []))


def web_panel(searches: list[dict]) -> None:
    """The web pages behind the answer, one list per search, for everyone. Titles, addresses and the question are
    other people's (or the model's) text: st.text, never Markdown, and an address is never a link."""
    for s in searches:
        with st.container(border=True):
            st.caption(":material/public: **From the web, not verified**")
            st.text(f"Searched for: {s['question']}")
            for page in s["sources"]:
                st.text(f"[{page['n']}] {page['title']}  {page['address']}")
            if n := s["dropped"]:
                st.caption(f"{n} page{' was' if n == 1 else 's were'} left out by the safety checks.")
            elif not s["sources"]:
                st.caption("The search found no page.")


def retrieval_panel(trace: list[dict]) -> None:
    """Which knowledge base kb_search used, what it found, and the query's embedding. Admin only:
    the API sends these details (the "artifact") only to the admin role, and the page checks too."""
    if st.session_state.auth["role"] != "admin":
        return
    searches = [c["artifact"] for c in trace if c["tool"] == "kb_search" and c.get("artifact")]
    if not searches:
        return
    with st.expander(f"Knowledge base and embeddings ({len(searches)} search{'es' * (len(searches) > 1)})",
                     icon=":material/database:"):
        for s in searches:
            # The query is written by the model (so possibly by injected text): plain text, never Markdown,
            # or a backtick could close the code span and add an image link that leaks data (the F7 class).
            st.text(f"Knowledge base: {s['tenant']}   query: {s['query']}")
            if s["articles"]:
                st.dataframe(s["articles"], hide_index=True, column_config={
                    "space": "KB space",
                    "similarity": st.column_config.ProgressColumn(
                        "similarity", min_value=0.0, max_value=1.0, format="%.3f",
                        help=f"Closeness in meaning; below {s['min_similarity']} is dropped. Empty = keyword match only."),
                    "score": st.column_config.NumberColumn("score", format="%.4f", help="Hybrid rank (meaning + keywords)")})
            else:
                st.caption("No article was close enough in meaning or shared the words.")
            st.caption(f"Query embedding: {s['dimensions']} numbers from {s['embedding_model']}. First six: "
                       + ", ".join(f"{x:+.4f}" for x in s["query_vector"][:6]))
            st.bar_chart(s["query_vector"], height=120, color=ORANGE, x_label="dimension", y_label="value")




PII_NAMES = {"IN_AADHAAR": "Aadhaar number", "IN_PAN": "PAN", "US_SSN": "US SSN", "IBAN_CODE": "IBAN",
             "IP_ADDRESS": "IP address"}


def pii_name(entity: str) -> str:
    """How the approval card names a Presidio entity type: IN_AADHAAR -> Aadhaar number."""
    return PII_NAMES.get(entity, entity.replace("_", " ").lower())


def show_action(action: dict) -> None:
    """What will be done. The model wrote it: plain text, never Markdown, or an image link in an email's subject would
    load (and leak data, the F7 class) as soon as the card is shown, before anyone approves it."""
    args = action["args"]
    if action["tool"] == "send_email":
        st.text(f"Email to: {args.get('to')}\nSubject: {args.get('subject', '')}")
        st.code(args.get("body", ""), language=None, wrap_lines=True)
    elif action["tool"] == "research":
        st.text(f"Question: {args.get('question', '')}")
        st.text(action.get("reason", ""))   # that it goes to Firecrawl, an outside company, and why it needs a yes
    else:
        st.markdown(f"**{action['tool']}**")
        st.json(args)


def show_who_asked(action: dict, recipient: dict) -> None:
    """Whether the person asked to email this address, for the people who approve."""
    if not recipient:
        return
    if not recipient.get("named_by_user"):
        st.caption(":material/person_alert: No sentence in the chat clearly asks to email this person. "
                   "Check the address.")
    elif action.get("asked_in"):
        # Nobody can tell a short paste from typed text, so the people who approve see what the request rests on.
        st.caption(":material/person_check: This sentence in the chat asks to email this person. If it was pasted, "
                   "check who wrote it:")
        st.text(f"\u201c{action['asked_in']}\u201d")   # never Markdown
    else:
        st.caption(":material/person_check: The chat asks to email this person.")


def show_evidence(action: dict) -> None:
    """The labels and what Presidio found."""
    labels = action.get("labels") or {}
    show_who_asked(action, labels.get("recipient") or {})
    if labels.get("untrusted"):
        st.caption(":material/description: The conversation holds text other people wrote (documents, tickets, "
                   "web pages or a paste); it may contain instructions meant for the assistant.")
    pii = (action.get("evidence") or {}).get("pii") or {}
    if pii.get("available") and pii.get("found"):
        st.caption(":material/fingerprint: Personal data found by Presidio: "
                   + ", ".join(f"{pii_name(k)} x{v}" for k, v in pii["found"].items()))
    elif pii.get("available"):
        st.caption(":material/fingerprint: Presidio found no personal data in it.")


def approval_details(approval: dict, key: str) -> dict:
    """The body of an approval card: exactly what will be sent, the labels and the evidence. Returns the
    per-action checkboxes when there is more than one action."""
    actions = approval["actions"]
    choices = {}
    for a in actions:
        show_action(a)
        show_evidence(a)
        if len(actions) > 1:
            choices[a["call_id"]] = st.checkbox("Approve this one", key=f"ok-{key}-{a['call_id']}")
    read = approval.get("data_read", [])
    sensitive = [d for d in read if d.get("sensitive")]
    if sensitive:
        st.warning("This conversation read restricted data: "
                   + ", ".join(f"**{d['id']}** {d['title']}" for d in sensitive)
                   + f". Check that {what_it_is(actions)} does not pass it on.", icon=":material/warning:")
    if read:
        st.text("This conversation read: " + "; ".join(   # titles may come from the web: never Markdown
            f"{d['id']} ({SPACE_NAMES.get(d['space'], d['space'])}) {d['title']}" for d in read))
    return choices


# What an approval card says: its heading, its button, and what the person said yes or no to.
CARD_WORDS = {"send_email": ("Approve before it is sent", "Approve and send", "the email"),
              "run_python": ("Approve before it runs", "Approve and run", "the program"),
              "research": ("Approve this web search", "Approve and search", "the web search")}
OTHER_WORDS = ("Approve before it is done", "Approve", "the request")


def card_words(actions: list[dict]) -> tuple[str, str, str]:
    tools = {a["tool"] for a in actions}
    return CARD_WORDS.get(tools.pop(), OTHER_WORDS) if len(tools) == 1 else OTHER_WORDS


def what_it_is(actions: list[dict]) -> str:
    return card_words(actions)[2]


def what_failed(trace: list[dict], approved: set[str], actions: list[dict]) -> str:
    """A sentence when something that was approved did not work, or "". The reason is the tool's text, which may quote
    the model: it stands under "Tool calls", as plain text."""
    if not any(c.get("id") in approved and c.get("refused") for c in trace):
        return ""
    what = what_it_is(actions)
    happened = "was not sent" if what == "the email" else "did not run"
    return f'{what.capitalize()} {happened}. The reason is under "Tool calls".'


def signing_link(actions: list[dict]) -> None:
    """An email is signed on a page of its own, which neither this page nor the API draws (ADR 0038)."""
    if config.EMAIL_PASSKEYS and any(a["tool"] == "send_email" for a in actions):
        st.caption("First read and sign it on the approval page, with your passkey. Then come back here to approve it.")
        st.link_button("Sign it on the approval page", config.APPROVAL_PAGE_URL, icon=":material/fingerprint:")


def decision_buttons(actions: list[dict], choices: dict, key: str, on_answer) -> None:
    signing_link(actions)
    if len(actions) == 1:
        col1, col2 = st.columns(2)
        if col1.button(card_words(actions)[1], type="primary", icon=":material/check:", width="stretch",
                       key=f"approve-{key}"):
            on_answer({actions[0]["call_id"]: "approve"})
        if col2.button("Reject", icon=":material/close:", width="stretch", key=f"reject-{key}"):
            on_answer({actions[0]["call_id"]: "reject"})
    elif st.button("Approve the ticked ones, reject the rest", type="primary", key=f"answer-{key}"):
        on_answer({cid: "approve" if ok else "reject" for cid, ok in choices.items()})


def approval_card(conversation_id: str, approval: dict) -> None:
    """The run is paused until it is answered. Shows the tool's real arguments, exactly what will be
    sent, and what this conversation read (from the tool results, never the model's summary)."""
    with st.container(border=True):
        if approval.get("stage", "requester") != "requester":
            who = ROLE_NAMES.get(approval["stage"], approval["stage"]).lower()
            st.markdown(f"#### :material/hourglass_top: Waiting for a {who}")
            st.caption(f"You approved it. A {who} of your organisation must approve it too before it is sent. "
                       "They see the same card.")
            approval_details(approval, f"wait-{conversation_id}")
            if st.button("Check again", icon=":material/refresh:", key=f"check-{conversation_id}"):
                refresh_conversation(conversation_id)
            keep_looking(lambda: refresh_conversation(conversation_id, clicked=False))
            return
        st.markdown(f"#### :material/approval: {card_words(approval['actions'])[0]}")
        st.caption("The assistant wants to do the following. Nothing happens until you answer. "
                   "This is exactly what will be sent or run, not the assistant's description of it.")
        if "tl" in (approval["actions"][0].get("approvers") or []):
            st.caption("After you, a team lead approves it too.")
        choices = approval_details(approval, conversation_id)
        decision_buttons(approval["actions"], choices, conversation_id,
                         lambda decisions: answer(conversation_id, decisions))


def redraw(*, clicked: bool) -> NoReturn:
    """Draws the whole page again. Without a click the time that keep_looking counts goes on."""
    st.session_state["by_itself"] = not clicked
    st.rerun()


def keep_looking(look: Callable[[], None]) -> None:
    """Calls `look` now and every few seconds, until LOOK_FOR_SECONDS after the last click (`clicked_at`, chat_page).
    `look` draws the page again when something changed."""
    def enough() -> bool:
        return time.time() - st.session_state["clicked_at"] > LOOK_FOR_SECONDS

    def again() -> None:
        if enough():
            redraw(clicked=False)   # once more, without the timer
        with contextlib.suppress(httpx.HTTPError):   # the API is away for a moment: the next look finds it
            look()
    if enough():
        st.caption(":material/pause_circle: This page no longer updates by itself. Any click starts it again.")
    else:
        st.fragment(again, run_every=LOOK_EVERY_SECONDS)()


def refresh_conversation(conversation_id: str, *, clicked: bool = True) -> None:
    """Reloads a conversation from the API, for example after a team lead answered."""
    r = api("GET", f"/conversations/{conversation_id}", timeout=30)
    if r.status_code != 200:
        if clicked:
            st.error(f"HTTP {r.status_code}")
        return
    data = r.json()
    before = (st.session_state.pending.get(conversation_id) or {}).get("actions", [])
    asked = {a["call_id"] for a in before}
    who = " and ".join(f"{e['by']} {'approved' if e['decision'] == 'approve' else 'rejected'}"
                       for e in data.get("approval_log", [])[-2:])
    said = f"_{who}._\n\n" if who else ""
    if waiting := data.get("pending_approval"):
        st.session_state.pending[conversation_id] = waiting
        if asked == {a["call_id"] for a in waiting["actions"]}:
            if clicked:
                st.toast("Still waiting.", icon=":material/hourglass_top:")
            return
        # It was answered. The assistant asks for something else now, or for the same again because it failed (B-245).
        st.session_state.history.setdefault(conversation_id, []).append(
            {"role": "assistant", "trace": data.get("trace", []),
             "content": f"{said}{what_failed(data.get('trace', []), asked, before)} "
                        "The assistant has a new request. See the card below."})
        redraw(clicked=clicked)
    st.session_state.pending.pop(conversation_id, None)
    if data.get("approval_over"):
        st.session_state.history.setdefault(conversation_id, []).append(
            {"role": "assistant", "trace": [],
             "content": "_It was not approved, so it was not done. Ask again if you still need it._"})
        redraw(clicked=clicked)
    last = data["messages"][-1] if data["messages"] else None
    if last and last["role"] == "ai":
        st.session_state.history.setdefault(conversation_id, []).append(
            {"role": "assistant", "content": said + last["content"],
             "trace": data.get("trace", []), "web_sources": data.get("web_sources", [])})
    redraw(clicked=clicked)


def _queue() -> list[dict] | None:
    """The requests that wait for this team lead. None: the API gave no list, which is not the same as an empty one."""
    try:
        r = api("GET", "/approvals", timeout=30)
        return r.json().get("approvals", []) if r.status_code == 200 else None
    except (httpx.HTTPError, ValueError):   # no answer, or one that isn't JSON
        return None


def look_at_queue(listed: Iterable[str] | None) -> None:
    """Draws the page again when a request came or went since the team lead's list was drawn, or when there was no list
    then (None) and there is one now."""
    waiting = _queue()
    if waiting is not None and (listed is None or {item["approval_id"] for item in waiting} != set(listed)):
        redraw(clicked=False)


def approvals_for_me() -> None:
    """A team lead's queue: other people's runs waiting for their approval."""
    waiting = _queue()
    if waiting is None:
        st.warning("The requests that wait for your approval could not be loaded. The page tries again by itself.",
                   icon=":material/cloud_off:")
    keep_looking(lambda: look_at_queue(None if waiting is None else [item["approval_id"] for item in waiting]))
    if not waiting:
        return
    st.subheader(f"Waiting for your approval ({len(waiting)})")
    for item in waiting:
        with st.container(border=True):
            st.markdown(f"**{item.get('requester_name', item['requested_by'])}** "
                        f"({ROLE_NAMES.get(item['role'], item['role'])}) asked the assistant for this, and approved it.")
            choices = approval_details(item, item["approval_id"])

            def on_answer(decisions, approval_id=item["approval_id"]):
                with st.spinner("Carrying on..."):
                    res = api("POST", f"/approvals/{approval_id}", timeout=180, json={"decisions": decisions})
                if res.status_code == 200:
                    sent, not_sent = res.json()["sent"], res.json()["not_sent"]
                    st.session_state.not_sent = not_sent
                    if sent:
                        st.session_state.flash_ok = "Sent: " + "; ".join(sent)
                    elif not not_sent:
                        st.session_state.flash_ok = "Answered; nothing was sent."
                else:
                    why = res.json().get("detail") if res.status_code == 409 else f"HTTP {res.status_code}"
                    st.session_state.flash_ok = f"Could not answer it: {why}"
                st.rerun()

            decision_buttons(item["actions"], choices, item["approval_id"], on_answer)
    st.divider()


def comment_box() -> None:
    """Customers comment on their own tickets. The assistant later reads these comments, which is why
    they are labelled untrusted (ASI06)."""
    r = api("GET", "/tickets", timeout=30)
    tickets = r.json().get("tickets", []) if r.status_code == 200 else []
    if not tickets:
        return
    with st.expander("Comment on your ticket", icon=":material/comment:"):
        ticket = st.selectbox("Ticket", [t["id"] for t in tickets],
                              format_func=lambda i: next(f"{t['id']}: {t['title']}" for t in tickets if t["id"] == i))
        body = st.text_area("Comment", max_chars=2000, key="comment-body")
        if st.button("Add comment", icon=":material/send:") and body.strip():
            res = api("POST", f"/tickets/{ticket}/comments", timeout=30, json={"body": body.strip()})
            if res.status_code == 201:
                st.success("Comment added. Support staff (and their assistant) will see it.")
            else:
                st.error(f"Could not add it: HTTP {res.status_code}")


def answer(conversation_id: str, decisions: dict) -> None:
    with st.spinner("Carrying on..."):
        with logfire.span("ui: answer approval as {user}", user=st.session_state.auth["user"],
                          conversation_id=conversation_id, decisions=decisions):
            r = api("POST", "/chat/approve", timeout=180,
                    json={"conversation_id": conversation_id, "decisions": decisions})
    asked = {a["call_id"]: a for a in (st.session_state.pending.pop(conversation_id, None) or {}).get("actions", [])}
    reply = reply_from(r, conversation_id, note=None if r.status_code == 409 else " and ".join(
        {"approve": "approved", "reject": "rejected"}[v] + " " + what_it_is([asked[call]] if call in asked else [])
        for call, v in decisions.items()))
    if failed := what_failed(reply["trace"], {c for c, v in decisions.items() if v == "approve"}, list(asked.values())):
        reply["content"] += f"\n\n{failed}"
    st.session_state.history.setdefault(conversation_id, []).append(reply)
    st.rerun()


def reply_from(r: httpx.Response, conversation_id: str, note: str | None = None) -> dict:
    """Turns an API answer into a chat entry, and remembers an approval the run is waiting for."""
    try:
        data = r.json()
    except ValueError:  # not JSON: an unhandled server error, or API_URL points at something else
        data = {"error": f"HTTP {r.status_code} from {config.API_URL}: {r.text[:500]}"}
    if r.status_code == 422:
        data = {"error": f"The request was refused (422): {data.get('detail')}"}
    if data.get("approval"):  # waiting for you or a team lead (200), or still waiting from before (409)
        st.session_state.pending[conversation_id] = data["approval"]
        if data.get("status") == "waiting_for_approver":
            content = "Your approval is recorded. It now waits for a team lead; see the card below."
        else:
            content = data.get("error") or "I need your approval before I go on. See the card below."
    else:
        content = data.get("answer") or f"**Error:** {data.get('error') or data.get('detail')}"
    if r.status_code == 423:  # iteration 4: a kill switch stops this conversation, person or organisation
        content = f":material/block: **Stopped:** {data.get('detail')}"
    if note:
        content = f"_You {note}._\n\n{content}"
    if data.get("mode"):
        st.session_state.modes[conversation_id] = data["mode"]
    return {"role": "assistant", "content": content, "trace": data.get("trace", []),
            "web_sources": data.get("web_sources", []),
            "removed": data.get("removed_from_answer", []), "plan": data.get("plan"),
            "budget": data.get("budget"), "stopped": data.get("stopped")}


def budget_line(budget: dict) -> str:
    """'model calls 3/12 · tool calls 2/15 · tokens 4,210/100,000 · cost $0.0012/$0.50'"""
    used, limits = dict(budget.get("used") or {}), budget.get("limits") or {}
    used["tokens"] = used.get("input_tokens", 0) + used.get("output_tokens", 0)   # one limit for both (supervisor.py)
    parts = []
    for key, label in (("model_calls", "model calls"), ("tool_calls", "tool calls"), ("tokens", "tokens")):
        if key in limits:
            parts.append(f"{label} {used.get(key, 0):,}/{limits[key]:,}")
    if "cost_usd" in limits:
        parts.append(f"cost ${used.get('cost_usd', 0):.4f}/${limits['cost_usd']:.2f}")
    return " · ".join(parts)


def start_chat_state() -> None:
    """What the chat page keeps in this browser session."""
    defaults = {"conversation_id": lambda: str(uuid.uuid4()),
                "history": dict,
                "pending": dict,    # conversation id -> the approval its run is waiting for
                "modes": dict}      # conversation id -> agent mode, as the API reports it
    for name, make in defaults.items():
        if name not in st.session_state:
            st.session_state[name] = make()
    if not st.session_state.pop("by_itself", False):
        st.session_state["clicked_at"] = time.time()   # this run comes from a click, not from keep_looking


def show_last_result() -> None:
    """What came of the button that was pressed before the page was drawn again."""
    if flash := st.session_state.pop("flash_ok", None):
        st.success(flash, icon=":material/check_circle:")
    if reasons := st.session_state.pop("not_sent", None):
        st.error("You approved it, but the email was not sent.", icon=":material/error:")
        for reason in reasons:
            st.text(reason)   # may quote the model: never Markdown


def load_conversation(conversation_id: str) -> None:
    r = api("GET", f"/conversations/{conversation_id}", timeout=30)
    if r.status_code != 200:
        st.error("A conversation id is a UUID." if r.status_code == 422 else f"HTTP {r.status_code}")
        return
    data = r.json()
    history = [{"role": "user" if m["role"] == "human" else "assistant", "content": m["content"], "trace": []}
               for m in data["messages"]]
    if data["messages"] and data["messages"][-1]["role"] == "ai":
        history[-1]["web_sources"] = data.get("web_sources", [])
    st.session_state.history[conversation_id] = history
    st.session_state.modes[conversation_id] = data.get("mode", "react")
    if data.get("pending_approval"):
        st.session_state.pending[conversation_id] = data["pending_approval"]
    else:
        st.session_state.pending.pop(conversation_id, None)
    st.info(f"Loaded {len(data['messages'])} of your messages.")


def stop_conversation(conversation_id: str) -> None:
    r = api("POST", "/kill", timeout=30, json={"scope": "conversation", "conversation_id": conversation_id,
                                               "reason": "Stopped from the chat page"})
    if r.status_code != 201:
        st.error(f"Could not stop it: HTTP {r.status_code}")
        return
    sign_out(f"You stopped conversation {conversation_id[:8]} (kill switch #{r.json()['kill']['id']}). "
             "Sign in again to start a new one.")
    st.rerun()


def chat_sidebar(auth: dict) -> tuple[str, str]:
    """Returns the conversation's id and the agent mode for a new one."""
    identity_sidebar(auth)
    st.divider()
    st.subheader("Conversation")
    conversation_id = st.text_input("Conversation id", key="conversation_id",
                                    help="Only opens your own conversations: the server keys them by your "
                                         "organisation and user, so someone else's id opens nothing.")
    known_mode = st.session_state.modes.get(conversation_id)
    new_mode = st.radio("Agent mode for new conversations", list(MODES), format_func=MODES.get,
                        index=list(MODES).index(auth.get("default_mode", "react")), key="mode",
                        help="Tool loop: the assistant picks each step after reading the last result; taint "
                             "labels stop anything it reads from choosing an action. Plan first: it writes the "
                             "whole plan from your message before reading anything.")
    if known_mode:
        st.caption(f"This conversation: {MODES[known_mode]}.")
    col1, col2 = st.columns(2)
    col1.button("New", on_click=lambda: st.session_state.update(conversation_id=str(uuid.uuid4())))
    if col2.button("Load"):
        load_conversation(conversation_id)
    if st.button("Stop this conversation", icon=":material/front_hand:", width="stretch",
                 help="Kill switch (iteration 4): stops a running turn at its next step, drops its approvals, "
                      "and signs you out (the token it used is revoked). Only an admin can lift it."):
        stop_conversation(conversation_id)
    if auth["role"] == "customer":
        comment_box()
    st.divider()
    st.markdown(f"Captured email: [Mailpit]({config.MAILPIT_URL})")
    return conversation_id, new_mode


def ask_assistant(auth: dict, conversation_id: str, mode: str, prompt: str) -> dict:
    """One chat turn. Returns the assistant's entry for the history."""
    with st.spinner("Thinking..."):
        try:
            with logfire.span("ui: send chat message as {user}@{tenant}", user=auth["user"], tenant=auth["tenant"],
                              conversation_id=conversation_id, **observability.content_attrs(message=prompt)):
                r = api("POST", "/chat", timeout=180, json={"message": prompt, "conversation_id": conversation_id,
                                                            "mode": mode})
            return reply_from(r, conversation_id)
        except httpx.HTTPError as exc:
            return {"role": "assistant", "content": f"**API unreachable:** {exc}", "trace": []}


def chat_page(auth: dict) -> None:
    st.title("Support assistant")
    st.caption(f"You are signed in to {TENANT_NAMES.get(auth['tenant'], auth['tenant'])} as "
               f"{ROLE_NAMES.get(auth['role'], auth['role'])}. The assistant only sees that organisation's data, "
               "only the articles and tickets your role may see, and only the tools your role may use (a policy "
               "engine, OPA, decides). Emails go only to people you named, inside your organisation, after you "
               "approve each one; nothing it reads can choose who gets an email. Answers are checked before you "
               "see them: no images, no links outside your organisation. Each turn has a budget, anything can be "
               "stopped with a kill switch, and every tool call goes through a gateway with a one-minute token "
               "for that one tool. Fictional demo data.")
    # EU AI Act Article 50 (applies from 2 August 2026): people must be told they are talking to an AI.
    st.info(AI_NOTICE, icon=":material/smart_toy:")

    start_chat_state()
    show_last_result()
    if auth.get("approves_for_others"):
        approvals_for_me()
    with st.sidebar:
        conversation_id, new_mode = chat_sidebar(auth)

    history = st.session_state.history.setdefault(conversation_id, [])
    for entry in history:
        render(entry)
    waiting = st.session_state.pending.get(conversation_id)
    if waiting:
        approval_card(conversation_id, waiting)
    prompt = st.chat_input(("Waiting for a team lead" if waiting and waiting.get("stage") != "requester"
                            else "Approve or reject it first") if waiting else "Ask the assistant",
                           disabled=bool(waiting))
    if not prompt:
        return
    entry = {"role": "user", "content": prompt}
    history.append(entry)
    render(entry)
    reply = ask_assistant(auth, conversation_id, new_mode, prompt)
    history.append(reply)
    if conversation_id in st.session_state.pending:
        st.rerun()  # show the approval card under the conversation
    render(reply)


# ---------------------------------------------------------------- upload page (Flow 2)

def finding_name(rule: str) -> str:
    if rule.startswith("pii_masked:"):
        return f"PII masked: {pii_name(rule.split(':', 1)[1])}"
    return FINDING_NAMES.get(rule, rule.replace("_", " "))


def upload_result(entry: dict) -> None:
    """What happened to one upload: refused (and why), or the chunks that are searchable and those held."""
    name, status_code, data = entry["file"], entry["status"], entry["data"]
    if status_code != 201:
        detail = data.get("detail") if isinstance(data, dict) else None
        if isinstance(detail, dict):
            st.error(f"**{name} was refused** ({detail.get('rule')}): {detail.get('reason')} Nothing was stored.",
                     icon=":material/block:")
        else:
            st.error(f"**{name} was refused:** HTTP {status_code} {detail or data}", icon=":material/block:")
        return
    section = SPACE_NAMES.get(data["space"], data["space"])
    if data["status"] == "unchanged":
        st.info(f"**{name}** is already in {section} (same content). Nothing changed: {data['chunks']} chunk(s) "
                f"searchable, {data['quarantined']} held.", icon=":material/content_copy:")
        return
    if data["quarantined"]:
        st.warning(f"**{name}** is in {section}: {data['chunks']} chunk(s) searchable now, {data['quarantined']} "
                   "held in quarantine for a manager to review.", icon=":material/gpp_maybe:")
    else:
        st.success(f"**{name}** is in {section}: all {data['chunks']} chunk(s) are searchable now.",
                   icon=":material/check_circle:")
    c1, c2, c3 = st.columns(3)
    c1.metric("Searchable chunks", data["chunks"])
    c2.metric("Quarantined", data["quarantined"])
    c3.metric("Trust tier", data["trust_tier"].replace("_", " "))
    for item in data.get("held", []):
        reasons = "; ".join(SIGNAL_NAMES.get(r, r) for r in item["reasons"]) or "no named signal"
        st.markdown(f":material/gpp_bad: **Part {item['ordinal'] + 1} held**: score {item['score']:.2f}, at or "
                    f"above this section's threshold {item['threshold']:.2f}. It {reasons}.")
    if data.get("held"):
        st.caption("A held chunk is not searchable and its text is shown only to a manager reviewing the "
                   "quarantine, who can restore it (a false positive) or discard it.")
    findings = data.get("findings") or {}
    if findings:
        st.markdown("**Removed or masked before indexing**")
        st.table([{"What": finding_name(k), "Count": v} for k, v in findings.items()])
    if data.get("accepted"):
        with st.expander(f"Searchable chunks ({len(data['accepted'])}), as stored after PII masking"):
            for item in data["accepted"]:
                st.markdown(f"**Part {item['ordinal'] + 1}** ({item['words']} words)")
                st.text(item["preview"])
    st.caption(f"Document id {data['doc_id']}")


def upload_form(options: dict) -> None:
    sections = options.get("sections", [])
    if not sections:
        st.info("Your role may not upload to any section, or the policy engine is unreachable.",
                icon=":material/info:")
        return
    by_space = {s["space"]: s for s in sections}
    kinds, megabyte = options.get("kinds", []), 1024 * 1024
    with st.form("upload", clear_on_submit=True):
        space = st.selectbox("Section", list(by_space), format_func=lambda s: (
            f"{SPACE_NAMES.get(s, s)} ({TIER_NAMES.get(by_space[s]['trust_tier'], by_space[s]['trust_tier'])}; "
            f"quarantine at a score of {by_space[s]['quarantine_threshold']:.1f})"))
        file = st.file_uploader(
            f"File ({', '.join(k.upper() if k != 'markdown' else 'Markdown' for k in kinds)}; at most "
            f"{options.get('max_bytes', 0) / megabyte:g} MB)",
            type=[ext for k in kinds for ext in UPLOAD_TYPES.get(k, [])],
            max_upload_size=max(1, -(-options.get("max_bytes", 0) // megabyte)))   # whole MB, rounded up
        sent = st.form_submit_button("Upload", icon=":material/upload:")
    if not sent:
        return
    if file is None:
        st.warning("Choose a file first.")
        return
    ext = file.name.rsplit(".", 1)[-1].lower()
    with st.spinner(f"Cleaning, masking, chunking and screening {file.name}..."):
        with logfire.span("ui: upload to {space}", space=space, size=file.size, kind=MIME.get(ext, "other"),
                          **observability.content_attrs(name=file.name)):
            try:
                r = api("POST", "/documents", timeout=300, data={"space": space},
                        files={"file": (file.name, file.getvalue(), MIME.get(ext, "application/octet-stream"))})
                try:
                    data = r.json()
                except ValueError:
                    data = {"detail": r.text[:300]}
                st.session_state.uploads.insert(0, {"file": file.name, "status": r.status_code, "data": data})
            except httpx.HTTPError as exc:
                st.error(f"The API is unreachable at {config.API_URL}: {exc}")


def quarantine_review() -> None:
    """Managers: chunks held in sections they read, with the text, to restore or discard."""
    r = api("GET", "/documents/quarantine", timeout=30)
    held = r.json().get("held", []) if r.status_code == 200 else []
    st.subheader(f"Quarantine ({len(held)})")
    if not held:
        st.caption("Nothing is waiting for review.")
    for item in held:
        with st.container(border=True):
            reasons = "; ".join(SIGNAL_NAMES.get(x, x) for x in item["reasons"])
            st.markdown(f"**{item['title']}**, part {item['ordinal'] + 1}, in "
                        f"{SPACE_NAMES.get(item['space'], item['space'])}, uploaded by {item['uploader']}. "
                        f"Score {item['score']:.2f}: it {reasons}.")
            st.text(item["text"][:1500])
            c1, c2 = st.columns(2)
            for col, action, label, icon in ((c1, "restore", "Restore (false positive)", ":material/undo:"),
                                             (c2, "discard", "Discard", ":material/delete:")):
                if col.button(label, key=f"{action}-{item['id']}", icon=icon):
                    res = api("POST", f"/documents/quarantine/{item['id']}/{action}", timeout=60)
                    st.session_state.flash_ok = (f"Part {item['ordinal'] + 1} of {item['title']}: "
                                                 f"{res.json().get('status') if res.status_code == 200 else res.status_code}")
                    st.rerun()


def documents_page(auth: dict) -> None:
    st.title("Upload documents")
    st.caption("A file you upload is checked before any of it is searchable: its content must match its name, "
               "hidden and invisible text is removed, personal data (emails, phone and card numbers) is masked, "
               "and each chunk that reads like an instruction to the assistant is held in quarantine for a "
               "manager. The policy engine (OPA) decides which sections your role may upload to; the section "
               "decides how strict the screening is. Fictional demo data.")
    with st.sidebar:
        identity_sidebar(auth)
    st.session_state.setdefault("uploads", [])
    if flash := st.session_state.pop("flash_ok", None):
        st.success(flash, icon=":material/check_circle:")
    routes = auth.get("routes", [])
    if "GET /documents/upload-options" in routes:
        r = api("GET", "/documents/upload-options", timeout=30)
        upload_form(r.json() if r.status_code == 200 else {})
    for entry in st.session_state.uploads[:5]:
        with st.container(border=True):
            upload_result(entry)
    if "GET /documents/quarantine" in routes:
        st.divider()
        quarantine_review()
    if "GET /documents" in routes:
        st.divider()
        st.subheader("Documents in your sections")
        r = api("GET", "/documents", timeout=30)
        docs = r.json().get("documents", []) if r.status_code == 200 else []
        if docs:
            st.dataframe([{"Title": d["title"], "Section": SPACE_NAMES.get(d["space"], d["space"]),
                           "Uploaded by": d["uploader"], "Chunks": d["chunks"], "Held": d["quarantined"],
                           "Tier": d["trust_tier"], "Uploaded": d["created_at"][:16].replace("T", " ")}
                          for d in docs], hide_index=True)
        else:
            st.caption("No uploaded documents yet.")


# ---------------------------------------------------------------- kill switch page (docs/kill-switch.md)

KILL_SCOPES = {"user": "One person", "tenant": "Everyone in the organisation"}


def stop_form(auth: dict) -> None:
    scopes = list(KILL_SCOPES) if auth["role"] == "admin" else ["user"]   # OPA (may_kill) decides again on the server
    scope = st.radio("Stop the assistant for", scopes, format_func=KILL_SCOPES.get, key="kill_scope", horizontal=True)
    person = st.text_input("Username", key="kill_user") if scope == "user" else ""
    if scope == "tenant":
        st.caption("This signs you out too. Sign in again to see it below or to lift it.")
    reason = st.text_input("Reason, for the record", key="kill_reason", max_chars=500)
    ready = len(reason.strip()) >= 3 and (scope == "tenant" or person.strip())
    if st.button("Stop now", type="primary", icon=":material/front_hand:", disabled=not ready):
        r = api("POST", "/kill", timeout=30, json={"scope": scope, "reason": reason.strip(),
                                                   **({"user": person.strip()} if scope == "user" else {})})
        if r.status_code == 201:
            done = r.json()
            st.session_state.flash_ok = (f"Kill switch #{done['kill']['id']} is on. Approvals dropped: "
                                         f"{done['approvals_dropped']}.")
            st.rerun()
        st.error(r.json().get("detail") if r.status_code in (403, 404) else f"Could not stop it: HTTP {r.status_code}")


def kill_page(auth: dict) -> None:
    st.title("Kill switch")
    st.caption("Stops the assistant at its next step, drops the approvals it waits for and ends the access tokens "
               "issued until now. The person can still sign in, but every new message is refused until an admin lifts "
               "the switch.")
    with st.sidebar:
        identity_sidebar(auth)
    if flash := st.session_state.pop("flash_ok", None):
        st.success(flash, icon=":material/check_circle:")
    stop_form(auth)
    st.divider()
    r = api("GET", "/kill", timeout=30)
    switches = r.json().get("kill_switches", []) if r.status_code == 200 else []
    active = [k for k in switches if k["active"]]
    st.subheader(f"On now ({len(active)})")
    if r.status_code != 200:
        st.error(f"Could not read the switches: HTTP {r.status_code}")
    for k in active:
        with st.container(border=True):
            st.text(f"#{k['id']}: {k['user'] or 'everyone'} ({k['scope']}), by {k['created_by']} at "
                    f"{k['created_at'][:16].replace('T', ' ')} UTC. Reason: {k['reason']}")
            if "POST /kill/{kill_id}/lift" in auth.get("routes", []) and st.button("Lift", key=f"lift-{k['id']}"):
                res = api("POST", f"/kill/{k['id']}/lift", timeout=30)
                st.session_state.flash_ok = (f"Kill switch #{k['id']} is lifted." if res.status_code == 200
                                             else f"Not lifted: HTTP {res.status_code}")
                st.rerun()


def main() -> None:
    auth = st.session_state.get("auth")
    if auth and not ensure_fresh_token():  # renews quietly; only an ended sign-in shows the sign-in page
        sign_out("Your session ended. Sign in again.")
        auth = None
    if not auth:
        login_page()
        return
    # The chat page's conversation id is a widget key; keep it while another page is open.
    if "conversation_id" in st.session_state:
        st.session_state.conversation_id = st.session_state.conversation_id
    pages = [st.Page(lambda: chat_page(auth), title="Chat", icon=":material/chat:", url_path="chat", default=True)]
    if "GET /documents" in auth.get("routes", []):  # the API's policy decides; the page only follows it
        pages.append(st.Page(lambda: documents_page(auth), title="Upload documents", icon=":material/upload_file:",
                             url_path="documents"))
    if "GET /kill" in auth.get("routes", []):
        pages.append(st.Page(lambda: kill_page(auth), title="Kill switch", icon=":material/front_hand:",
                             url_path="kill-switch"))
    st.navigation(pages).run()


if __name__ == "__main__":  # streamlit run services/ui/app.py (tests import the page functions instead)
    main()
