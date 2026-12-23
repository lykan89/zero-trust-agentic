"""Role + method + path (OWASP API5: broken function level authorization).

Before any endpoint runs, the API asks OPA whether the caller's role may use this HTTP method on this
route (policy/zta.rego "route", table route_roles in policy/data.json). It fails closed: a route with
no rule, or any request while OPA is down, is refused. The Rego rules have their own unit tests:
docker compose run --rm opa test /policy -v
"""
import httpx
import pytest
from fastapi.routing import APIRoute

from services import config, policy
from services.api import main
from tests.helpers import DEMO_USERS, bearer

NO_BODY = {"json": {}}  # enough to reach the guard; the endpoint would answer 422 to a bad body


def _walk(routes):
    """APIRoutes, also inside included routers (FastAPI 0.165 keeps an included router as one entry)."""
    for r in routes:
        if isinstance(r, APIRoute):
            yield r
        elif (inner := getattr(r, "original_router", None)) is not None:
            yield from _walk(inner.routes)


def _api_routes():
    return [(method, r.path, r) for r in _walk(main.app.routes) for method in sorted(r.methods)]


def _rule_table() -> tuple[set[str], dict[str, list[str]]]:
    return set(policy.table("public_routes")), policy.table("route_roles")


def test_every_route_has_a_rule_in_opa():
    # A new endpoint without a rule would be refused to everyone at runtime; this says so before that.
    public, roles = _rule_table()
    missing = [f"{m} {p}" for m, p, _ in _api_routes() if f"{m} {p}" not in public and f"{m} {p}" not in roles]
    assert missing == [], f"add these to policy/data.json (public_routes or route_roles): {missing}"
    stale = (public | set(roles)) - {f"{m} {p}" for m, p, _ in _api_routes()}
    assert stale == set(), f"rules for routes the API does not have: {stale}"


def test_every_route_but_health_is_behind_the_guard():
    for method, path, route in _api_routes():
        guarded = any(d.call is main.route_guard for d in route.dependant.dependencies)
        assert guarded == (path != "/health"), f"{method} {path}"


@pytest.mark.parametrize("method,path,role,allowed", [
    ("GET", "/tickets", "customer", True),
    ("GET", "/tickets", "hr", False),
    ("GET", "/tickets", "admin", False),
    ("POST", "/tickets/{ticket_id}/comments", "customer", True),
    ("POST", "/tickets/{ticket_id}/comments", "hr", False),
    ("POST", "/chat/approve", "customer", False),
    ("POST", "/chat/approve", "developer", True),
    ("GET", "/approvals", "tl", True),
    ("GET", "/approvals", "manager", False),
    ("POST", "/approvals/{approval_id}", "developer", False),
    ("DELETE", "/tickets", "manager", False),       # method not in the table: nobody
    ("GET", "/admin/users", "admin", False),        # route not in the table: nobody
    ("POST", "/approvals/123", "tl", False),        # a raw URL matches no rule: only templates do
])
def test_route_decisions(method, path, role, allowed):
    d = policy.authorize_route(method=method, path=path, role=role)
    assert (d.verdict == "allow") is allowed, d


def test_decisions_come_from_opa():
    raw = httpx.post(f"{config.OPA_URL}/v1/data/zta/route", trust_env=False, json={"input": {
        "method": "GET", "path": "/tickets", "role": "hr"}}).json()["result"]
    d = policy.authorize_route(method="GET", path="/tickets", role="hr")
    assert (d.verdict, d.rule, d.reason) == (raw["verdict"], raw["rule"], raw["reason"]) == (
        "deny", "route_role", "Your role (hr) may not call GET /tickets.")


# ---------------------------------------------------------------- through the API

def _call(api, method, url, headers=None):
    return api.request(method, url, headers=headers or {}, **({} if method == "GET" else NO_BODY))


@pytest.mark.parametrize("user,method,url,expected", [
    ("hana", "GET", "/tickets", 403),                       # HR: no tickets, refused before the database
    ("ada", "GET", "/tickets", 403),                        # admin: no tickets
    ("ada", "POST", "/tickets/FC-4521/comments", 403),
    ("bob", "POST", "/chat/approve", 403),                  # customers have nothing to approve
    ("bob", "GET", "/approvals", 403),
    ("tom", "GET", "/approvals", 403),                      # only team leads have a queue
    ("alice", "POST", f"/approvals/{'0' * 8}-0000-0000-0000-{'0' * 12}", 403),
    ("bob", "GET", "/tickets", 200),
    ("ben", "GET", "/approvals", 200),
    ("hana", "GET", "/auth/me", 200),
])
def test_role_method_path_through_the_api(api, token, user, method, url, expected):
    r = _call(api, method, url, bearer(token(user)))
    assert r.status_code == expected, r.text
    if expected == 403:
        assert r.json()["detail"].startswith(f"Your role ({DEMO_USERS[user][1]}) may not call {method} ")


def test_wrong_method_is_405_before_anything_else(api, token):
    # Starlette refuses a method the route does not have; the policy agrees (no rule, nobody).
    assert api.delete("/tickets", headers=bearer(token("tom"))).status_code == 405
    assert api.put("/chat/approve", headers=bearer(token("tom")), json={}).status_code == 405
    assert policy.authorize_route(method="DELETE", path="/tickets", role="manager").rule == "unknown_route"


def test_no_token_is_401_and_public_routes_stay_open(api):
    r = api.get("/tickets")
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert api.get("/.well-known/jwks.json").status_code == 200
    # reached the sign-in endpoint (Keycloak refuses the made-up code)
    assert api.post("/auth/token", json={"code": "c" * 40, "code_verifier": "v" * 43}).status_code == 401


def test_a_bad_token_is_refused_even_on_a_public_route(api):
    assert api.get("/.well-known/jwks.json", headers=bearer("not-a-token")).status_code == 401


def test_auth_me_lists_the_routes(api, token):
    routes = api.get("/auth/me", headers=bearer(token("bob"))).json()["routes"]
    assert routes == ["GET /auth/me", "GET /conversations/{conversation_id}", "GET /tickets", "POST /a2a", "POST /chat",
                      "POST /kill", "POST /tickets/{ticket_id}/comments"]


def test_a_route_without_a_rule_is_refused(token):
    # A new endpoint somebody forgot to write a rule for, behind the same guard: refused to every role.
    from fastapi import APIRouter, Depends, FastAPI
    from fastapi.testclient import TestClient

    router = APIRouter(dependencies=[Depends(main.route_guard)])

    @router.get("/debug/unlisted")
    def unlisted():
        return {"secret": True}

    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    for user in ("ada", "tom", "ben"):
        r = client.get("/debug/unlisted", headers=bearer(token(user)))
        assert r.status_code == 403 and "No rule names GET /debug/unlisted" in r.json()["detail"], user


def test_no_policy_engine_refuses_every_route_but_health(api, token, monkeypatch):
    tom = token("tom")  # signing in needs OPA too, so the token is made before OPA goes away
    monkeypatch.setattr(policy, "_client", httpx.Client(base_url="http://127.0.0.1:9", timeout=0.5, trust_env=False))
    assert api.get("/health").status_code == 200
    for method, url in [("GET", "/auth/me"), ("GET", "/tickets"), ("POST", "/auth/token"),
                        ("GET", "/.well-known/jwks.json")]:
        r = _call(api, method, url, bearer(tom) if url != "/auth/token" else None)
        assert r.status_code == 503, (method, url, r.text)
    assert policy.authorize_route(method="GET", path="/tickets", role="manager").rule == "policy_unavailable"


@pytest.mark.parametrize(("user", "method", "path", "body"), [
    ("murray", "POST", "/tickets/QC-1001%00/comments", {"body": "hello"}),
    ("murray", "POST", "/tickets/QC-1001/comments", {"body": "hel\x00lo"}),
    ("murray", "POST", "/kill", {"scope": "user", "user": "li\x00am", "reason": "a zero byte"}),
])
def test_a_value_the_database_cannot_hold_is_refused_and_does_not_crash(api, token, user, method, path, body):
    r = api.request(method, path, headers=bearer(token(user)), json=body)
    assert (r.status_code, r.json()) == (422, {"detail": "The request holds a value that cannot be stored"})
