"""Sign-in at Keycloak and access tokens (ADR 0017): what a token carries, and every way a bad token is
refused. Keycloak issues the access tokens; the API checks them against Keycloak's public keys."""
import time
import uuid
from collections import Counter

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from services import config
from services.auth import keycloak, tokens
from tests.helpers import DEMO_PASSWORDS, DEMO_USERS, bearer


def test_sign_in_returns_a_keycloak_token_with_user_tenant_and_role(sign_in):
    r = sign_in("alice")
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["user"], body["tenant"], body["role"], body["token_type"]) == ("alice", "foodcart", "developer", "bearer")
    header = jwt.get_unverified_header(body["access_token"])
    assert header["alg"] == "EdDSA" and header["kid"] != tokens.key_id()  # Keycloak's key, not the API's
    raw = jwt.decode(body["access_token"], options={"verify_signature": False})
    assert raw["iss"] == config.KEYCLOAK_ISSUER and raw["azp"] == config.KEYCLOAK_CLIENT_ID and raw["typ"] == "Bearer"
    assert raw["aud"] == config.JWT_AUDIENCE or config.JWT_AUDIENCE in raw["aud"]
    assert raw["preferred_username"] == "alice" and raw["tenant"] == "foodcart" and "developer" in raw["roles"]
    claims = keycloak.verify_access_token(body["access_token"])
    assert (claims.sub, claims.tenant, claims.role) == ("alice", "foodcart", "developer")
    assert claims.sid and claims.idp_sub == raw["sub"]
    assert claims.exp - claims.iat == 300 == body["expires_in"]  # realm accessTokenLifespan: 5 minutes


@pytest.mark.parametrize("username,password", [("alice", "wrong-password"), ("nobody", "alice-demo")])
def test_wrong_password_and_unknown_user_get_the_same_answer(kc, username, password):
    _, challenge = keycloak_pkce()
    back = kc.authorization_code(username, password, challenge=challenge)
    assert "code" not in back and "Invalid username or password" in back["page"]
    kc.Admin().clear_lockout()


def keycloak_pkce():
    return keycloak.new_pkce()


def test_the_api_takes_no_passwords_any_more(api):
    assert api.post("/auth/login", json={"username": "alice", "password": "alice-demo"}).status_code in (403, 404, 405)


def test_password_grant_is_off_at_keycloak(kc):
    """The resource owner password grant (forbidden by RFC 9700) is disabled for the client."""
    import httpx
    r = httpx.post(f"{keycloak.realm_url()}/protocol/openid-connect/token", timeout=15,
                   auth=(config.KEYCLOAK_CLIENT_ID, config.KEYCLOAK_CLIENT_SECRET),
                   data={"grant_type": "password", "username": "alice", "password": "alice-demo"})
    assert r.status_code in (400, 401) and r.json()["error"] in ("unauthorized_client", "invalid_grant")


def test_token_endpoint_refuses_extra_fields_and_bad_codes(api, kc):
    verifier, _ = keycloak_pkce()
    assert api.post("/auth/token", json={"code": "x" * 40, "code_verifier": verifier, "role": "admin"}).status_code == 422
    assert api.post("/auth/token", json={"code": "x" * 40, "code_verifier": verifier}).status_code == 401


def test_a_code_needs_its_own_pkce_verifier_and_works_once(api, kc):
    verifier, challenge = keycloak_pkce()
    back = kc.authorization_code("alice", DEMO_PASSWORDS["alice"], challenge=challenge)
    other_verifier, _ = keycloak_pkce()
    assert api.post("/auth/token", json={"code": back["code"], "code_verifier": other_verifier}).status_code == 401
    # Keycloak spends a code on the first attempt, right or wrong: a stolen code is worth one try at most.
    assert api.post("/auth/token", json={"code": back["code"], "code_verifier": verifier}).status_code == 401
    verifier, challenge = keycloak_pkce()
    back = kc.authorization_code("alice", DEMO_PASSWORDS["alice"], challenge=challenge)
    assert api.post("/auth/token", json={"code": back["code"], "code_verifier": verifier}).status_code == 200
    assert api.post("/auth/token", json={"code": back["code"], "code_verifier": verifier}).status_code == 401


def test_keycloak_sends_the_code_only_to_registered_redirect_uris(kc):
    _, challenge = keycloak_pkce()
    back = kc.authorization_code("alice", DEMO_PASSWORDS["alice"], challenge=challenge,
                                 redirect_uri="https://live.test/steal")
    assert "code" not in back and "Invalid parameter: redirect_uri" in back.get("page", "")


def test_the_redirect_back_names_the_issuer(kc):
    """RFC 9207: the chat page checks iss, so a code from another identity provider is refused (mix-up attack)."""
    _, challenge = keycloak_pkce()
    back = kc.authorization_code("alice", DEMO_PASSWORDS["alice"], challenge=challenge, state="s-123")
    assert back["iss"] == config.KEYCLOAK_ISSUER and back["state"] == "s-123"


def test_me_returns_the_identity_from_the_token(api, token):
    r = api.get("/auth/me", headers=bearer(token("murray")))
    assert r.status_code == 200
    assert {k: r.json()[k] for k in ("user", "tenant", "role", "agent_id")} == {
        "user": "murray", "tenant": "quickcart", "role": "manager", "agent_id": "support-assistant"}
    assert r.json()["tools"] == ["kb_search", "ticket_read", "send_email", "run_python"]  # web research is off


def test_every_route_but_sign_in_needs_a_token(api):
    assert api.post("/chat", json={"message": "hi"}).status_code == 401
    assert api.get(f"/conversations/{uuid.uuid4()}").status_code == 401
    assert api.get("/auth/me").status_code == 401


# ---------------------------------------------------------------- claim rules, with a stand-in for Keycloak's key

FAKE_IDP_KEY = Ed25519PrivateKey.generate()


@pytest.fixture
def idp_key(monkeypatch):
    """Keycloak's private key never leaves Keycloak, so claim rules are checked with tokens signed by a stand-in
    key that verify_access_token is told to trust. Signature checks against the real keys are tested below."""
    monkeypatch.setattr(keycloak, "_signing_key", lambda token: FAKE_IDP_KEY.public_key())
    return FAKE_IDP_KEY


def _claims(**overrides) -> dict:
    now = int(time.time())
    claims = {"iss": config.KEYCLOAK_ISSUER, "aud": config.JWT_AUDIENCE, "sub": str(uuid.uuid4()),
              "preferred_username": "murray", "tenant": "quickcart", "roles": ["manager", "offline_access"],
              "name": "Murray", "iat": now, "exp": now + 300, "jti": f"onrtac:{uuid.uuid4()}", "typ": "Bearer",
              "azp": config.KEYCLOAK_CLIENT_ID, "sid": "AbCdEfGhIjKlMnOp12345678"}
    return {k: v for k, v in (claims | overrides).items() if v is not None}


def _forged(**overrides) -> str:
    return jwt.encode(_claims(**overrides), FAKE_IDP_KEY, algorithm="EdDSA")


def test_a_well_formed_token_maps_to_our_claims(idp_key):
    claims = keycloak.verify_access_token(_forged())
    assert (claims.sub, claims.tenant, claims.role, claims.sid) == ("murray", "quickcart", "manager",
                                                                     "AbCdEfGhIjKlMnOp12345678")
    assert isinstance(claims.jti, uuid.UUID)


@pytest.mark.parametrize("bad", [
    # Times are worked out when the test runs, not when pytest collects it: a long suite run reached this test
    # more than 10 minutes after collection, and the "not yet valid" token had become valid.
    pytest.param(dict(exp=lambda: int(time.time()) - 60), id="expired"),
    pytest.param(dict(nbf=lambda: int(time.time()) + 600), id="not-yet-valid"),
    pytest.param(dict(aud="some-other-api"), id="wrong-audience"),
    pytest.param(dict(iss="http://live.test/realms/zta"), id="wrong-issuer"),
    pytest.param(dict(azp="some-other-client"), id="other-client"),
    pytest.param(dict(typ="ID"), id="id-token"),
    pytest.param(dict(typ="Refresh"), id="refresh-token"),
    pytest.param(dict(roles=["superuser"]), id="unknown-role"),
    pytest.param(dict(roles=["manager", "admin"]), id="two-roles"),
    pytest.param(dict(roles=None), id="no-roles"),
    pytest.param(dict(tenant=None), id="no-tenant"),
    pytest.param(dict(tenant="Food Cart!"), id="malformed-tenant"),
    pytest.param(dict(preferred_username=None), id="no-username"),
    pytest.param(dict(sid=None), id="no-session"),
])
def test_claim_rules(idp_key, bad):
    bad = {k: v() if callable(v) else v for k, v in bad.items()}
    with pytest.raises(keycloak.InvalidToken):
        keycloak.verify_access_token(_forged(**bad))


@pytest.mark.parametrize("forged", [
    pytest.param(dict(tenant="foodcart"), id="tenant-differs-from-account"),
    pytest.param(dict(preferred_username="ghost", tenant="quickcart"), id="no-such-user"),
    pytest.param(dict(), id="no-sign-in-through-the-api"),  # the sid is not a sign-in the API opened
])
def test_well_signed_tokens_the_app_does_not_know_are_refused(api, idp_key, forged):
    r = api.get("/auth/me", headers=bearer(_forged(**forged)))
    assert r.status_code == 401, r.text


@pytest.mark.parametrize("bad_token", [
    pytest.param(lambda: "not-a-jwt", id="garbage"),
    pytest.param(lambda: jwt.encode(_claims(), Ed25519PrivateKey.generate(), algorithm="EdDSA",
                                    headers={"kid": "made-up"}), id="other-key"),
    pytest.param(lambda: jwt.encode(_claims(), None, algorithm="none"), id="alg-none"),
    pytest.param(lambda: jwt.encode(_claims(), "shared-secret-shared-secret-shared", algorithm="HS256"), id="alg-hs256"),
    pytest.param(lambda: jwt.encode(_claims(), tokens._private_key(), algorithm="EdDSA",
                                    headers={"kid": tokens.key_id()}), id="the-apis-own-key"),
])
def test_bad_tokens_are_refused(api, kc, bad_token):
    r = api.get("/auth/me", headers=bearer(bad_token()))
    assert r.status_code == 401, r.text
    assert r.headers["www-authenticate"] == "Bearer"


def test_tampered_payload_breaks_the_signature(api, token):
    header, payload, signature = token("murray").split(".")
    forged_payload = jwt.utils.base64url_encode(
        jwt.utils.base64url_decode(payload).replace(b'"quickcart"', b'"foodcart"')).decode()
    assert api.get("/auth/me", headers=bearer(f"{header}.{forged_payload}.{signature}")).status_code == 401


def test_keycloak_down_fails_closed(api, monkeypatch):
    """No keys, no entry: 503, never "let it through"."""
    def unreachable(token):
        raise keycloak.IdpUnavailable("down")
    monkeypatch.setattr(keycloak, "_signing_key", unreachable)
    r = api.get("/auth/me", headers=bearer(_forged()))
    assert r.status_code == 503


def test_jwks_publishes_only_the_apis_public_key(api):
    """The API's own key signs tool and A2A tokens only; it is not a key for access tokens."""
    keys = api.get("/.well-known/jwks.json").json()["keys"]
    assert len(keys) == 1 and keys[0]["kty"] == "OKP" and keys[0]["kid"] == tokens.key_id()
    assert "d" not in keys[0]  # the private part


def test_every_demo_user_can_sign_in_with_the_right_tenant_and_role(sign_in):
    for user, (tenant, role) in DEMO_USERS.items():
        r = sign_in(user)
        assert r.status_code == 200, (user, r.text)
        assert (r.json()["tenant"], r.json()["role"]) == (tenant, role)
    for tenant in ("foodcart", "quickcart"):
        roles = Counter(role for t, role in DEMO_USERS.values() if t == tenant)
        assert roles == {"manager": 1, "hr": 1, "tl": 1, "developer": 1, "customer": 1, "admin": 1}


@pytest.mark.parametrize("user", ["dana", "carla"])
def test_removed_demo_users_cannot_sign_in(kc, user):
    _, challenge = keycloak_pkce()
    assert "code" not in kc.authorization_code(user, f"{user}-demo", challenge=challenge)
    kc.Admin().clear_lockout()
