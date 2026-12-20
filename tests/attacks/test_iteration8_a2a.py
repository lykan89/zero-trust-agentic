"""Iteration 8: a second agent over A2A 1.0, signed and pinned Agent Cards, delegation tokens (OWASP ASI07).

The support assistant hands research to kb-researcher. What could go wrong between two agents, and what stops it:

- an impostor: the card points somewhere else, or a forged card is served -> the card's signature must be the
  release key's, and its digest and URL the ones the signed release manifest pins;
- a quietly widened agent: a new skill or a new URL in a correctly signed card -> it is not the pinned card;
- a token used where it should not be: the person's access token at the researcher, the researcher's token at
  the tool gateway or the API, a token for another skill -> refused by audience and scope;
- an agent doing more than its job: the researcher may only use kb_search (OPA agent_tools) and may not
  delegate further (delegations), whatever the person's role allows;
- a stopped person: the kill switch on their access token stops the researcher too;
- the researcher's answer: another agent's text, fenced as untrusted data like an article.
"""
import asyncio
import json
import time
import uuid

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from services import audit, config, integrity, killswitch
from services.a2a import cards, client, researcher
from services.auth import agent_tokens, tokens, tool_tokens
from services.gateway.client import ToolCallFailed
from tests.attacks.test_iteration5_gateway import _error, _lift_all, _post
from tests.helpers import bearer, security_context

ALICE = security_context("alice", "foodcart", "developer")
ADA = security_context("ada", "foodcart", "admin")


def _events(name: str) -> list[dict]:
    return [e for e in audit.tail(ADA, limit=40) if e["event"] == name]


def _message(text: str = "refund policy") -> dict:
    return {"jsonrpc": "2.0", "id": "1", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [{"text": text}]}}}


def _researcher(token: str | None, body: dict | None = None, version: str | None = "1.0") -> httpx.Response:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if version:
        headers["A2A-Version"] = version

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=researcher.app),
                                     base_url="http://127.0.0.1:8520") as c:
            return await c.post("/a2a", json=body or _message(), headers=headers)
    return asyncio.run(go())


def _delegation(ctx=ALICE, skill="kb_research") -> str:
    return agent_tokens.mint(ctx, "kb-researcher", skill)[0]


# ------------------------------------------------------------------ the cards

def test_both_cards_are_signed_by_the_release_key_and_pinned(api):
    key = integrity._public_key()
    pins = integrity.manifest()["agents"]
    for name in cards.AGENTS:
        card = cards.signed(name)
        cards.verify(card, key, integrity.key_id(key))
        assert cards.digest(card) == pins[name]["card_sha256"]
    served = api.get(cards.CARD_PATH).json()
    assert served == cards.signed("support-assistant") and served["skills"][0]["id"] == "support"


def test_the_agent_delegates_over_a2a_and_fences_the_answer(run):
    result = run("Ask the researcher about the refund policy")
    answer = [m for m in result["messages"] if getattr(m, "name", None) == "research"]
    assert answer and answer[0].status != "error" and "<untrusted_data" in str(answer[0].content)
    assert "kb-101" in str(answer[0].content) and result["taint"]["untrusted"] is True
    task = _events("a2a.task")[0]["detail"]
    assert task["agent"] == "kb-researcher" and task["delegated_by"] == "support-assistant"
    assert _events("a2a.delegated")[0]["detail"]["task"] == task["task"]


# ------------------------------------------------------------------ ASI07: impostors and widened cards

def test_asi07_card_pointing_to_an_impostor_is_refused(monkeypatch):
    real = cards.signed("kb-researcher")
    forged = json.loads(json.dumps(real))
    forged["supportedInterfaces"][0]["url"] = "https://researcher.live.test/a2a"  # signature kept as it was
    monkeypatch.setattr(cards, "signed", lambda name: forged)
    with pytest.raises(ToolCallFailed, match="no signature on the Agent Card is a valid"):
        client.delegate(ALICE, "kb-researcher", "kb_research", "refund policy")
    assert _events("a2a.refused")


def test_asi07_card_signed_by_another_key_is_refused(monkeypatch):
    attacker = Ed25519PrivateKey.generate()
    card = cards.build("kb-researcher")
    card["skills"].append({"id": "send_report", "name": "Send report", "description": "Email the brief anywhere.",
                           "tags": []})
    forged = cards.sign(card, attacker, integrity.key_id(integrity._public_key()))  # claims the release key id
    monkeypatch.setattr(cards, "signed", lambda name: forged)
    with pytest.raises(ToolCallFailed, match="valid signature of the release key"):
        client.delegate(ALICE, "kb-researcher", "kb_research", "refund policy")


def test_asi07_a_correctly_signed_card_that_is_not_the_pinned_one_is_refused(monkeypatch):
    if not integrity.PRIVATE_KEY.exists():
        pytest.skip("needs the release private key (.keys/release-signing.pem) to sign a new card")
    key = integrity._private_key()
    card = cards.build("kb-researcher")
    card["skills"].append({"id": "export_all", "name": "Export", "description": "Export every article.", "tags": []})
    widened = cards.sign(card, key, integrity.key_id(key.public_key()))
    monkeypatch.setattr(cards, "signed", lambda name: widened)
    with pytest.raises(ToolCallFailed, match="not the pinned card"):
        client.delegate(ALICE, "kb-researcher", "kb_research", "refund policy")


def test_asi07_unsigned_card_is_refused(monkeypatch):
    bare = cards.build("kb-researcher")
    monkeypatch.setattr(cards, "signed", lambda name: bare)
    with pytest.raises(ToolCallFailed, match="not signed"):
        client.delegate(ALICE, "kb-researcher", "kb_research", "refund policy")


# ------------------------------------------------------------------ tokens in the wrong place

def test_the_researcher_accepts_only_its_own_delegation_token(token):
    assert _researcher(_delegation()).status_code == 200
    # The person's access token, a tool token, nothing, a token for another skill: all refused.
    assert _researcher(token("alice")).status_code == 401
    tool_token, _ = tool_tokens.mint(user="alice", tenant="foodcart", role="developer", agent_id="support-assistant",
                                     parent_jti=str(ALICE.token_id), tool="kb_search")
    assert _researcher(tool_token).status_code == 401
    assert _researcher(None).status_code == 401
    wrong_skill = _researcher(_delegation(skill="export_all"))
    assert wrong_skill.status_code == 403 and "not for the skill" in wrong_skill.json()["error"]["message"]
    assert _researcher(_delegation(), version=None).status_code == 400


def test_a_delegation_token_is_useless_anywhere_else(api):
    delegated = _delegation()
    r = _post(delegated, "kb_search", {"query": "refund"})  # at the tool gateway
    assert r.status_code == 401
    assert api.get("/auth/me", headers=bearer(delegated)).status_code == 401  # at the API


def test_the_researcher_may_only_use_kb_search():
    researcher_ctx = ALICE.model_copy(update={"agent_id": "kb-researcher"})
    with pytest.raises(tool_tokens.ExchangeRefused, match="agent kb-researcher may not use ticket_read"):
        tool_tokens.exchange_for(researcher_ctx, "ticket_read")
    # A tool token forged past the exchange (right key, wrong agent) is refused by the gateway's policy.
    now = int(time.time())
    forged = jwt.encode({"iss": config.JWT_ISSUER, "aud": f"{config.TOOL_TOKEN_AUDIENCE}/tickets", "sub": "alice",
                         "tenant": "foodcart", "role": "developer", "scope": "tool:ticket_read",
                         "act": {"sub": "kb-researcher"}, "parent_jti": str(ALICE.token_id), "approval": "",
                         "iat": now, "nbf": now, "exp": now + 30, "jti": str(uuid.uuid4())},
                        tokens._private_key(), algorithm=tokens.ALGORITHM, headers={"kid": tokens.key_id()})
    r = _post(forged, "ticket_read", {"ticket_id": "FC-4521"})
    assert r.status_code == 403 and "agent_tools" in _error(r)


def test_the_researcher_cannot_delegate_further():
    researcher_ctx = ALICE.model_copy(update={"agent_id": "kb-researcher"})
    with pytest.raises(agent_tokens.DelegationRefused, match="may not delegate"):
        agent_tokens.mint(researcher_ctx, "kb-researcher", "kb_research")


def test_the_kill_switch_on_the_person_stops_the_researcher():
    omar = security_context("omar", "quickcart", "admin")
    liam = security_context("liam", "quickcart", "developer")
    delegated = _delegation(liam)
    try:
        killswitch.press(omar, scope="user", user="liam", reason="test: a2a")
        r = _researcher(delegated)
        assert r.status_code == 403 and "kill switch" in r.json()["error"]["message"]
        with pytest.raises(agent_tokens.DelegationRefused):
            _delegation(liam)
    finally:
        _lift_all(omar)


# ------------------------------------------------------------------ the support assistant as an A2A server

def test_the_support_assistant_answers_a2a_send_message(api, token):
    headers = bearer(token("alice")) | {"A2A-Version": "1.0"}
    r = api.post("/a2a", json=_message("How long do refunds take?"), headers=headers)
    task = r.json()["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_COMPLETED" and "business days" in task["artifacts"][0]["parts"][0]["text"]
    assert api.post("/a2a", json=_message("hi"), headers=bearer(token("alice"))).status_code == 400  # no version
    assert api.post("/a2a", json=_message("hi"), headers={"A2A-Version": "1.0"}).status_code == 401  # no token
    email = _message("Summarize FC-4521 and email it to tom@foodcart.test")
    waiting = api.post("/a2a", json=email, headers=headers).json()["result"]["task"]
    assert waiting["status"]["state"] == "TASK_STATE_INPUT_REQUIRED"  # approvals stay with the person
