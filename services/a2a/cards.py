"""Signed Agent Cards (iteration 8, A2A protocol 1.0, OWASP ASI07 insecure inter-agent communication).

An Agent Card says who an agent is, where it listens and what it can do. A client that trusts whatever card a
URL serves can be sent to an impostor (a changed URL), or talked into a skill it never approved. So each card:

1. is signed with the release key, the same Ed25519 key that signs manifests/release.json. The signature is a
   detached JWS (RFC 7515) over the card's canonical JSON (RFC 8785; our cards hold only strings, booleans,
   lists and objects, for which sorted keys and no whitespace is exactly that), in the card's "signatures"
   list as A2A 1.0 defines it: {"protected": <base64url header>, "signature": <base64url>};
2. is pinned: the release manifest records the SHA-256 of each card (without its signatures) and its URL.
   Before every delegation the support assistant fetches the card, checks the signature, the pin, the URL
   and the skill, and refuses on any difference (services/a2a/client.py).

The signed cards are written with the manifest (services/release_signing.py) into manifests/agent-cards/ and served
from there as they are: an agent never signs its own card at run time, so it never holds the release key.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from services import config

PROTOCOL_VERSION = "1.0"
CARD_PATH = "/.well-known/agent-card.json"
CARD_DIR = config.REPO_ROOT / "manifests" / "agent-cards"
RESEARCHER_URL_DEFAULT = "http://127.0.0.1:8520/a2a"


class CardRefused(Exception):
    """The card is not the one this release trusts: bad or missing signature, not the pinned card, wrong URL."""


def researcher_url() -> str:
    return config.env("A2A_WEB_RESEARCHER_URL") or RESEARCHER_URL_DEFAULT


def _bearer(audience: str) -> dict[str, Any]:
    return {"bearer": {"httpAuthSecurityScheme": {
        "scheme": "Bearer", "bearerFormat": "JWT",
        "description": f"An Ed25519 JWT from this deployment's token service with aud {audience}."}}}


def build(name: str) -> dict[str, Any]:
    """The card of one of our agents, without signatures."""
    common = {"version": "8.0.0", "capabilities": {"streaming": False, "pushNotifications": False,
                                                   "extendedAgentCard": False},
              "defaultInputModes": ["text/plain"], "defaultOutputModes": ["text/plain"],
              "securityRequirements": [{"schemes": {"bearer": {"list": []}}}],
              "provider": {"organization": "zero-trust-agentic", "url": config.API_URL}}
    if name == "support-assistant":
        return common | {
            "name": "support-assistant",
            "description": "Answers support questions for one organisation: knowledge base, tickets, approved "
                           "email. Acts only for the person whose access token it gets.",
            "supportedInterfaces": [{"url": f"{config.API_URL.rstrip('/')}/a2a", "protocolBinding": "JSONRPC",
                                     "protocolVersion": PROTOCOL_VERSION}],
            "securitySchemes": _bearer(config.JWT_AUDIENCE),
            "skills": [{"id": "support", "name": "Support questions",
                        "description": "Answer a question about the organisation's tickets and knowledge base.",
                        "tags": ["support"], "examples": ["How long do refunds take?"]}],
        }
    if name == "web-researcher":
        return common | {
            "name": "web-researcher",
            "description": "Answers one question from the public web: a short brief from at most three pages, with "
                           "a numbered list of them. Only the question leaves the organisation. Not verified.",
            "supportedInterfaces": [{"url": researcher_url(), "protocolBinding": "JSONRPC",
                                     "protocolVersion": PROTOCOL_VERSION}],
            "securitySchemes": _bearer("zta-agents/web-researcher"),
            "skills": [{"id": "web_research", "name": "Web research",
                        "description": "Search the public web once for a question and summarise what the pages say.",
                        "tags": ["web", "read-only"], "examples": ["How does Redis append-only persistence work?"]}],
        }
    raise KeyError(name)


AGENTS = ("support-assistant", "web-researcher")


def canonical(card: dict[str, Any]) -> bytes:
    """RFC 8785 form of the card without its signatures."""
    body = {k: v for k, v in card.items() if k != "signatures"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(card: dict[str, Any]) -> str:
    import hashlib

    return hashlib.sha256(canonical(card)).hexdigest()


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _protected(kid: str) -> str:
    return _b64(json.dumps({"alg": "EdDSA", "typ": "JOSE", "kid": kid}, separators=(",", ":")).encode())


def signing_input(card: dict[str, Any], kid: str) -> bytes:
    """The bytes the release key signs for this card (RFC 7515)."""
    return f"{_protected(kid)}.{_b64(canonical(card))}".encode()


def with_signature(card: dict[str, Any], kid: str, signature: bytes) -> dict[str, Any]:
    return {**{k: v for k, v in card.items() if k != "signatures"},
            "signatures": [{"protected": _protected(kid), "signature": _b64(signature)}]}


def sign(card: dict[str, Any], key: Ed25519PrivateKey, kid: str) -> dict[str, Any]:
    return with_signature(card, kid, key.sign(signing_input(card, kid)))


def verify(card: dict[str, Any], key: Ed25519PublicKey, kid: str) -> None:
    """Raises CardRefused unless a signature on the card is the release key's, over this exact card."""
    signatures = card.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise CardRefused("the Agent Card is not signed")
    payload = _b64(canonical(card))
    for entry in signatures:
        try:
            header = json.loads(_unb64(entry["protected"]))
            if header.get("alg") != "EdDSA" or header.get("kid") != kid:
                continue
            key.verify(_unb64(entry["signature"]), f"{entry['protected']}.{payload}".encode())
            return
        except (InvalidSignature, KeyError, TypeError, ValueError):
            continue
    raise CardRefused("no signature on the Agent Card is a valid signature of the release key")


def path(name: str) -> Path:
    return CARD_DIR / f"{name}.json"


def signed(name: str) -> dict[str, Any]:
    """The signed card as released (what the agent serves)."""
    return json.loads(path(name).read_text(encoding="utf-8"))
