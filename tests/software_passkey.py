"""A passkey made in software: what the browser and the authenticator do when a page calls navigator.credentials, so
that tests can sign, and sign wrongly. A real one asks for a fingerprint or a PIN before every signature."""
from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from webauthn import base64url_to_bytes
from webauthn.helpers import bytes_to_base64url

PRESENT, VERIFIED, NEW_KEY = 0x01, 0x04, 0x40    # flags in the authenticator data: touched, PIN or finger, key included
PAGE = "http://localhost:8517"
MADE_BY_A_TEST = b"made by a test: "           # how every id begins, so that a later run can tell them from real ones


class SoftwarePasskey:
    """kind: ES256 (phones, security keys) or RS256 (Windows Hello)."""

    def __init__(self, kind: str = "ES256"):
        self.kind, self.id = kind, MADE_BY_A_TEST + secrets.token_bytes(16)
        self.key: Any = (ec.generate_private_key(ec.SECP256R1()) if kind == "ES256"
                         else rsa.generate_private_key(public_exponent=65537, key_size=2048))

    def _cose(self) -> bytes:
        n = self.key.public_key().public_numbers()
        if self.kind == "ES256":
            return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        return cbor2.dumps({1: 3, 3: -257, -1: n.n.to_bytes(256, "big"), -2: n.e.to_bytes(3, "big")})

    def _sign(self, data: bytes) -> bytes:
        if self.kind == "ES256":
            return self.key.sign(data, ec.ECDSA(hashes.SHA256()))
        return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())

    @staticmethod
    def _client_data(kind: str, challenge: str, origin: str, extra: dict) -> bytes:
        said = {"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": False}
        return json.dumps(said | extra).encode()

    @staticmethod
    def _authenticator_data(rp_id: str, flags: int, rest: bytes = b"") -> bytes:
        return hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + (0).to_bytes(4, "big") + rest

    def _credential(self, response: dict[str, bytes]) -> dict:
        me = bytes_to_base64url(self.id)
        return {"id": me, "rawId": me, "type": "public-key", "clientExtensionResults": {},
                "response": {k: bytes_to_base64url(v) for k, v in response.items()}}

    def create(self, options: dict, *, origin: str = PAGE, flags: int = PRESENT | VERIFIED, **client_data) -> dict:
        """navigator.credentials.create()"""
        key = bytes(16) + len(self.id).to_bytes(2, "big") + self.id + self._cose()
        made = {"fmt": "none", "attStmt": {},
                "authData": self._authenticator_data(options["rp"]["id"], flags | NEW_KEY, key)}
        return self._credential({"attestationObject": cbor2.dumps(made), "clientDataJSON": self._client_data(
            "webauthn.create", options["challenge"], origin, client_data)})

    def get(self, options: dict, *, origin: str = PAGE, rp_id: str | None = None, flags: int = PRESENT | VERIFIED,
            **client_data) -> dict:
        """navigator.credentials.get()"""
        client = self._client_data(client_data.pop("type", "webauthn.get"), options["challenge"], origin, client_data)
        data = self._authenticator_data(rp_id or options["rpId"], flags)
        return self._credential({"clientDataJSON": client, "authenticatorData": data,
                                 "signature": self._sign(data + hashlib.sha256(client).digest())})


def parts(credential: dict) -> tuple[bytes, bytes, bytes]:
    """The authenticator data, the client data and the signature of what get() returned."""
    r = credential["response"]
    return tuple(base64url_to_bytes(r[k]) for k in ("authenticatorData", "clientDataJSON", "signature"))
