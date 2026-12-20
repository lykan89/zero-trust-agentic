"""The API's own signing key: Ed25519 (alg EdDSA), for the tokens the API itself still issues.

People's access tokens come from Keycloak (services/auth/keycloak.py, ADR 0017). The API signs
only its internal, short-lived tokens with this key: tool tokens (RFC 8693 token exchange, services/auth/
tool_tokens.py) and A2A delegation tokens (services/auth/agent_tokens.py), issuer JWT_ISSUER ("zta-auth").

Why asymmetric: the tool gateway, the MCP servers and the researcher agent check those tokens with the public
key alone, from GET /.well-known/jwks.json. Verifiers pin the algorithm (no "none", no HS256 with the public key).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from functools import lru_cache
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from services import config

ALGORITHM = "EdDSA"
LEEWAY_SECONDS = 10  # clock skew between machines


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@lru_cache(maxsize=1)
def _private_key() -> Ed25519PrivateKey:
    """Loads the signing key, or creates one on first start (a dev convenience: in production the
    key comes from a secret store, and iteration 5 moves it to Vault)."""
    path = Path(config.JWT_PRIVATE_KEY_PATH)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        pem = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # owner-only where the OS supports it
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise RuntimeError(f"{path} is not an Ed25519 private key; delete it to create a new one")
    return key


def public_key() -> Ed25519PublicKey:
    return _private_key().public_key()


def _raw_public_key() -> bytes:
    return public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id() -> str:
    """RFC 7638 JWK thumbprint of the public key, so a verifier can pick the right key after a rotation."""
    jwk = {"crv": "Ed25519", "kty": "OKP", "x": _b64url(_raw_public_key())}
    return _b64url(hashlib.sha256(json.dumps(jwk, separators=(",", ":"), sort_keys=True).encode()).digest())


def jwks() -> dict:
    """The public key set, for anyone who verifies tokens."""
    return {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": _b64url(_raw_public_key()),
                      "kid": key_id(), "alg": ALGORITHM, "use": "sig"}]}
