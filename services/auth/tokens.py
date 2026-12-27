"""The app's own signing key: Ed25519 (alg EdDSA), for the short-lived tokens it uses inside.

People's access tokens come from Keycloak (services/auth/keycloak.py, ADR 0017). This key signs run tickets
(services/auth/tickets.py), tool tokens (RFC 8693 token exchange, services/auth/tool_tokens.py) and A2A delegation
tokens (services/auth/agent_tokens.py), issuer JWT_ISSUER ("zta-auth").

Why asymmetric: a process that only verifies those tokens needs the public key alone. Such a process (the API, the
researcher, the tool gateway and the MCP servers when each runs on its own, as in deploy/chart) sets JWT_PUBLIC_KEY_PATH
to a file with the public key: it then never reads the private key, and _private_key() refuses, so a compromised one
cannot mint a token for another tool, user or tenant. Of the deployed services only the token service holds the private
key (ADR 0037); tools that somebody starts on the server itself, such as services/eval, use it too. Verifiers pin the
algorithm (no "none", no HS256 with the public key). The public key is also at GET /.well-known/jwks.json;
`python -m services.auth.tokens public-key` prints it as PEM.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
from functools import lru_cache
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from services import config

ALGORITHM = "EdDSA"
LEEWAY_SECONDS = 10  # clock skew between machines


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class VerifyOnly(RuntimeError):
    """This process was given the public key only (JWT_PUBLIC_KEY_PATH): it may verify tokens, never sign them."""


def verify_only() -> bool:
    return bool(config.JWT_PUBLIC_KEY_PATH)


def _private_key() -> Ed25519PrivateKey:
    """The signing key. Refused in a verify-only process: it must not read, or create, a private key."""
    if verify_only():
        raise VerifyOnly("this process verifies tokens only (JWT_PUBLIC_KEY_PATH is set); it holds no signing key")
    return _load_private_key(config.JWT_PRIVATE_KEY_PATH)


@lru_cache(maxsize=2)
def _load_private_key(key_path: str) -> Ed25519PrivateKey:
    """Loads the signing key, or creates one on first start (a dev convenience: in the cloud the key comes from a
    Kubernetes Secret that only the API pod mounts)."""
    path = Path(key_path)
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


@lru_cache(maxsize=2)
def _load_public_key(key_path: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(Path(key_path).read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise RuntimeError(f"{key_path} is not an Ed25519 public key")
    return key


def public_key() -> Ed25519PublicKey:
    """The verification key: from JWT_PUBLIC_KEY_PATH in a verify-only process, else derived from the private key."""
    if verify_only():
        return _load_public_key(config.JWT_PUBLIC_KEY_PATH)
    return _private_key().public_key()


def public_pem() -> str:
    return public_key().public_bytes(serialization.Encoding.PEM,
                                     serialization.PublicFormat.SubjectPublicKeyInfo).decode()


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


if __name__ == "__main__":
    # python -m services.auth.tokens public-key > .keys/jwt-ed25519.pub   (for a verify-only process)
    if sys.argv[1:] != ["public-key"]:
        sys.exit("usage: python -m services.auth.tokens public-key")
    print(public_pem(), end="")
