"""Signed release manifest (iteration 6, closes F11 and F13; OWASP ASI04 agentic supply chain).

What the agent is told and what it runs are pinned in one file, manifests/release.json, signed with an
Ed25519 release key (manifests/release.json.sig). The public key is manifests/release-signing.pub; the private
key is in AWS KMS (ADR 0046), or, for a key of your own, in .keys/release-signing.pem (git-ignored). The manifest pins:

- prompts: SHA-256 of each prompt template (react system prompt, plan-mode planner and quarantine prompts,
  the web-researcher's prompt). supervisor.open_run checks them before every run; a changed prompt stops the
  run (status "integrity"). The researcher checks its own before each model call and refuses the task.
- agent_tools: SHA-256 of each tool as the model sees it (name, description, JSON schema). The planner only
  offers tools whose definition matches; a changed description is withheld from the model.
- mcp_tools: SHA-256 of each tool server's tools/list entry. The gateway refuses calls to a tool whose served
  definition changed (services/gateway/manifests.py).
- models: the source repository, revision and the SHA-256 of every file of the local models: embeddings, the
  reranker (KB_RERANK) and the injection detector (INJECTION_MODEL). services/kb/embeddings.py, services/kb/rerank.py
  and services/ingest/detector.py verify them before loading and refuse a file that fails its checksum.
- agents (iteration 8): each A2A Agent Card's SHA-256 and URL. `sign` also signs the cards themselves
  (manifests/agent-cards/); the support assistant checks a card's signature and pin before it delegates.

The signature is checked first: a manifest edited without the private key is refused as a whole. Whoever can also
replace the public key would pass that, so RELEASE_TRUSTED_KEY says which key it has to be. On AWS every pod gets it
from Terraform, which asks AWS KMS.

    python -m services.integrity verify        # check everything, exit 1 on any problem
    python -m services.integrity sign          # after an intended prompt or tool change: re-pin and re-sign
    python -m services.integrity sign --pin-model   # also re-hash the local models' files
    python -m services.integrity keygen        # a new release key pair (every copy then needs the new .pub)

INTEGRITY_MODE=enforce (default) refuses; warn logs and audits, then carries on (for development only).
`sign` needs the private key in .keys/. With the key in AWS KMS nobody has that file, and the workflow sign-release
signs instead (services/release_signing.py). See docs/adr/0013 and docs/adr/0046.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import contextlib
import hashlib
import importlib
import json
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any

import logfire
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from services import config

MANIFEST_DIR = config.REPO_ROOT / "manifests"
MANIFEST = MANIFEST_DIR / "release.json"
SIGNATURE = MANIFEST_DIR / "release.json.sig"
PUBLIC_KEY = Path(config.env("RELEASE_PUBLIC_KEY") or MANIFEST_DIR / "release-signing.pub")
PRIVATE_KEY = config.REPO_ROOT / ".keys" / "release-signing.pem"

# Which prompt template each run mode depends on: (module, attribute). Read at check time, so a change in
# memory (an attacker's monkeypatch, a hot reload) is seen as well as a change on disk.
PROMPTS: dict[str, tuple[str, str]] = {
    "react.system": ("services.agent.graph", "SYSTEM_PROMPT"),
    "plan.planner": ("services.agent.plan", "PLANNER_PROMPT"),
    "plan.quarantine": ("services.agent.plan", "QUARANTINE_PROMPT"),
    "a2a.researcher": ("services.a2a.researcher", "RESEARCH_PROMPT"),   # the web-researcher agent's own model
}
MODE_PROMPTS = {"react": ("react.system",), "plan": ("plan.planner", "plan.quarantine"),
                "researcher": ("a2a.researcher",)}

# Where fastembed gets a local embedding model: BAAI/bge-small-en-v1.5 is served as the quantised ONNX export
# Qdrant/bge-small-en-v1.5-onnx-Q.
MODEL_SOURCES = {name: model.source for name, model in config.LOCAL_MODELS.items()}


class IntegrityError(RuntimeError):
    """A pinned item does not match the signed manifest, or the manifest's signature is bad."""


def enforcing() -> bool:
    return config.env("INTEGRITY_MODE", "enforce").strip().lower() != "warn"


def sha256(data: bytes | str) -> str:
    return hashlib.sha256(data.encode() if isinstance(data, str) else data).hexdigest()


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


# ------------------------------------------------------------------ the signed manifest

def trusted_key() -> Ed25519PublicKey | None:
    """The key RELEASE_TRUSTED_KEY names (base64, as AWS KMS writes a public key), or None when it names none."""
    text = config.env("RELEASE_TRUSTED_KEY")
    if not text:
        return None
    try:
        key = serialization.load_der_public_key(base64.b64decode(text, validate=True))
    except ValueError as exc:
        raise IntegrityError("RELEASE_TRUSTED_KEY is not a public key") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise IntegrityError("RELEASE_TRUSTED_KEY is not an Ed25519 public key")
    return key


def _public_key() -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(PUBLIC_KEY.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise IntegrityError(f"{PUBLIC_KEY.name} is not an Ed25519 public key")
    trusted = trusted_key()
    if trusted is not None and trusted != key:
        raise IntegrityError(f"manifests/{PUBLIC_KEY.name} is key {key_id(key)}, and this system trusts only "
                             f"{key_id(trusted)} (RELEASE_TRUSTED_KEY)")
    return key


def as_file(body: dict[str, Any]) -> bytes:
    """The manifest as manifests/release.json holds it."""
    return (json.dumps(body, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()


def statement(raw: bytes) -> bytes:
    """What the release key signs for a manifest: a short line with its digest, because AWS KMS signs at most 4,096
    bytes (B-203). The first line keeps it apart from everything else this key signs (Agent Cards)."""
    return b"zta-release-manifest 2\nsha256 " + sha256(raw).encode() + b"\n"


def key_id(key: Ed25519PublicKey) -> str:
    raw = key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sha256(raw)[:16]


def _stamp() -> tuple:
    return (config.env("RELEASE_TRUSTED_KEY"),
            *((p.stat().st_mtime_ns, p.stat().st_size) if p.exists() else None
              for p in (MANIFEST, SIGNATURE, PUBLIC_KEY)))


@lru_cache(maxsize=4)
def _load(stamp: tuple) -> dict[str, Any]:
    for path in (MANIFEST, SIGNATURE, PUBLIC_KEY):
        if not path.exists():
            raise IntegrityError(f"manifests/{path.name} is missing")
    raw = MANIFEST.read_bytes()
    sig = json.loads(SIGNATURE.read_text(encoding="utf-8"))
    key = _public_key()
    if sig.get("key_id") != key_id(key):
        raise IntegrityError(f"the manifest was signed with key {sig.get('key_id')}, not the release key "
                             f"{key_id(key)}")
    signed = {1: raw, 2: statement(raw)}.get(sig.get("format", 1))   # 1: before ADR 0046, over the whole file
    if signed is None:
        raise IntegrityError(f"the manifest's signature has the format {sig['format']}, which this version can't read")
    try:
        key.verify(base64.b64decode(sig["signature"]), signed)
    except (InvalidSignature, KeyError, ValueError) as exc:
        raise IntegrityError("the manifest's signature is not valid: it was changed after signing") from exc
    return json.loads(raw)


def manifest() -> dict[str, Any]:
    """The verified manifest. Raises IntegrityError when it is missing or its signature fails."""
    return _load(_stamp())


def _report(kind: str, problem: str, **detail: Any) -> None:
    logfire.error("integrity: {kind}: {problem}", kind=kind, problem=problem, **detail)


# ------------------------------------------------------------------ prompts

def prompt_text(name: str) -> str:
    module, attribute = PROMPTS[name]
    return getattr(importlib.import_module(module), attribute)


def prompt_problems(mode: str) -> list[str]:
    """What is wrong with the prompts this run mode uses ([] when all match the signed manifest)."""
    try:
        pinned = manifest()["prompts"]
    except IntegrityError as exc:
        return [str(exc)]
    problems = []
    for name in MODE_PROMPTS.get(mode, ()):
        if pinned.get(name) != sha256(prompt_text(name)):
            problems.append(f"the {name} prompt does not match the signed manifest")
    return problems


# ------------------------------------------------------------------ the model's tool definitions

def agent_tool_digest(tool) -> str:
    from langchain_core.utils.function_calling import convert_to_openai_tool

    return sha256(canonical(convert_to_openai_tool(tool)))


def trusted_tools(tools: list) -> tuple[list, dict[str, str]]:
    """(tools whose definition matches the manifest, {withheld tool: why}). In warn mode nothing is withheld."""
    try:
        pinned = manifest()["agent_tools"]
    except IntegrityError as exc:
        withheld = {t.name: str(exc) for t in tools}
    else:
        withheld = {t.name: f"the definition of {t.name} the model would see does not match the signed manifest"
                    for t in tools if pinned.get(t.name) != agent_tool_digest(t)}
    for name, why in withheld.items():
        _report("agent_tool", why, tool=name)
    if withheld and not enforcing():
        return list(tools), {}
    return [t for t in tools if t.name not in withheld], withheld


def mcp_pins(server: str) -> dict[str, str]:
    return dict(manifest()["mcp_tools"].get(server, {}))


# ------------------------------------------------------------------ model files (F13)

def model_pin(model: str) -> dict[str, Any]:
    pins = manifest().get("models", {})
    if model not in pins:
        raise IntegrityError(f"the model {model!r} has no pin in the signed manifest "
                             "(python -m services.integrity sign --pin-model)")
    return pins[model]


def pinned_snapshot(model: str, cache_dir: str) -> Path:
    """Where fastembed (huggingface_hub) keeps the pinned revision of the model."""
    pin = model_pin(model)
    return Path(cache_dir) / f"models--{pin['source'].replace('/', '--')}" / "snapshots" / pin["revision"]


def verify_model_folder(model: str, folder: Path) -> None:
    """Every pinned file is there with its pinned SHA-256; raises IntegrityError naming the first bad file."""
    pin = model_pin(model)
    for name, digest in sorted(pin["files"].items()):
        path = folder / name
        if not path.is_file():
            raise IntegrityError(f"model file {name} is missing from {folder}")
        got = file_sha256(path)
        if got != digest:
            raise IntegrityError(f"model file {name} failed its checksum (pinned {digest[:12]}, found {got[:12]}): "
                                 "the model was changed after it was pinned")


def download_pinned(model: str, cache_dir: str) -> Path:
    """First run: fetch exactly the pinned revision's pinned files (nothing is loaded before the check)."""
    from huggingface_hub import snapshot_download

    pin = model_pin(model)
    return Path(snapshot_download(repo_id=pin["source"], revision=pin["revision"], cache_dir=cache_dir,
                                  allow_patterns=sorted(pin["files"])))


# ------------------------------------------------------------------ building and signing a release

@contextlib.asynccontextmanager
async def _running(app):
    async with app.router.lifespan_context(app):
        yield app


async def _served_mcp_tools() -> dict[str, dict[str, str]]:
    from services import mcp_servers
    from services.gateway import manifests

    out: dict[str, dict[str, str]] = {}
    for server in mcp_servers.SERVERS.values():
        # A fresh app per server: entering and leaving the lifespan of the shared one (the gateway's) would
        # shut down its session manager for good.
        async with _running(importlib.import_module(server.module).http_app()) as app:
            served = await manifests.fetch_in_process(app)
        out[server.name] = {name: manifests.tool_digest(tool) for name, tool in sorted(served.items())}
    return out


def _model_entry(model: str, folder: Path) -> dict[str, Any]:
    revision = folder.name
    # Every file, sub-folders included (the reranker keeps its model in onnx/model.onnx), as a / path.
    files = {p.relative_to(folder).as_posix(): file_sha256(p) for p in sorted(folder.rglob("*")) if p.is_file()}
    return {"source": MODEL_SOURCES.get(model, model), "revision": revision, "files": files}


def _local_model_folder(model: str | None = None, path: str | None = None) -> Path:
    model = model or config.EMBEDDING_MODEL
    path = config.EMBEDDING_MODEL_PATH if path is None else path
    if path:
        return Path(path)
    source = MODEL_SOURCES.get(model, model)
    snapshots = Path(config.EMBEDDING_CACHE_DIR) / f"models--{source.replace('/', '--')}" / "snapshots"
    found = sorted(snapshots.iterdir()) if snapshots.is_dir() else []
    if len(found) != 1:
        raise SystemExit(f"expected one downloaded revision under {snapshots}, found {len(found)}. To fetch a model: "
                         "python -m services.kb.embeddings download (or services.kb.rerank, services.ingest.detector)")
    return found[0]


def build(pin_model: bool = False) -> dict[str, Any]:
    from services.agent.tools import TOOLS

    previous: dict[str, Any] = json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {}
    models = dict(previous.get("models", {}))
    if pin_model and config.EMBEDDING_PROVIDER == "local":
        models[config.EMBEDDING_MODEL] = _model_entry(config.EMBEDDING_MODEL, _local_model_folder())
    if pin_model and (config.KB_RERANK or config.KB_RERANK_MODEL_PATH):   # pin it before switching it on
        models[config.KB_RERANK_MODEL] = _model_entry(
            config.KB_RERANK_MODEL, _local_model_folder(config.KB_RERANK_MODEL, config.KB_RERANK_MODEL_PATH))
    if pin_model and (config.INJECTION_MODEL or config.INJECTION_MODEL_PATH):
        models[config.INJECTION_MODEL_NAME] = _model_entry(
            config.INJECTION_MODEL_NAME, _local_model_folder(config.INJECTION_MODEL_NAME, config.INJECTION_MODEL_PATH))
    return {
        "format": 1,
        "note": "Signed release manifest. Do not edit: change the code, then run python -m services.integrity sign.",
        "prompts": {name: sha256(prompt_text(name)) for name in sorted(PROMPTS)},
        "agent_tools": {t.name: agent_tool_digest(t) for t in sorted(TOOLS, key=lambda t: t.name)},
        "mcp_tools": asyncio.run(_served_mcp_tools()),
        "models": models,
        "agents": {name: {"url": card_url(card), "card_sha256": _cards().digest(card)}
                   for name, card in ((n, _cards().build(n)) for n in _cards().AGENTS)},
    }


def _cards():
    from services.a2a import cards

    return cards


def card_url(card: dict[str, Any]) -> str:
    return str(card["supportedInterfaces"][0]["url"])


def _private_key() -> Ed25519PrivateKey:
    if not PRIVATE_KEY.exists():
        raise SystemExit(f"No release private key at {PRIVATE_KEY}. Only the machine that makes releases has it. "
                         "If the key is in AWS KMS, sign with the workflow sign-release (infra/README.md, \"The "
                         "release key\"). To start a new key pair instead: python -m services.integrity keygen")
    key = serialization.load_pem_private_key(PRIVATE_KEY.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit(f"{PRIVATE_KEY} is not an Ed25519 private key")
    return key


def sign(body: dict[str, Any]) -> None:
    """With the private key in .keys/. The key in AWS KMS signs in the workflow sign-release instead."""
    from services import release_signing

    key = _private_key()
    if key_id(key.public_key()) != key_id(_public_key()):
        raise SystemExit(f"{PRIVATE_KEY.name} does not belong to {PUBLIC_KEY.name}. With the release key in AWS KMS "
                         "only the workflow sign-release can sign (docs/adr/0046).")
    release = {"manifest": body, "cards": {name: _cards().build(name) for name in _cards().AGENTS}}
    signatures = {name: base64.b64encode(key.sign(message)).decode()
                  for name, message in release_signing.messages(release, key_id(key.public_key())).items()}
    release_signing.write(release_signing.finish(release, signatures, key.public_key()), MANIFEST_DIR)
    _load.cache_clear()


def keygen() -> None:
    key = Ed25519PrivateKey.generate()
    PRIVATE_KEY.parent.mkdir(exist_ok=True)
    PRIVATE_KEY.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    with contextlib.suppress(OSError):
        PRIVATE_KEY.chmod(0o600)
    MANIFEST_DIR.mkdir(exist_ok=True)
    PUBLIC_KEY.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                         serialization.PublicFormat.SubjectPublicKeyInfo))
    print(f"new release key {key_id(key.public_key())}: private {PRIVATE_KEY}, public {PUBLIC_KEY}")


def _tool_problems(m: dict[str, Any]) -> list[str]:
    from services.agent.tools import TOOLS

    problems = [f"agent tool {t.name}: definition changed" for t in TOOLS
                if m["agent_tools"].get(t.name) != agent_tool_digest(t)]
    served = asyncio.run(_served_mcp_tools())
    for server, pins in m["mcp_tools"].items():
        got = served.get(server, {})
        problems += [f"MCP {server}/{name}: definition changed" for name in pins if got.get(name) != pins[name]]
        problems += [f"MCP {server}/{name}: not in the manifest" for name in got.keys() - pins.keys()]
    return problems + [f"MCP server {server}: not in the manifest" for server in served.keys() - m["mcp_tools"].keys()]


def _card_problems(m: dict[str, Any]) -> list[str]:
    cards, problems = _cards(), []
    for name in cards.AGENTS:
        try:
            card = cards.signed(name)
            cards.verify(card, _public_key(), key_id(_public_key()))
            if cards.digest(card) != m.get("agents", {}).get(name, {}).get("card_sha256"):
                problems.append(f"Agent Card {name}: not the pinned card")
        except (OSError, ValueError, cards.CardRefused) as exc:
            problems.append(f"Agent Card {name}: {exc}")
    return problems


def _model_problems(m: dict[str, Any]) -> list[str]:
    """The files of the local models that are switched on, as far as they are on this machine."""
    models = [("", config.EMBEDDING_MODEL, config.EMBEDDING_MODEL_PATH)] if config.EMBEDDING_PROVIDER == "local" else []
    models += [(label, model, path) for label, on, model, path in (
        ("reranker: ", config.KB_RERANK, config.KB_RERANK_MODEL, config.KB_RERANK_MODEL_PATH),
        ("injection detector: ", config.INJECTION_MODEL, config.INJECTION_MODEL_NAME, config.INJECTION_MODEL_PATH))
        if on and model in m.get("models", {})]   # without a pin it is never loaded
    problems = []
    for label, model, path in models:
        try:
            folder = Path(path) if path else pinned_snapshot(model, config.EMBEDDING_CACHE_DIR)
            if folder.exists():
                verify_model_folder(model, folder)
        except IntegrityError as exc:
            problems.append(f"{label}{exc}")
    return problems


def verify_all() -> list[str]:
    """Every problem, in words ([] when the release matches its signed manifest)."""
    try:
        m = manifest()
    except IntegrityError as exc:
        return [str(exc)]
    prompts = [p for mode in MODE_PROMPTS for p in prompt_problems(mode)]
    return prompts + _tool_problems(m) + _card_problems(m) + _model_problems(m)


def status() -> dict[str, Any]:
    """For GET /health: is the manifest valid, and which key signed it."""
    try:
        m = manifest()
    except IntegrityError as exc:
        return {"manifest": "invalid", "problem": str(exc), "mode": "enforce" if enforcing() else "warn"}
    return {"manifest": "ok", "key_id": key_id(_public_key()), "prompts": len(m["prompts"]),
            "tools": len(m["agent_tools"]), "models": sorted(m.get("models", {})),
            "mode": "enforce" if enforcing() else "warn"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m services.integrity", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("verify", help="check the release against its signed manifest")
    signer = sub.add_parser("sign", help="pin the current prompts and tools and sign a new manifest")
    signer.add_argument("--pin-model", action="store_true",
                        help="also hash the files of the local models that are switched on")
    sub.add_parser("keygen", help="create a new release key pair")
    args = parser.parse_args(argv)
    if args.command == "keygen":
        keygen()
        return 0
    if args.command == "sign":
        sign(build(pin_model=args.pin_model))
        print(f"signed {MANIFEST.relative_to(config.REPO_ROOT)} with key {key_id(_public_key())}")
        return 0
    problems = verify_all()
    for p in problems:
        print("FAIL", p)
    if not problems:
        print(f"OK: manifest signed by {key_id(_public_key())}; prompts, tools and model files match")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
