"""Sign a release with the key in AWS KMS (ADR 0046): the steps of .github/workflows/sign-release.yml.

A key in a file can be copied. The one in AWS KMS can't: AWS signs, and hands out the public half only. So signing is
split over jobs that hold as little as possible:

    build      the commit's own code, no rights: what its prompts, tools, cards and models are
    messages   main's code, no rights: checks that, says what changes, and writes down the few bytes to sign
    (aws kms sign, for each message: the only job with a right to anything, after a person's approval. It runs no
     code of this repository and no Python package.)
    finish     main's code, no rights: checks each signature and writes the signed files

Every step reads and writes in one folder with fixed names, signing/ next to services/. No path is given to it (B-266).

A signature is worth nothing by itself: the files still have to be committed, reviewed and merged, and every copy of
the app checks them again. `python -m services.integrity sign` goes the same way with the key in .keys/.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from services import ai_bom, config, integrity
from services.a2a import cards

MAX_MESSAGE = 4096   # AWS KMS signs at most this many bytes with Ed25519
MAX_LINES = 200      # of changes, in the summary a person reads before approving
MANIFEST = "release.json"
WORK = config.REPO_ROOT / "signing"   # release.json, messages.json, summary.md, signatures.json and signed/


class ReleaseRefused(Exception):
    """This release can't be signed, or a signature on it is missing or wrong."""


def _card_file(name: str) -> str:
    return f"agent-cards/{name}.json"


def unsigned(pin_model: bool = False) -> dict[str, Any]:
    """What the code in this folder is: the manifest and the Agent Cards, without signatures."""
    return {"manifest": integrity.build(pin_model), "cards": {name: cards.build(name) for name in cards.AGENTS}}


def _checked(release: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """(manifest, cards). They come from a commit's own code, so nothing about them is taken for granted: a name
    becomes a file name, and the manifest has to pin exactly the cards that get signed with it."""
    if not isinstance(release, dict) or set(release) != {"manifest", "cards"}:
        raise ReleaseRefused("a release has a manifest and cards, and nothing else")
    manifest, found = release["manifest"], release["cards"]
    pins = manifest.get("agents") if isinstance(manifest, dict) else None
    if not isinstance(pins, dict) or not isinstance(found, dict) or set(pins) != set(found):
        raise ReleaseRefused("the manifest does not pin the Agent Cards that come with it")
    for name, card in found.items():
        if not re.fullmatch(r"[a-z0-9-]{1,60}", name):
            raise ReleaseRefused("an agent's name may hold small letters, digits and hyphens")
        try:
            fits = pins[name] == {"url": integrity.card_url(card), "card_sha256": cards.digest(card)}
        except (AttributeError, IndexError, KeyError, TypeError) as exc:
            raise ReleaseRefused(f"the Agent Card {name} is not one") from exc
        if not fits:
            raise ReleaseRefused(f"the manifest pins another Agent Card for {name}")
    return manifest, found


def messages(release: Any, kid: str) -> dict[str, bytes]:
    """The bytes to sign for each file. A manifest grows with every tool and model, so its digest is signed."""
    manifest, found = _checked(release)
    out = {MANIFEST: integrity.statement(integrity.as_file(manifest)),
           **{_card_file(name): cards.signing_input(card, kid) for name, card in found.items()}}
    for name, message in out.items():
        if len(message) > MAX_MESSAGE:
            raise ReleaseRefused(f"{name}: {len(message)} bytes to sign, and AWS KMS takes {MAX_MESSAGE}")
    return out


def finish(release: Any, signatures: dict[str, str], key: Ed25519PublicKey) -> dict[str, bytes]:
    """The signed files and the AI bill of materials, {name under manifests/: content}, when every signature is the
    key's."""
    kid = integrity.key_id(key)
    manifest, found = _checked(release)
    for name, message in messages(release, kid).items():
        try:
            key.verify(base64.b64decode(signatures[name], validate=True), message)
        except (InvalidSignature, KeyError, TypeError, binascii.Error) as exc:
            raise ReleaseRefused(f"{name}: no valid signature of the release key {kid}") from exc
    sig = {"alg": "Ed25519", "format": 2, "key_id": kid,
           "signed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "signature": signatures[MANIFEST]}
    files = {
        MANIFEST: integrity.as_file(manifest),
        "release.json.sig": (json.dumps(sig, indent=2) + "\n").encode(),
        "release-signing.pub": key.public_bytes(serialization.Encoding.PEM,
                                                serialization.PublicFormat.SubjectPublicKeyInfo),
    }
    for name, card in found.items():
        signed = cards.with_signature(card, kid, base64.b64decode(signatures[_card_file(name)]))
        files[_card_file(name)] = (json.dumps(signed, indent=2, sort_keys=True) + "\n").encode()
    files[ai_bom.FILE] = ai_bom.as_file(ai_bom.build(manifest, sig))   # not signed: anybody can make it again
    return files


def write(files: dict[str, bytes], folder: Path) -> None:
    for name, content in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


# ------------------------------------------------------------------ what the person who approves reads

def _flat(value: Any, path: str = "") -> dict[str, str]:
    if isinstance(value, dict) and value:
        return {k: v for name, inner in value.items()
                for k, v in _flat(inner, f"{path} / {name}" if path else str(name)).items()}
    return {path: value if isinstance(value, str) else json.dumps(value)}


def changes(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    old, new = _flat(before), _flat(after)

    def short(value: str) -> str:
        return value[:12] if re.fullmatch(r"[0-9a-f]{40,64}", value) else value

    lines = [f"added    {k}: {short(new[k])}" for k in sorted(new.keys() - old.keys())]
    lines += [f"removed  {k}: {short(old[k])}" for k in sorted(old.keys() - new.keys())]
    lines += [f"changed  {k}: {short(old[k])} -> {short(new[k])}"
              for k in sorted(old.keys() & new.keys()) if old[k] != new[k]]
    return lines


def summary(before: dict[str, Any], after: dict[str, Any]) -> str:
    """Markdown for the run's page. The names come from the commit: they can't leave the code block or hide a line."""
    found = changes(before, after)
    clean = ["".join(c if c.isascii() and c.isprintable() and c != "`" else "?" for c in line)
             for line in found[:MAX_LINES]]
    shown = [line if len(line) <= 250 else line[:250] + " ... (cut)" for line in clean]
    if len(found) > MAX_LINES:
        shown.append(f"... and {len(found) - MAX_LINES} more. Look at the commit before you approve this.")
    return "\n".join(["Against the manifest on main:", "", "```",
                      *(shown or ["nothing changes: the same release, signed again"]), "```", ""])


# ------------------------------------------------------------------ the workflow's commands

def _read(name: str) -> Any:
    try:
        return json.loads((WORK / name).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ReleaseRefused(f"{WORK.name}/{name} is missing") from exc
    except ValueError as exc:
        raise ReleaseRefused(f"{WORK.name}/{name} is not JSON") from exc


def _run(command: str, pin_model: bool) -> None:
    WORK.mkdir(exist_ok=True)
    if command == "build":
        (WORK / MANIFEST).write_text(json.dumps(unsigned(pin_model)), encoding="utf-8")
        return
    key, release = integrity.trusted_key(), _read(MANIFEST)
    if key is None:
        raise ReleaseRefused("RELEASE_TRUSTED_KEY is empty: it names the key that has to sign "
                             "(terraform -chdir=infra/persistent output -raw release_public_key)")
    if command == "messages":
        said = {name: base64.b64encode(m).decode() for name, m in messages(release, integrity.key_id(key)).items()}
        (WORK / "messages.json").write_text(json.dumps(said), encoding="utf-8")
        before = json.loads(integrity.MANIFEST.read_text(encoding="utf-8"))
        (WORK / "summary.md").write_text(summary(before, release["manifest"]), encoding="utf-8")
        return
    write(finish(release, _read("signatures.json"), key), WORK / "signed")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m services.release_signing", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="what this folder's code is, unsigned: release.json")
    build.add_argument("--pin-model", action="store_true", help="also hash the files of the local models")
    sub.add_parser("messages", help="the bytes to sign, and what changes: messages.json and summary.md")
    sub.add_parser("finish", help="check signatures.json and write the signed files: signed/")
    args = parser.parse_args(argv)
    try:
        _run(args.command, getattr(args, "pin_model", False))
    except ReleaseRefused as exc:
        raise SystemExit(f"Not signed: {exc}") from exc


if __name__ == "__main__":
    main()
