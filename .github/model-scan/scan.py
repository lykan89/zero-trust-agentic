"""Checks the model files the app loads, before a pin reaches main (.github/workflows/model-scan.yml, ADR 0030).

For every model in the signed manifest (manifests/release.json):
  1. only file types that cannot hold code are pinned (ONNX, JSON, text): no pickle, no Python;
  2. the pinned revision is downloaded and every file has its pinned SHA-256;
  3. ModelScan looks through the folder for code that would run when a model is loaded.

ModelScan reads pickles and the formats built on them (PyTorch, Keras, NumPy, joblib). It has no reader for ONNX and
skips those files, which is why step 1 is here: a file that ModelScan would have to clear can't be pinned at all.

    python .github/model-scan/scan.py
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_der_public_key, load_pem_public_key
from huggingface_hub import snapshot_download

ROOT = Path(__file__).resolve().parents[2]
SAFE_TYPES = {".onnx", ".json", ".txt"}


def verified_models() -> dict[str, dict]:
    folder = ROOT / "manifests"
    raw = (folder / "release.json").read_bytes()
    sig = json.loads((folder / "release.json.sig").read_text(encoding="utf-8"))
    # What is signed, as in services/integrity.py `statement`: the file's digest, or before ADR 0046 the file.
    digest = f"zta-release-manifest 2\nsha256 {hashlib.sha256(raw).hexdigest()}\n".encode()
    # The key that counts, when the variable names one (ADR 0046); until then the key file next to the manifest.
    trusted = os.environ.get("RELEASE_TRUSTED_KEY")
    key = (load_der_public_key(base64.b64decode(trusted)) if trusted
           else load_pem_public_key((folder / "release-signing.pub").read_bytes()))
    key.verify(base64.b64decode(sig["signature"]), digest if sig.get("format") == 2 else raw)
    return json.loads(raw)["models"]


def problems_with(pin: dict, folder: Path) -> list[str]:
    found = [] if pin["files"] else ["the pin names no file, so nothing would be checked"]
    for name, digest in sorted(pin["files"].items()):
        if Path(name).suffix not in SAFE_TYPES:
            found.append(f"{name}: this file type can hold code")
        elif not (folder / name).is_file():
            found.append(f"{name}: missing at the pinned revision")
        elif hashlib.sha256((folder / name).read_bytes()).hexdigest() != digest:
            found.append(f"{name}: not the pinned file")
    return found


def main() -> int:
    with tempfile.TemporaryDirectory() as downloads:
        return scan_all(downloads)


def scan_all(downloads: str) -> int:
    failed = False
    for model, pin in verified_models().items():
        # A folder of its own with real files: the download cache holds links, which ModelScan would not follow.
        folder = Path(downloads) / model.replace("/", "--")
        snapshot_download(pin["source"], revision=pin["revision"], local_dir=folder,
                          allow_patterns=sorted(pin["files"]))
        found = problems_with(pin, folder)
        # Exit codes: 0 nothing found, 1 issues, 2 the scan failed, 3 nothing it can read (all files are ONNX or JSON).
        scan = subprocess.run(["modelscan", "scan", "-p", str(folder), "--show-skipped"], check=False)   # noqa: S603,S607
        if scan.returncode not in (0, 3):
            found.append(f"ModelScan ended with {scan.returncode}")
        print(f"{'FAIL' if found else 'OK'}  {model} at {pin['revision'][:12]}: {len(pin['files'])} files")
        print("".join(f"      {line}\n" for line in found), end="", flush=True)
        failed = failed or bool(found)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
