"""A second opinion on uploaded text: a small local model that knows prompt injections (ADR 0030).

screening.py's own signals are word patterns, so an attack in other words or another language passes them. This
model reads each chunk and returns the probability that it is an injection. screening.score() counts it as one more
signal; a probability under INJECTION_MODEL_FLOOR is ignored.

INJECTION_MODEL=on uses Horizon-Labs/prompt-injection-guard-base (mmBERT, 0.3 billion parameters, Apache-2.0),
the 8-bit ONNX file, on the CPU: no key, and no text leaves the machine. Only its ONNX and JSON files are loaded,
never a pickle, and each is checked against the signed manifest first (services/integrity.py).

If the model can't run (not downloaded, not pinned, no onnxruntime), the upload goes on with the other signals and
the finding "injection_model_unavailable" counts the chunks it did not see. If a pinned file or the manifest itself
has changed, the upload is refused (INTEGRITY_MODE=enforce): somebody changed the model.

    python -m services.ingest.detector download        # the release named in RELEASES, into EMBEDDING_CACHE_DIR
    python -m services.integrity sign --pin-model      # pin those files, with INJECTION_MODEL=on
    python -m services.ingest.detector check FILE...   # the probability for each paragraph of a text file
"""
from __future__ import annotations

import argparse
import threading
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

import logfire

from services import config, log_privacy

# The release to download. A tag can move; the manifest pins the commit and every file's SHA-256.
RELEASES = {"Horizon-Labs/prompt-injection-guard-base": "v2.3.1"}
FILES = ["config.json", "tokenizer.json", "onnx/model_quantized.onnx"]
INJECTION = 1            # config.json, id2label: 0 SAFE, 1 INJECTION
WINDOW, STRIDE = 1024, 256   # tokens; a chunk is about 350, so most fit in one window
RETRY_SECONDS = 300      # after a load failure, how long to go on without the model before the next try
_retry = {"after": 0.0}
_loading = threading.Lock()


class DetectorRefused(RuntimeError):
    """The model's files failed their pinned checksums (INTEGRITY_MODE=enforce)."""


def _verified_folder() -> Path:
    from services import integrity

    model, folder = config.INJECTION_MODEL_NAME, None
    try:
        if model not in integrity.manifest().get("models", {}):
            raise RuntimeError(f"{model} has no pin in the signed manifest: run python -m services.ingest.detector "
                               "download, then python -m services.integrity sign --pin-model")
        folder = Path(config.INJECTION_MODEL_PATH) if config.INJECTION_MODEL_PATH else integrity.pinned_snapshot(
            model, config.EMBEDDING_CACHE_DIR)
        if not folder.is_dir():
            folder = integrity.download_pinned(model, config.EMBEDDING_CACHE_DIR)
        integrity.verify_model_folder(model, folder)
    except integrity.IntegrityError as exc:
        if integrity.enforcing():
            raise DetectorRefused(f"Refusing to load the injection detector: {exc}") from exc
        if folder is None:   # the manifest itself is broken: no pin to go by
            raise
        logfire.error("integrity: loading the injection detector anyway (INTEGRITY_MODE=warn): {problem}",
                      problem=log_privacy.safe_error(exc))
    return folder


@lru_cache(maxsize=1)
def _model() -> tuple[Any, Any]:
    import onnxruntime
    from tokenizers import Tokenizer

    folder = _verified_folder()
    tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
    tokenizer.no_padding()
    tokenizer.enable_truncation(WINDOW, stride=STRIDE)
    session = onnxruntime.InferenceSession(str(folder / "onnx" / "model_quantized.onnx"),
                                           providers=["CPUExecutionProvider"])
    return tokenizer, session


def probability(text: str) -> float:
    """How likely `text` is an injection, 0 to 1: the highest of its windows."""
    import numpy as np

    with _loading:   # lru_cache alone would let uploads that arrive together each load it, about 1 GB a time
        tokenizer, session = _model()
    wanted = {i.name for i in session.get_inputs()}
    first = tokenizer.encode(text)
    best = 0.0
    for window in (first, *first.overflowing):
        inputs = {"input_ids": window.ids, "attention_mask": window.attention_mask, "token_type_ids": window.type_ids}
        logits = session.run(None, {name: np.array([ids], dtype=np.int64)
                                    for name, ids in inputs.items() if name in wanted})[0][0]
        odds = np.exp(logits - logits.max())
        best = max(best, float(odds[INJECTION] / odds.sum()))
    return best


def score(text: str) -> float | None:
    """probability(), or None if the model can't run. Raises DetectorRefused if its files were changed."""
    if time.monotonic() < _retry["after"]:
        return None
    try:
        return probability(text)
    except DetectorRefused:
        raise
    except Exception as exc:   # noqa: BLE001 - no files, no onnxruntime, a bad model: the finding records the gap
        _retry["after"] = time.monotonic() + RETRY_SECONDS
        logfire.warn("injection detector unavailable: {error}", error=log_privacy.safe_error(exc))
        return None


# ------------------------------------------------------------------ commands

def download() -> Path:
    """The model's files into EMBEDDING_CACHE_DIR. Nothing is loaded."""
    from huggingface_hub import snapshot_download

    model = config.INJECTION_MODEL_NAME
    return Path(snapshot_download(repo_id=model, revision=RELEASES.get(model), cache_dir=config.EMBEDDING_CACHE_DIR,
                                  allow_patterns=FILES))


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m services.ingest.detector", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("download", help="fetch the model's files")
    checker = sub.add_parser("check", help="score each paragraph of a text file")
    checker.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args(argv)
    if args.command == "download":
        print(f"downloaded to {download()}\nnext: python -m services.integrity sign --pin-model")
        return
    for path in args.files:
        for paragraph in filter(str.strip, path.read_text(encoding="utf-8").split("\n\n")):
            print(f"{probability(paragraph):.3f}  {' '.join(paragraph.split())[:100]}")


if __name__ == "__main__":
    main()
