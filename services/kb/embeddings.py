"""Text embeddings for knowledge base search.

EMBEDDING_PROVIDER=local (default): a small open model (BAAI/bge-small-en-v1.5, 384 dims)
run on this machine's CPU with fastembed (ONNX Runtime). No key, no cost, and no article
text leaves the machine. The model (~67 MB) downloads once into EMBEDDING_CACHE_DIR;
EMBEDDING_MODEL_PATH loads it from a folder instead, for machines with no internet.
EMBEDDING_PROVIDER=openai: any OpenAI-compatible /embeddings API (OpenAI, Ollama, vLLM,
OpenRouter, ...), configured by the EMBEDDING_* settings. Separate from the chat model's
OPENAI_* settings, because a chat provider may have no embeddings API (DeepSeek has none).
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import logfire

from services import config, log_privacy


# bge-small-en-v1.5 (BERT): 512 positions; fastembed truncates anything longer without a word.
LOCAL_MAX_TOKENS = 512


def model_id() -> str:
    """Stored next to each vector, so a change of model re-embeds every article."""
    return f"{config.EMBEDDING_PROVIDER}:{config.EMBEDDING_MODEL}"


@lru_cache(maxsize=1)
def _local_model() -> Any:
    try:
        from fastembed import TextEmbedding
    except ImportError as exc:
        raise RuntimeError(
            "EMBEDDING_PROVIDER=local needs the fastembed package, and its ONNX Runtime has no wheels for "
            "Python 3.15 yet. Recreate .venv with Python 3.14 (uv venv --python 3.14) and pip install -r "
            "requirements.txt, or use EMBEDDING_PROVIDER=openai with an embeddings API (see .env.example)") from exc

    folder = _verified_model_folder()
    kwargs: dict[str, Any] = {"cache_dir": config.EMBEDDING_CACHE_DIR}
    if folder is not None:
        kwargs["specific_model_path"] = str(folder)
    try:
        return TextEmbedding(config.EMBEDDING_MODEL, **kwargs)
    except Exception as exc:
        raise RuntimeError(
            f"Could not load the local embedding model {config.EMBEDDING_MODEL!r}: {exc}. The first run downloads "
            "it from Hugging Face; check your internet connection, or set EMBEDDING_MODEL_PATH to a folder that "
            "holds the model files, or use EMBEDDING_PROVIDER=openai (see .env.example)") from exc


def _verified_model_folder() -> Path | None:
    """Iteration 6 (closes F13): the model is loaded only from a folder whose every file has the SHA-256 pinned
    in the signed release manifest (services/integrity.py). The first run downloads exactly the pinned revision
    of the pinned files; nothing is loaded before the check. A failed checksum is refused with an error that
    names the file (INTEGRITY_MODE=warn logs it and loads anyway, for development only)."""
    from services import integrity

    folder: Path | None = Path(config.EMBEDDING_MODEL_PATH) if config.EMBEDDING_MODEL_PATH else None
    try:
        if config.EMBEDDING_MODEL_PATH:
            folder = Path(config.EMBEDDING_MODEL_PATH)
        else:
            folder = integrity.pinned_snapshot(config.EMBEDDING_MODEL, config.EMBEDDING_CACHE_DIR)
            if not folder.is_dir():
                folder = integrity.download_pinned(config.EMBEDDING_MODEL, config.EMBEDDING_CACHE_DIR)
        integrity.verify_model_folder(config.EMBEDDING_MODEL, folder)
    except integrity.IntegrityError as exc:
        if integrity.enforcing():
            raise RuntimeError(f"Refusing to load the embedding model: {exc}") from exc
        logfire.error("integrity: loading the embedding model anyway (INTEGRITY_MODE=warn): {problem}",
                      problem=log_privacy.safe_error(exc))
    return folder if folder is not None and folder.is_dir() else None


@lru_cache(maxsize=1)
def _tokenizer() -> Any:
    """The local model's own tokenizer, from the same verified folder, with no truncation (so a count above the
    limit is seen), or None when there is none to read."""
    folder = _verified_model_folder()
    if folder is None or not (folder / "tokenizer.json").is_file():
        return None
    from tokenizers import Tokenizer   # installed with fastembed

    tokenizer = Tokenizer.from_file(str(folder / "tokenizer.json"))
    tokenizer.no_truncation()
    tokenizer.no_padding()
    return tokenizer


def max_tokens() -> int | None:
    """How many tokens the model reads ([CLS] and [SEP] included); None for an API model (no limit known here)."""
    if config.EMBEDDING_PROVIDER != "local":
        return None
    return LOCAL_MAX_TOKENS


def count_tokens(text: str) -> int | None:
    """Tokens the local model would see for `text`, special tokens included; None without a tokenizer."""
    if config.EMBEDDING_PROVIDER != "local":
        return None
    tokenizer = _tokenizer()
    return None if tokenizer is None else len(tokenizer.encode(text).ids)


@lru_cache(maxsize=1)
def _api_client() -> Any:
    if not config.EMBEDDING_MODEL:
        raise RuntimeError("EMBEDDING_PROVIDER=openai but EMBEDDING_MODEL is empty in .env")
    if not config.EMBEDDING_API_KEY:
        raise RuntimeError("EMBEDDING_PROVIDER=openai but EMBEDDING_API_KEY is empty in .env "
                           "(a local server such as Ollama accepts any value)")
    from openai import OpenAI

    return OpenAI(api_key=config.EMBEDDING_API_KEY, base_url=config.EMBEDDING_BASE_URL or None)


def _check_provider() -> None:
    if config.EMBEDDING_PROVIDER not in ("local", "openai"):
        raise RuntimeError(f"EMBEDDING_PROVIDER={config.EMBEDDING_PROVIDER!r} is not supported: use 'local' or "
                           "'openai' (any OpenAI-compatible /embeddings API; see .env.example)")


def embed_documents(texts: list[str]) -> list[list[float]]:
    """Vectors for articles being indexed."""
    _check_provider()
    if not texts:
        return []
    if config.EMBEDDING_PROVIDER == "local":
        return [v.tolist() for v in _local_model().passage_embed(texts)]
    response = _api_client().embeddings.create(model=config.EMBEDDING_MODEL, input=texts)
    return [d.embedding for d in sorted(response.data, key=lambda d: d.index)]


def embed_query(text: str) -> list[float]:
    """Vector for a search query (some models embed queries and documents differently)."""
    _check_provider()
    if config.EMBEDDING_PROVIDER == "local":
        return next(iter(_local_model().query_embed(text))).tolist()
    return _api_client().embeddings.create(model=config.EMBEDDING_MODEL, input=[text]).data[0].embedding


def to_pgvector(vector: list[float]) -> str:
    """pgvector's text form, '[0.1,0.2,...]', cast with ::vector in SQL (no extra driver package)."""
    return "[" + ",".join(f"{x:.7g}" for x in vector) + "]"
