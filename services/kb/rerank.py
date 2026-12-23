"""Reranking knowledge base search results with a cross-encoder.

Hybrid search (services/mcp_servers/kb_search.py) finds candidates by meaning (one vector per article, compared
with one vector for the question) and by words, then fuses the two rankings. Both halves score the question and the
article separately, so an article that shares a word with the question can outrank the one that answers it: the
first DeepEval run (docs/eval-results.md) found "Late delivery on 4 October" above "Delivery times and order
tracking" for "where is my food, it is late", and the similarity tuning found 5 of 55 questions ranked out the same
way (docs/kb-similarity-tuning.md).

A cross-encoder reads the question and one article together and scores how well the article answers it. It is too
slow to read every article, so it only reorders the hybrid search's best KB_RERANK_CANDIDATES (default 20), and
search returns the top 5 of the new order.

KB_RERANK=on uses a small local model, Xenova/ms-marco-MiniLM-L-6-v2 (MiniLM, 6 layers, trained on MS
MARCO question-passage pairs, ~90 MB, Apache-2.0), run on the CPU with fastembed like the embedding model: no key,
and no article text leaves the machine. Its files are pinned and checked like the embedding model's
(services/integrity.py, `sign --pin-model`); KB_RERANK_MODEL_PATH loads it from a folder instead of downloading.

The reranker only reorders articles row-level security already let the caller read: it never adds one. Pinned
files that fail their checksum make search refuse in INTEGRITY_MODE=enforce (as for the embedding model: someone
changed the model). Any other reason it cannot run (no pin in the manifest yet, no files, no fastembed) keeps the
hybrid order and logs why, because worse ranking is safe and a missing reranker must not take search down.

Off by default since its first measurement (ADR 0021): on the 55 tuning questions it put the right
article first 42 times instead of 37 (MRR@5 0.766 -> 0.823), but on the DeepEval questions it ranked worse
(found in the top 5: 16 -> 14 of 17) and pushed kb-130 out for "where is my food, it is late", the case it was
meant to fix. A stronger model may change that: `download --model` fetches another one to compare.

    python -m services.kb.rerank download   # fetch the model files into EMBEDDING_CACHE_DIR (nothing is loaded)
    python -m services.kb.rerank download --model Xenova/ms-marco-MiniLM-L-12-v2   # another model, to compare
    python -m services.kb.rerank compare    # the tuning questions ranked with and without the reranker
Then `python -m services.integrity sign --pin-model` pins the downloaded files.
"""
from __future__ import annotations

import time
from functools import lru_cache
from pathlib import Path
from typing import Any, Sequence

import logfire

from services import config, log_privacy

RETRY_SECONDS = 300   # after a load failure, search keeps the hybrid order this long before trying again
_failed_until = 0.0

# What the cross-encoder reads of each article: its title and the start of its body. MiniLM reads 512 tokens
# for question and article together; every demo article fits well inside this.
MAX_ARTICLE_CHARS = 1500


def enabled() -> bool:
    return config.KB_RERANK


def model_id() -> str:
    return f"local:{config.KB_RERANK_MODEL}"


class RerankRefused(RuntimeError):
    """The reranker's files failed their pinned checksums (INTEGRITY_MODE=enforce)."""


def _verified_model_folder() -> Path | None:
    """The pinned model folder after its checksums pass, like services/kb/embeddings.py. None: let fastembed find
    the model in its cache (warn mode, or a model with no pin when integrity is not enforced)."""
    from services import integrity

    if config.KB_RERANK_MODEL not in integrity.manifest().get("models", {}):
        # Not pinned yet: never loaded unchecked. Search keeps the hybrid order (rerank() logs this).
        raise RuntimeError(f"the reranker {config.KB_RERANK_MODEL!r} has no pin in the signed manifest "
                           "(python -m services.kb.rerank download, then python -m services.integrity sign "
                           "--pin-model)")
    folder: Path | None = Path(config.KB_RERANK_MODEL_PATH) if config.KB_RERANK_MODEL_PATH else None
    try:
        if folder is None:
            folder = integrity.pinned_snapshot(config.KB_RERANK_MODEL, config.EMBEDDING_CACHE_DIR)
            if not folder.is_dir():
                folder = integrity.download_pinned(config.KB_RERANK_MODEL, config.EMBEDDING_CACHE_DIR)
        integrity.verify_model_folder(config.KB_RERANK_MODEL, folder)
    except integrity.IntegrityError as exc:
        if integrity.enforcing():
            raise RerankRefused(f"Refusing to load the reranker: {exc}") from exc
        logfire.error("integrity: loading the reranker anyway (INTEGRITY_MODE=warn): {problem}", problem=log_privacy.safe_error(exc))
    return folder if folder is not None and folder.is_dir() else None


@lru_cache(maxsize=1)
def _model() -> Any:
    from fastembed.rerank.cross_encoder import TextCrossEncoder

    folder = _verified_model_folder()
    kwargs: dict[str, Any] = {"cache_dir": config.EMBEDDING_CACHE_DIR}
    if folder is not None:
        kwargs["specific_model_path"] = str(folder)
    return TextCrossEncoder(config.KB_RERANK_MODEL, **kwargs)


def article_text(title: str, body: str) -> str:
    return f"{title}\n{body}"[:MAX_ARTICLE_CHARS]


def scores(query: str, documents: Sequence[str]) -> list[float]:
    """One relevance score per document (higher is better; the scale is the model's own)."""
    if not documents:
        return []
    return [float(s) for s in _model().rerank(query, list(documents), batch_size=32)]


def rerank(query: str, rows: Sequence[tuple], text_of, keep: int) -> tuple[list[tuple], list[float | None], str]:
    """`rows` reordered best first by the cross-encoder, cut to `keep`, with each kept row's score.

    `text_of(row)` gives the text the model reads. Returns (rows, scores, note): when the reranker is off or
    could not run, the first `keep` rows in their hybrid order, scores None, and a note saying why."""
    global _failed_until
    rows = list(rows)
    if not enabled() or len(rows) <= 1:
        return rows[:keep], [None] * min(len(rows), keep), "off" if not enabled() else "nothing to reorder"
    if time.monotonic() < _failed_until:
        return rows[:keep], [None] * min(len(rows), keep), "unavailable"
    try:
        got = scores(query, [text_of(r) for r in rows])
    except RerankRefused:
        raise
    except Exception as exc:   # no model files, no fastembed, ONNX error: search still works, in hybrid order
        _failed_until = time.monotonic() + RETRY_SECONDS
        logfire.warn("kb rerank: kept the hybrid order ({error})", error=log_privacy.safe_error(exc))
        return rows[:keep], [None] * min(len(rows), keep), f"unavailable: {type(exc).__name__}"
    # Ties keep the hybrid order (sorted is stable).
    order = sorted(range(len(rows)), key=lambda i: -got[i])[:keep]
    return [rows[i] for i in order], [round(got[i], 4) for i in order], "on"


# ------------------------------------------------------------------ commands

FILES = ["config.json", "tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", "onnx/model.onnx"]


def download(model: str | None = None) -> Path:
    """The model's files (what fastembed reads) into EMBEDDING_CACHE_DIR, at the repository's current revision.
    Nothing is loaded: `python -m services.integrity sign --pin-model` hashes them next."""
    from huggingface_hub import snapshot_download

    return Path(snapshot_download(repo_id=model or config.KB_RERANK_MODEL, cache_dir=config.EMBEDDING_CACHE_DIR,
                                  allow_patterns=FILES))


def compare(candidates: int | None = None) -> dict:
    """Every labelled tuning question (services/kb/tuning_set.py) through kb_search's hybrid query, then through
    the reranker: where the first relevant article lands, with and without it. Read-only; as the owner of the
    tables, inside each question's tenant, like services/kb/tune.py (row-level security is tested elsewhere)."""
    import psycopg

    from services import secrets
    from services.kb import embeddings
    from services.kb.tuning_set import QUESTIONS
    from services.mcp_servers.kb_search import HYBRID_SQL

    candidates = candidates or config.KB_RERANK_CANDIDATES
    rows_out = []
    with psycopg.connect(secrets.admin_database_url()) as conn:
        secrets.assume_owner_role(conn)
        for tenant, question, relevant in QUESTIONS:
            vector = embeddings.to_pgvector(embeddings.embed_query(question))
            found = conn.execute(HYBRID_SQL, {"vector": vector, "tenant": tenant, "model": embeddings.model_id(),
                                              "query": question, "limit": candidates,
                                              "min_similarity": config.KB_MIN_SIMILARITY}).fetchall()
            hybrid = [r[0] for r in found]
            got = scores(question, [article_text(r[2], r[3]) for r in found])
            reranked = [hybrid[i] for i in sorted(range(len(found)), key=lambda i: -got[i])]
            rows_out.append({"tenant": tenant, "question": question, "relevant": sorted(relevant),
                             "hybrid": hybrid[:5], "reranked": reranked[:5],
                             "rank_hybrid": _first(hybrid, relevant), "rank_reranked": _first(reranked, relevant)})
    return {"model": config.KB_RERANK_MODEL, "candidates": candidates, "questions": rows_out,
            "hybrid": _summary(rows_out, "rank_hybrid"), "reranked": _summary(rows_out, "rank_reranked")}


def _first(ids: list[str], relevant: set[str]) -> int | None:
    return next((i + 1 for i, a in enumerate(ids) if a in relevant), None)


def _summary(rows: list[dict], key: str) -> dict:
    ranks = [r[key] for r in rows]
    n = len(ranks)
    return {"found@1": sum(1 for x in ranks if x == 1), "found@5": sum(1 for x in ranks if x and x <= 5),
            "mrr@5": round(sum(1 / x for x in ranks if x and x <= 5) / n, 3) if n else 0.0, "questions": n}


def main(argv: list[str] | None = None) -> None:
    import argparse
    import json

    parser = argparse.ArgumentParser(prog="python -m services.kb.rerank", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    dl = sub.add_parser("download", help="fetch the reranker's files (then: python -m services.integrity sign --pin-model)")
    dl.add_argument("--model", help=f"another cross-encoder fastembed supports (default KB_RERANK_MODEL, {config.KB_RERANK_MODEL})")
    cmp = sub.add_parser("compare", help="rank the tuning questions with and without the reranker")
    cmp.add_argument("--json", action="store_true")
    cmp.add_argument("--candidates", type=int, help=f"default KB_RERANK_CANDIDATES ({config.KB_RERANK_CANDIDATES})")
    args = parser.parse_args(argv)
    if args.command == "download":
        print(f"downloaded {args.model or config.KB_RERANK_MODEL} to {download(args.model)}")
        print("next: python -m services.integrity sign --pin-model")
        return
    report = compare(args.candidates)
    if args.json:
        print(json.dumps(report, indent=2))
        return
    print(f"Reranker {report['model']}, {report['candidates']} candidates, {report['hybrid']['questions']} questions")
    print("| | found@1 | found@5 | MRR@5 |\n| --- | --- | --- | --- |")
    for name in ("hybrid", "reranked"):
        s = report[name]
        print(f"| {name} | {s['found@1']} | {s['found@5']} | {s['mrr@5']} |")
    moved = [q for q in report["questions"] if q["rank_hybrid"] != q["rank_reranked"]]
    if moved:
        print("\nQuestions whose first relevant article moved (hybrid -> reranked; - = not in the top 5):")
        for q in moved:
            a, b = (str(x) if x and x <= 5 else "-" for x in (q["rank_hybrid"], q["rank_reranked"]))
            print(f"- {q['tenant']}: {q['question']!r}: {a} -> {b}")


if __name__ == "__main__":
    main()
