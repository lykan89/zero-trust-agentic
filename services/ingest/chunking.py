"""Splitting cleaned text into chunks with stable ids (Flow 2 step 10).

The plan says about 800 tokens with 100 of overlap. This project's embedding model (bge-small-en-v1.5) reads
only the first 512 tokens of a text and drops the rest without saying so, so a chunk here is at most
CHUNK_WORDS words (about 350 tokens of English) with OVERLAP_WORDS words repeated from the previous chunk,
and paragraph breaks are preferred as boundaries. Records the decision in docs/adr/0012-ingest-pipeline.md.

The chunk id is uuid5(tenant, doc_id, ordinal): ingesting the same document again produces the same ids, so a
re-run replaces chunks instead of duplicating them, and deleting a document deletes exactly its chunks.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass

CHUNK_WORDS = 260
OVERLAP_WORDS = 40
NAMESPACE = uuid.UUID("6f1d3a52-7a9e-4f0b-9d55-2c1b0e7d9a10")   # this project's own uuid5 namespace


@dataclass(frozen=True)
class Chunk:
    ordinal: int
    chunk_id: str
    text: str


def chunk_id(tenant: str, doc_id: str, ordinal: int) -> str:
    return str(uuid.uuid5(NAMESPACE, f"{tenant}:{doc_id}:{ordinal}"))


PARA = "\n\n"


def split(text: str, tenant: str, doc_id: str, size: int = CHUNK_WORDS, overlap: int = OVERLAP_WORDS) -> list[Chunk]:
    """Windows of at most `size` words; each starts `overlap` words before the previous one ended. A window
    ends at a paragraph break when there is one in its last quarter."""
    tokens: list[str] = []
    for paragraph in re.split(r"\n\s*\n", text):
        words = paragraph.split()
        if words:
            tokens += words + [PARA]
    words_only = [i for i, t in enumerate(tokens) if t != PARA]
    pieces: list[str] = []
    start = 0  # index into words_only
    while start < len(words_only):
        end = min(start + size, len(words_only))
        if end < len(words_only):
            # prefer the last paragraph break in the window's last quarter
            first_ok = words_only[start + (size * 3) // 4]
            breaks = [i for i in range(first_ok, words_only[end - 1] + 1) if tokens[i] == PARA]
            if breaks:
                end = sum(1 for w in words_only if w < breaks[-1])
        window = tokens[words_only[start]:words_only[end - 1] + 1]
        pieces.append(re.sub(r" ?\n\n ?", PARA, " ".join(window)).strip())
        if end >= len(words_only):
            break
        start = max(end - overlap, start + 1)
    return [Chunk(i, chunk_id(tenant, doc_id, i), body) for i, body in enumerate(pieces)]
