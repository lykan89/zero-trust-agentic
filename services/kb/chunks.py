"""What the indexer embeds for one article: one text per chunk, each short enough for the model.

bge-small-en-v1.5 reads at most 512 tokens ([CLS] and [SEP] included) and silently drops the rest, so the end of a
long article used to be invisible to search by meaning. An article whose "title\\nbody" fits stays one text, as
before. A longer one is split with the ingest pipeline's splitter (services/ingest/chunking.py: windows of about
260 words, 40 words of overlap, paragraph breaks preferred), and every chunk is embedded as "title\\nchunk" so
each one still says what it is about. With the local model each text is counted with the model's own tokenizer;
a chunk that is still too long (long numbers, code, other scripts tokenise into many pieces) is split again into
smaller windows until it fits. With an embeddings API there is no tokenizer here, so the word limit alone
applies (API models read far more than 512 tokens).
"""
from __future__ import annotations

from typing import Callable

from services.ingest.chunking import CHUNK_WORDS, OVERLAP_WORDS, split

from . import embeddings

MIN_WORDS = 20   # a window never gets smaller than this; one that still does not fit is left to the model


def article_texts(title: str, body: str, count_tokens: Callable[[str], int | None] | None = None,
                  max_tokens: int | None = None) -> list[str]:
    """The texts to embed for one article, chunk 0 first. count_tokens/max_tokens default to the embedding
    model's (None: no tokenizer, word limit only)."""
    count = count_tokens or embeddings.count_tokens
    limit = max_tokens if max_tokens is not None else embeddings.max_tokens()
    whole = f"{title}\n{body}"
    fits = (lambda text: True) if limit is None else (lambda text: (count(text) or 0) <= limit)
    if len(body.split()) <= CHUNK_WORDS and fits(whole):
        return [whole]
    return [f"{title}\n{piece}" for piece in _pieces(title, body, CHUNK_WORDS, fits)]


def _pieces(title: str, text: str, size: int, fits: Callable[[str], bool]) -> list[str]:
    out: list[str] = []
    for chunk in split(text, tenant="kb", doc_id="article", size=size, overlap=min(OVERLAP_WORDS, size // 4)):
        smaller = size // 2
        if fits(f"{title}\n{chunk.text}") or smaller < MIN_WORDS or len(chunk.text.split()) <= MIN_WORDS:
            out.append(chunk.text)
        else:
            out += _pieces(title, chunk.text, smaller, fits)
    return out
