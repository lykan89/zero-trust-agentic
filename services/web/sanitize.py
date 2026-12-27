"""From a raw search result to a page a model may read (docs/adr/0026). A page that fails a step is dropped whole:

    status     Firecrawl reports success, no error and no warning (a warning can mean its own injection check did not
               run). Reason: error
    address    every address it names is https on a public host name (services/web/sources.py). Reason: address
    size       at most MAX_RAW characters. Reason: too_big
    clean      services/ingest/cleaning.py: HTML comments, hidden elements, tags, invisible characters; repeated until
               nothing changes, because removing one thing can put another together. Then the first MAX_TEXT characters
    strip      images go completely, links keep their words, bare addresses and email addresses go
    score      services/ingest/screening.py on every part of the page and on the title; DROP_SCORE or more in one of
               them drops it. Reason: injection. This filter misses things; nothing after it may depend on it
    mask       Presidio masks personal data; if it cannot run, the page is dropped, as an upload is refused.
               Reason: pii_scan

Titles go through the same steps. The search engine's snippets are thrown away: Firecrawl's check does not cover them.

What this cannot see: text that a page hides with its own style sheet. Firecrawl turns the page into plain Markdown
before we get it, and hidden words then look like any others.
"""
from __future__ import annotations

import re
import unicodedata
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any

import logfire

from services.ingest import chunking, screening
from services.ingest.cleaning import HiddenTextRefused, clean_markdown

from . import sources

MAX_RAW = 200_000
MAX_TEXT = 8_000
DROP_SCORE = 0.5
PASSES = 5

LINK_TARGET = r"\((?:[^()\n]|\([^()\n]*\))*\)?"   # "(address)", one level of brackets inside, or cut off before the end
_REF_DEF = re.compile(r"^[ ]{0,3}\[[^\]\n]+\]:[ \t]*\S.*$", re.M)
_IMAGE = re.compile(rf"!\[[^\]]*\](?:{LINK_TARGET}|\[[^\]]*\])?")
_LINK = re.compile(rf"\[([^\[\]]*)\](?:{LINK_TARGET}|\[[^\]]*\])")
# "(?<![a-z])" and not "\b": Chinese has no space before an address, and its letters count as letters for "\b".
_ADDRESS = re.compile(r"(?<![a-z])[a-z][a-z0-9+.-]{1,20}://\S*|(?<![a-z0-9])www\.\S+|"
                      r"(?<![a-z])(?:javascript|vbscript|mailto|tel):\S+|(?<![a-z])data:[\w-]+/\S+|"
                      r"(?<![a-z0-9-])(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}/\S*", re.I)
_EMAIL = re.compile(r"[\w.%+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}")


@dataclass(frozen=True)
class Page:
    n: int          # the number a brief cites, [1]
    title: str
    address: str    # host and path, for people; the model does not need it
    text: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class Dropped(Exception):
    """str() is the reason, a key of the audit log's counts."""


def _clean(text: str) -> str:
    text = unicodedata.normalize("NFKC", text.encode("utf-8", "replace").decode())
    if len(text) > MAX_RAW:   # one character can become eighteen
        raise Dropped("too_big")
    for _ in range(PASSES):
        try:
            cleaned = clean_markdown(re.sub(r"[^\S\n]+", " ", text).encode()).text
        except HiddenTextRefused as exc:
            raise Dropped("injection") from exc
        if cleaned == text:
            return cleaned
        text = cleaned
    raise Dropped("injection")   # built in layers so that cleaning it makes something new each time


def strip_addresses(text: str) -> str:
    """No image, link target, web address or email address is left; a link's words stay."""
    for _ in range(PASSES):
        out = _LINK.sub(r"\1", _IMAGE.sub("", _REF_DEF.sub("", text)))
        out = _EMAIL.sub("", _ADDRESS.sub("", out))
        if out == text:
            return re.sub(r"\n{3,}", "\n\n", re.sub(r"(?<=\S) {2,}", " ", text)).strip()
        text = out
    raise Dropped("injection")


def _text(raw: Any, tenant: str) -> str:
    text = strip_addresses(_clean(raw)[:MAX_TEXT])
    for chunk in chunking.split(text, "web", "page"):
        if screening.score(chunk.text, model=False).score >= DROP_SCORE:
            raise Dropped("injection")
    findings: Counter = Counter()
    try:
        return screening.mask_pii(text, tenant, findings) if text else ""
    except screening.ScanUnavailable as exc:
        raise Dropped("pii_scan") from exc


def _page(result: Any, tenant: str) -> Page:
    meta = result.get("metadata") if isinstance(result, dict) else None
    if not isinstance(meta, dict):
        raise Dropped("error")
    markdown = result.get("markdown")
    problems = (result.get("warning"), result.get("error"), meta.get("error"), meta.get("warning"))
    if any(problems) or type(meta.get("statusCode")) is not int or meta["statusCode"] != 200 \
            or not isinstance(markdown, str):
        raise Dropped("error")
    # The address searched for, the one scraped and the one it ended at: all public, and the last one is shown.
    named = [result.get("url"), meta.get("sourceURL") or result.get("url"), meta.get("url") or result.get("url")]
    shown = [sources.address(url) for url in named]
    if not all(shown):
        raise Dropped("address")
    title = result.get("title") or meta.get("title") or ""
    if not isinstance(title, str):
        raise Dropped("error")
    if len(markdown) > MAX_RAW or len(title) > MAX_RAW:
        raise Dropped("too_big")
    text = _text(markdown, tenant)
    if not text:
        raise Dropped("empty")
    host = str(shown[-1]).split("/")[0]
    return Page(0, sources.plain_title(_text(title, tenant)) or host, str(shown[-1]), text)


def pages(results: list[Any], tenant: str) -> tuple[list[Page], dict[str, int]]:
    """The first MAX_SOURCES results that pass, numbered from 1, and how many were dropped for which reason."""
    kept: list[Page] = []
    dropped: Counter = Counter()
    for result in results[:sources.MAX_SOURCES]:
        try:
            page = _page(result, tenant)
        except Dropped as reason:
            dropped[str(reason)] += 1
            continue
        kept.append(Page(len(kept) + 1, page.title, page.address, page.text))
    if dropped:
        logfire.warn("web: {count} page(s) dropped by the safety checks", count=sum(dropped.values()),
                     reasons=dict(dropped))
    return kept, dict(dropped)
