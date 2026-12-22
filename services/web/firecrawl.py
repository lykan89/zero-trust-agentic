"""The one request that leaves: POST /v2/search at Firecrawl (https://docs.firecrawl.dev/api-reference/endpoint/search).

One call searches the web and scrapes the first three results. Plain httpx, no SDK: what is sent is all here. The
question is sent exactly as approved, and nothing else about who asked: no name, organisation, id or trace header.
There is no second call, no retry and no way to name an address, so nothing a page says can cause a request.
"""
from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import urlsplit

import httpx
import logfire

from services import config, secrets

RESULTS = 3
SECONDS = 30.0               # for everything: connecting, Firecrawl's own work, reading the answer
MAX_BYTES = 8_000_000


class SearchFailed(RuntimeError):
    """No pages. str() is safe to show: never the provider's own words."""


class NotSetUp(SearchFailed):
    pass


class LimitReached(SearchFailed):
    """Out of credits (402) or too many requests (429)."""


class Unreachable(SearchFailed):
    pass


def request_body(question: str) -> dict[str, Any]:
    inner = int((SECONDS - 5) * 1000)   # Firecrawl gives up before we do
    return {
        "query": question, "limit": RESULTS, "sources": [{"type": "web"}], "lane": "instant", "timeout": inner,
        "safe": True, "ignoreInvalidURLs": True, "domainTools": False, "highlights": False,
        "scrapeOptions": {
            "formats": [{"type": "markdown"}], "onlyMainContent": True, "timeout": max(1000, inner - 5000),
            "checkPromptInjection": True,   # off by default; a page it could not scan comes back with a warning
            "parsers": [],                  # by default PDFs and images are parsed too
            "removeBase64Images": True, "blockAds": True, "proxy": "basic",
            "storeInCache": False,          # what we looked at does not become part of Firecrawl's index
        },
    }


def _read(question: str, key: str) -> tuple[int, bytes]:
    deadline = time.monotonic() + SECONDS
    here = urlsplit(config.FIRECRAWL_URL).scheme == "http"   # a server on this machine: never through a proxy
    connect = min(5.0, SECONDS / 2)
    timeout = httpx.Timeout(SECONDS - connect, connect=connect)
    # Not traced by httpx's instrumentation: it would add a trace header, and with TRACE_CONTENT=on record the bodies.
    with logfire.suppress_instrumentation(), httpx.Client(timeout=timeout, follow_redirects=False,
                                                          trust_env=not here) as client:
        with client.stream("POST", f"{config.FIRECRAWL_URL}/v2/search", json=request_body(question),
                           headers={"Authorization": f"Bearer {key}", "User-Agent": "web-research"}) as r:
            raw = b""
            for block in r.iter_bytes():
                raw += block
                if len(raw) > MAX_BYTES:
                    raise Unreachable("The web search sent back more than fits.")
                if time.monotonic() > deadline:
                    raise Unreachable("The web search took too long.")
            return r.status_code, raw


def search(question: str) -> list[dict[str, Any]]:
    """The raw results, as Firecrawl sent them: hostile until services/web/sanitize.py is done with them."""
    key = secrets.firecrawl_key()
    if not key:
        raise NotSetUp("There is no Firecrawl API key.")
    try:
        status, raw = _read(question, key)
    except httpx.HTTPError as exc:
        raise Unreachable(f"The web search failed ({type(exc).__name__}).") from None
    if status in (402, 429):
        raise LimitReached(f"The web search account is at its limit (HTTP {status}).")
    if status != 200:
        raise Unreachable(f"The web search failed (HTTP {status}).")
    try:
        answer = json.loads(raw)
        results = answer["data"]["web"] if answer.get("success") is True else None
    except (ValueError, KeyError, TypeError, AttributeError):
        results = None
    if not isinstance(results, list):
        raise Unreachable("The web search sent back something that is not a search result.")
    if warning := answer.get("warning"):
        # About the whole search, so it may be about any page in it: sanitize.py drops a page that has a warning.
        logfire.warn("firecrawl: a warning about the whole search; its pages are dropped")
        results = [r | {"warning": r.get("warning") or warning} for r in results if isinstance(r, dict)]
    return results
