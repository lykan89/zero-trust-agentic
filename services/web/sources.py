"""What people may be shown about where a web answer came from.

A source is {"n": 1, "title": "How refunds work", "address": "example.org/refunds"}. The web tool server makes the
list from the search result itself; no model ever writes one. The assistant checks every entry again (checked()),
because it does not trust the researcher that passed the list on.
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qs, quote, urlsplit

from services.ingest.cleaning import clean_characters

MAX_SOURCES = 3
MAX_TITLE = 100
MAX_ADDRESS = 120

_HOST = re.compile(r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})")
# Names that never belong to a public web site: reserved for private networks, tests and documentation.
_NOT_PUBLIC = frozenset({"local", "localhost", "localdomain", "internal", "intranet", "private", "lan", "home", "corp",
                         "arpa", "test", "example", "invalid", "onion", "alt"})
_YOUTUBE = frozenset({"www.youtube.com", "youtube.com", "m.youtube.com"})
_VIDEO_ID = re.compile(r"[A-Za-z0-9_-]{11}")
_CITATION = re.compile(r" ?\[(\d{1,20}(?:\s*[,;\u2013-]\s*\d{1,20})*)\]")


def address(url: Any) -> str | None:
    """Host and path of a public https page, to be shown as plain text, or None. Everything after a "?" or "#" is
    left out: that is where a link carries data. Punycode stays punycode, so a look-alike name looks different.
    A YouTube video is named only after the "?", so it is shown in its short form: youtu.be/<id>."""
    if not isinstance(url, str) or not 0 < len(url) <= 2048 or re.search(r"[\s\\\x00-\x20\x7f]", url):
        return None
    try:
        parts = urlsplit(url)
        host = parts.netloc.encode("idna").decode().lower() if parts.netloc else ""
    except (UnicodeError, ValueError):
        return None
    # The whole network part must be a host name: that leaves no room for a login, a port or an IP address.
    if parts.scheme != "https" or not _HOST.fullmatch(host) or host.rsplit(".", 1)[1] in _NOT_PUBLIC:
        return None
    if host in _YOUTUBE and parts.path == "/watch":
        ids = parse_qs(parts.query).get("v", [])
        if len(ids) == 1 and _VIDEO_ID.fullmatch(ids[0]):
            return f"youtu.be/{ids[0]}"
    path = quote(parts.path, safe="/%:@!$&'()*+,;=~-._")
    shown = host + (path if path != "/" else "")
    return shown if len(shown) <= MAX_ADDRESS else shown[:MAX_ADDRESS - 3] + "..."


def plain_title(text: str) -> str:
    """One line without invisible or direction-changing characters."""
    return " ".join(clean_characters(text, Counter()).split())[:MAX_TITLE]


def checked(items: Any) -> list[dict[str, Any]]:
    """The entries that look exactly like ones the web server makes; everything else is left out."""
    kept: dict[int, dict[str, Any]] = {}
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        n, title, shown = item.get("n"), item.get("title"), item.get("address")
        if type(n) is int and 1 <= n <= MAX_SOURCES and n not in kept and isinstance(title, str) \
                and isinstance(shown, str) and address(f"https://{shown}") == shown:
            kept[n] = {"n": n, "title": plain_title(title), "address": shown}
    return [kept[n] for n in sorted(kept)]


def cite_only(text: str, numbers: set[int]) -> str:
    """Removes every cited number that has no page behind it: with three pages, "[2, 7]" becomes "[2]"."""
    def keep(m: re.Match) -> str:
        cited: list[int] = []
        for part in re.split(r"\s*[,;]\s*", m.group(1)):
            ends = [int(x) for x in re.split(r"\s*[\u2013-]\s*", part)]
            cited += [n for n in sorted(numbers) if ends[0] <= n <= ends[-1] and n not in cited]
        lead = " " if m.group(0).startswith(" ") else ""
        return f"{lead}[{', '.join(map(str, cited))}]" if cited else ""
    return _CITATION.sub(keep, text)
