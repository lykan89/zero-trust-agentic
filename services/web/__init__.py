"""Web research (docs/adr/0026-web-researcher.md): one question out, at most three sanitized pages back.

    firecrawl.py   the one HTTP request that leaves, with its limits
    sanitize.py    a raw result in; a clean, numbered page or a drop reason out
    sources.py     what a source list and a citation may contain (checked by the web server and by the assistant)
    quota.py       searches per organisation and day

Only the web tool server (services/mcp_servers/web_search.py) fetches; web-researcher (services/a2a/researcher.py)
reads what it returns.
"""
from __future__ import annotations

from services import config, secrets


def switched_on() -> bool:
    """Is web research offered at all? WEB_RESEARCH=on and a key: in this process's settings or, with Vault on, in
    Vault, which only the web tool server may read (it answers "not_set_up" if there is none)."""
    return bool(config.WEB_RESEARCH and (config.FIRECRAWL_API_KEY or secrets.vault_enabled()))
