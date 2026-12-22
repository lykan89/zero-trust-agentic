"""What may leave this process in a log or a trace (docs/logging-standard.md, ADR 0025).

Every string Logfire is about to print or send passes through transform(), whichever part of the program or which
library put it there. It is the second line of defence: the first is that call sites pass ids, counts, verdicts and
digests, never text (services/observability.py). Three kinds of value are treated:

- Secrets (Vault, API and OAuth tokens, passwords inside a URL, private keys, payment cards) are removed. Always, also
  with TRACE_CONTENT=on.
- People: a username becomes a pseudonym (u-3f9a1c2b4d5e), an email address keeps only its domain, a client address
  its network. The audit log keeps the real name: it answers "who did it", stays in our own database and is read by
  admins only. `python -m services.audit whois u-3f9a1c2b4d5e` goes from the pseudonym back to the person.
- Text that is not needed: a URL's query string, the literal values inside a SQL statement, an exception's quoted
  input. With TRACE_CONTENT=on (your own machine only) people and text stay readable.

Pseudonyms and digests are HMAC-SHA256 with a key, not plain SHA-256. A plain hash of a short value (a username, an
email address, "approve") is found in seconds by hashing every candidate; without the key that does not work. The key:

    LOG_KEY        the key itself (the cloud: one Kubernetes Secret, the same in every pod, so digests match)
    LOG_KEY_PATH   a file, created on first use (default .keys/log-digest.key); used when LOG_KEY is empty

If neither can be used, the process makes a key of its own: nothing leaks, digests just do not match other processes.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from services import config

# ------------------------------------------------------------------ the key

_lock = threading.Lock()
_keys: dict[tuple[str, str], bytes] = {}


def key_file(path: str | Path) -> bytes:
    """The 32 random bytes in `path`, created on first use (owner-only where the OS supports it)."""
    p = Path(path)
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(os.urandom(32))
        except FileExistsError:  # another process made it first
            pass
    key = p.read_bytes()
    if len(key) < 32:
        raise RuntimeError(f"{path} must hold at least 32 bytes of key")
    return key


def _key() -> bytes:
    which = (config.LOG_KEY, config.LOG_KEY_PATH)
    with _lock:
        if which not in _keys:
            if config.LOG_KEY:
                _keys[which] = config.LOG_KEY.encode()
            else:
                try:
                    _keys[which] = key_file(config.LOG_KEY_PATH)
                except (OSError, RuntimeError):  # e.g. a read-only container without LOG_KEY
                    _keys[which] = os.urandom(32)
        return _keys[which]


def keyed_hash(text: str, purpose: str = "digest") -> str:
    """HMAC-SHA256 of `text`, 32 hex digits. Another purpose gives another value for the same text."""
    return hmac.new(_key(), f"{purpose}\n{text}".encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:32]


def pseudonym(name: str) -> str:
    """A person's name in traces: the same person, the same pseudonym, for as long as the key stays."""
    return "u-" + keyed_hash(name, "user")[:12]


_PSEUDONYM = re.compile(r"u-[0-9a-f]{12}")
_NOBODY = {"", "?", "null", "None", "anonymous"}   # a request without a person: no pseudonym, or it would look like one


# ------------------------------------------------------------------ text

# The names go into the text, so none may match Logfire's own patterns ("api key", "jwt"): it would drop the whole value.
_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S)
_SECRETS = (
    ("PEM block", _PEM),
    ("vault", re.compile(r"\bhv[sbr]\.[A-Za-z0-9_-]{8,}")),
    ("signed token", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?")),
    ("bearer value", re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("provider key", re.compile(r"\b(?:sk-|gsk_|pk-lf-|sk-lf-|pylf_v\d+_)[A-Za-z0-9_-]{12,}")),
    ("aws key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("git token", re.compile(r"\b(?:gh[pousr]_|github_pat_|glpat-)[A-Za-z0-9_-]{12,}")),
)
_CARD = re.compile(r"(?<![\w.-])(?:\d[ -]?){12,18}\d(?![\w-])")
_URL = re.compile(r"""\b[A-Za-z][A-Za-z0-9+.-]*://[^\s"'<>\\]+""")
_EMAIL = re.compile(r"(?<![\w.%+-])[\w.%+-]+@([\w-]+(?:\.[\w-]+)+)")
_CONTROL = {c: f"\\x{c:02x}" for c in (*range(0x20), *range(0x7F, 0xA0))} | {
    0x0A: "\\n", 0x0D: "\\r", 0x09: " ", 0x2028: "\\u2028", 0x2029: "\\u2029"}


def _is_card(digits: str) -> bool:
    numbers = [int(d) for d in digits if d.isdigit()]
    odd = numbers[-1::-2]
    even = [sum(divmod(2 * d, 10)) for d in numbers[-2::-2]]
    return 13 <= len(numbers) <= 19 and len(set(numbers)) > 1 and (sum(odd) + sum(even)) % 10 == 0


def clean_url(url: str) -> str:
    """Scheme, host and path. The query, the fragment and a password in front of the host are dropped."""
    try:
        parts = urlsplit(url)
        parts.port   # raises ValueError when what follows ":" is no number: half a password with "/", "#" or "?" in it
        if "@" in parts.path or (not parts.path and "@" in parts.query + parts.fragment):
            raise ValueError("a password cut in two")
        host = parts.netloc.rpartition("@")
        user = host[0].split(":", 1)[0]
        where = f"{user}@{host[2]}" if user else host[2]
        return urlunsplit((parts.scheme, where, parts.path, "", "")) + ("?..." if parts.query else "")
    except ValueError:  # not a URL after all: keep nothing but the scheme
        scheme = url.split("://", 1)[0]
        return (scheme + "://" if scheme.isalnum() else "") + "[removed: address]"


def without_secrets(text: str) -> str:
    """`text` without tokens, keys, card numbers and passwords in URLs."""
    for name, pattern in _SECRETS:
        text = pattern.sub(f"[removed: {name}]", text)
    text = _CARD.sub(lambda m: "[removed: card number]" if _is_card(m.group(0)) else m.group(0), text)
    return _URL.sub(lambda m: clean_url(m.group(0)), text) if "://" in text else text


def one_line(text: str) -> str:
    """Control characters made visible, so a value can never start a new log line or steer a terminal (CWE-117)."""
    return text.translate(_CONTROL)


def clean_text(text: str) -> str:
    """without_secrets(), email addresses cut to their domain, all on one line."""
    text = without_secrets(text)
    return one_line(_EMAIL.sub(r"[...]@\1", text) if "@" in text else text)


# ------------------------------------------------------------------ exceptions

ERROR_CHARS = 300


def safe_error(exc: BaseException) -> str:
    """What failed, for a log or an error answer, without the value that made it fail. Use it instead of str(exc)."""
    kind = type(exc).__name__
    errors = getattr(exc, "errors", None)
    if kind in ("ValidationError", "RequestValidationError") and callable(errors):  # pydantic repeats the input
        found = "; ".join(f"{'.'.join(str(p) for p in e.get('loc', ())) or 'value'}: {e.get('type')}"
                          for e in list(errors())[:5])
        return clean_text(f"{kind}: {found}")[:ERROR_CHARS]
    if sqlstate := getattr(exc, "sqlstate", None):  # a database error repeats the row or the value
        table = getattr(getattr(exc, "diag", None), "table_name", None)
        return f"{kind} (SQLSTATE {sqlstate}{f', table {table}' if table else ''})"
    first = (str(exc).strip().splitlines() or [""])[0]
    return clean_text(f"{kind}: {first}" if first else kind)[:ERROR_CHARS]


_FRAME = re.compile(r'^\s*File "([^"]+)", line (\d+), in (.+)$')


def stack_only(stacktrace: str) -> str:
    """The files, lines and functions of a stack trace: no source lines and no messages (they hold values)."""
    return "\n".join(f'File "{m[1]}", line {m[2]}, in {m[3]}'
                     for m in map(_FRAME.match, stacktrace.splitlines()) if m)


# ------------------------------------------------------------------ the filter in front of every exporter

PEOPLE = frozenset({"user", "zta.user", "by", "requested_by", "target_user", "actor"})
_URL_KEYS = frozenset({"http.url", "http.target", "url.full", "url.path"})
_QUERY_KEYS = frozenset({"url.query"})
_ADDRESS_KEYS = frozenset({"net.peer.ip", "client.address", "net.sock.peer.addr", "network.peer.address"})
_SQL_KEYS = frozenset({"db.statement", "db.query.text"})
_SQL_CHARS = 2000
_DOLLAR = re.compile(r"\$(\w*)\$.*?\$\1\$", re.S)
_LITERAL = re.compile(r"'(?:[^']|'')*'")
_SQL_START = re.compile(r"\s*(?:(?:SELECT|INSERT|UPDATE|DELETE|WITH|CREATE|ALTER|DROP|GRANT|REVOKE|DO|SET|COPY)\b|--)")
_REQUEST_LINE = re.compile(r"^((?:[A-Z]+ )?\S+) \? .*$", re.S)   # "GET /tickets ? a='1' & b='2'" (Logfire's message)


def clean_sql(statement: str) -> str:
    """The statement with every literal value replaced by '?', as OpenTelemetry's database conventions ask."""
    return _LITERAL.sub("'?'", _DOLLAR.sub("$$?$$", statement))[:_SQL_CHARS]


def clean_address(address: str) -> str:
    """An IP address without the part that points at one machine; anything else as it is."""
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", address):
        return address if address.startswith("127.") else address.rpartition(".")[0] + ".x"
    if ":" in address and address != "::1":
        return ":".join(address.split(":")[:3]) + "::x"
    return address


def transform(value: Any) -> str:
    """Logfire's transform_string: `value` is a string that knows its path, such as ("attributes", "http.url")."""
    path = value.path
    key = next((str(p) for p in reversed(path) if not isinstance(p, int)), "")
    text = str(value.value)
    if key in _URL_KEYS:
        text = clean_url(text) if "://" in text else text.split("?", 1)[0]
    elif key in _QUERY_KEYS:
        text = "..." if text else ""
    elif key in _SQL_KEYS or (key in ("logfire.msg", "span_name") and _SQL_START.match(text)):
        text = clean_sql(text)
    elif key == "logfire.msg":
        text = _REQUEST_LINE.sub(r"\1", text)
    elif key == "exception.stacktrace":
        return without_secrets(text)   # already stack_only() unless content is on; keeps its lines
    if config.TRACE_CONTENT:
        return without_secrets(text)
    if key in PEOPLE:
        return text if text in _NOBODY or _PSEUDONYM.fullmatch(text) else pseudonym(text)
    if key in _ADDRESS_KEYS:
        return clean_address(text)
    if key in _SQL_KEYS:
        return without_secrets(text)   # keeps the statement's lines
    return clean_text(text)


# Field names Logfire does not know as secret. Its own list has password, secret, auth, session, cookie, jwt and more.
EXTRA_PATTERNS = (r"vault[._ -]?token", r"client[._ -]?token", r"code[._ -]?verifier", r"connection[._ -]?string", r"\bdsn\b")


# Fields that hold one of our own fixed words ("unauthenticated", "auth.token_refused", "session_limit"). Logfire hides
# every value with "auth" or "session" in it, and a refusal that does not say what was refused helps nobody.
_OUR_WORDS = {"verdict", "decision", "rule", "event", "reason", "status", "zta.status", "stage", "scope"}
_ONE_WORD = re.compile(r"[a-z]+(?:[_.][a-z]+){0,5}")   # no digits, capitals or spaces: not a token, not a sentence


def keep_our_words(match: Any) -> Any:
    """Logfire's scrubbing callback, asked before it hides a value. Kept: numbers ({"CREDIT_CARD": 2} is a count of
    findings, not a card number) and our own fixed words. Everything else stays hidden."""
    if isinstance(match.value, (int, float)):
        return match.value
    if match.path[-1] == "error_type" and str(match.value).isalpha():
        return match.value   # the class name of an exception: AuthenticationError
    if match.path[-1] in _OUR_WORDS and isinstance(match.value, str) and _ONE_WORD.fullmatch(match.value):
        return match.value
    return None


def record_safely(helper: Any) -> None:
    """Logfire's exception callback: an exception's type, place and safe_error(), not its message or source lines."""
    if config.TRACE_CONTENT:
        return
    import traceback

    from opentelemetry.trace import Status, StatusCode
    from pydantic import ValidationError

    exc = helper.exception
    message = safe_error(exc)
    helper.event_attributes.update({
        "exception.message": message,
        "exception.stacktrace": stack_only("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))})
    if helper.level >= "error":
        helper.span.set_status(Status(StatusCode.ERROR, message))
    if isinstance(exc, ValidationError):  # Logfire would add every refused input as JSON: record the event ourselves
        kind = type(exc)
        helper.no_record_exception()
        helper.span.add_event("exception", {"exception.type": f"{kind.__module__}.{kind.__qualname__}",
                                            **helper.event_attributes})


# ------------------------------------------------------------------ loggers outside Logfire

class _NoQuery(logging.Filter):
    """uvicorn's access log and httpx's request log print the whole URL: drop the query, and shorten the address."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(
                clean_text(clean_url(str(a)) if "://" in str(a) else re.sub(r"\?\S*", "", str(a)))
                if isinstance(a, str) or type(a).__name__ == "URL" else a for a in record.args)
        return True


def guard_standard_logging() -> None:
    """Puts the filter on the loggers that print URLs. Safe to call twice."""
    for name in ("uvicorn.access", "httpx"):
        log = logging.getLogger(name)
        if not any(isinstance(f, _NoQuery) for f in log.filters):
            log.addFilter(_NoQuery())
