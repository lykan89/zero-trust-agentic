"""What an uploaded file really is, from its bytes, not its name (Flow 2 step 3).

Accepted: PDF, DOCX and Markdown, at most MAX_FILE bytes (OPA's upload_limits.max_bytes). The kind is sniffed from the
content and must agree with the file name's extension, so a renamed executable, an HTML page called notes.md
or a macro-enabled .docm called .docx is refused. The original file name is never used for storage (the
document is stored under its UUID) and is cut to a plain title for display.

This only tells what kind of file it is. A page behind a line of text passes as Markdown, and then the cleaner takes out
what no reader would see, as it does for any Markdown file (hidden_html.py).

No python-magic: libmagic is awkward on Windows, and three formats need three small checks.

This runs before anyone checked whether the person may upload, so it unpacks next to nothing: the sizes a zip claims
are added up first, and of its one part that is read here only the first MAX_TYPES bytes are unpacked, whatever its
header claims. The claims can be lies; reader.py is what holds when the whole file is read.
"""
from __future__ import annotations

import io
import re
import sys
import unicodedata
import zipfile
from functools import cache

MAX_FILE = 20 * 1024 * 1024        # the API reads no more than this; a test compares it with OPA's number
MAX_UNPACKED = 200 * 1024 * 1024   # a zip whose parts claim more is refused
MAX_TYPES = 1024 * 1024            # [Content_Types].xml: a few kB in a real document
EXTENSIONS = {".pdf": "pdf", ".docx": "docx", ".md": "markdown", ".markdown": "markdown"}


class Refused(ValueError):
    """The file is not one we accept. The message says why (safe to show the uploader)."""

    def __init__(self, rule: str, message: str):
        super().__init__(message)
        self.rule = rule


def kind_from_name(filename: str) -> str:
    name = filename.lower().strip()
    for ext, kind in EXTENSIONS.items():
        if name.endswith(ext):
            return kind
    raise Refused("upload_kind", "Only .pdf, .docx and .md files are accepted.")


def _check_word(data: bytes) -> None:
    """Refused, unless this zip file is a Word document without macros that unpacks to a sane size."""
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = set(z.namelist())
        if "word/document.xml" not in names or "[Content_Types].xml" not in names:
            raise Refused("upload_kind", "This zip file is not a Word document.")
        if sum(i.file_size for i in z.infolist()) > MAX_UNPACKED:   # zip bomb
            raise Refused("upload_size", f"The document expands to more than {MAX_UNPACKED // 1024 ** 2} MB.")
        if any(i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) for i in z.infolist()):
            # Word uses nothing else, and older Python versions unpack bzip2 and LZMA without any limit
            raise Refused("upload_kind", "The file is packed in a way that Word doesn't use.")
        with z.open("[Content_Types].xml") as part:
            head = part.read(MAX_TYPES + 1)
    if len(head) > MAX_TYPES:
        raise Refused("upload_size", "The document's list of parts is too long for a Word document.")
    if "macroEnabled" in head.decode("utf-8", "replace") or any(n.lower().endswith("vbaproject.bin") for n in names):
        raise Refused("upload_macro", "Macro-enabled Word files are not accepted.")


def _check_text(data: bytes) -> None:
    """Refused, unless this is UTF-8 text and no web page."""
    if b"\x00" in data[:8192]:
        raise Refused("upload_kind", "Binary files are not accepted.")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Refused("upload_kind", "Markdown files must be UTF-8 text.") from exc
    if _PAGE.match(_start_of(text)):
        raise Refused("upload_kind", "HTML, SVG and XML files are not accepted.")


def sniff(data: bytes) -> str:
    """The kind the bytes say, or Refused."""
    if not data:
        raise Refused("upload_empty", "The file is empty.")
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"PK\x03\x04"):
        try:
            _check_word(data)
        except Refused:
            raise
        except Exception as exc:  # noqa: BLE001 - damaged, locked or strange: zipfile raises many kinds of errors
            raise Refused("upload_kind", "The file is a damaged zip archive.") from exc
        return "docx"
    _check_text(data)
    return "markdown"


# "<!" is a doctype, or one of the odd comments that a browser drops, like "<?" and a closing tag that closes nothing
# (B-229). No Markdown file begins with them: of 3,075 real ones none did.
_PAGE = re.compile(r"<(?:[!?/]|(?:html|head|body|script|svg)\b)")


@cache
def _in_front() -> re.Pattern:
    """What a file may have in front of its first words: spaces, characters that nobody sees, and comments. "<!-->" is
    all of a comment, and "--!>" ends one too. The wide and small forms of "<", "!", "-" and ">" count as well, because
    the cleaner turns them into the plain ones before it reads the file (B-226). It is one pattern, and one that never
    goes back ("++", "*+"), because a loop in Python took seconds for 20 MB of invisible characters (B-227)."""
    unseen = "".join(c for c in map(chr, range(sys.maxunicode + 1)) if unicodedata.category(c) in ("Cf", "Cc"))
    lt, bang, dash, gt = "[<\uff1c\ufe64]", "[!\uff01\ufe57\ufe15]", "[-\uff0d\ufe63]", "[>\uff1e\ufe65]"
    comment = rf"{lt}{bang}{dash}{{2}}(?:{dash}?{gt}|.*?(?:{dash}{{2}}{bang}?{gt}|\Z))"
    return re.compile(rf"(?:[\s{re.escape(unseen)}]++|{comment})*+", re.S)


def _start_of(text: str) -> str:
    """The first words that a browser would act on: not a byte-order mark, spaces or a comment in front of them."""
    at = _in_front().match(text).end()
    return unicodedata.normalize("NFKC", text[at:at + 64]).lower()


def check(filename: str, data: bytes) -> str:
    """The file's kind when its name and its bytes agree; otherwise Refused."""
    claimed = kind_from_name(filename)
    actual = sniff(data)
    if claimed != actual:
        raise Refused("upload_mismatch", f"The file is named like {claimed} but its content is {actual}.")
    return actual


def title_from(filename: str) -> str:
    """A display title from the file name: no path, no extension, plain characters, at most 120 characters."""
    base = re.split(r"[\\/]", filename)[-1]
    base = re.sub(r"\.(pdf|docx|md|markdown)$", "", base, flags=re.I)
    base = re.sub(r"[^\w .,()&'-]+", " ", base).strip()
    return (base or "Untitled document")[:120]
