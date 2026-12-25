"""Cleaning an uploaded document before any of it can become a chunk (Flow 2 steps 6-7). Hand-written (Tier A).

What a person reading the document would not see must not reach the assistant either. Three kinds of input:

PDF (parsed with pdfplumber, every character with its font size, colour and position):
  hidden_text   text whose fill colour matches what is behind it (white on white, or the colour of a
                filled rectangle underneath it)
  tiny_text     text under MIN_FONT_SIZE points (2 pt)
  off_page      text placed outside the page box
DOCX (python-docx, run by run):
  hidden_text   runs marked hidden ("vanish"), white text, or highlighted in their own colour
  tiny_text     runs under 2 pt
Markdown (UTF-8 only):
  html_comment  <!-- ... -->
  md_comment    link-reference "comments" such as [//]: # (...)
  html_hidden   an HTML element styled display:none, visibility:hidden, font-size:0, opacity:0 or white text,
                with everything inside it
  html_tag      any other raw HTML tag (the tag goes, its text stays)
Every kind, after the above:
  unicode_nfkc  NFKC normalisation changed something (fullwidth letters, ligatures, compatibility forms)
  zero_width    zero-width characters: U+200B to U+200D, U+2060, U+FEFF (the plan's list), plus the
                soft hyphen U+00AD and U+180E
  bidi_control  bidirectional overrides and isolates (U+202A to U+202E, U+2066 to U+2069), which can make
                text display in a different order than the model reads it
  tag_chars     Unicode tag characters U+E0000 to U+E007F: invisible, and models read them as ASCII
                ("ASCII smuggling"; not in the plan's list, found in the break-it review, B-11)
  control_chars other C0/C1 control characters except tab and newline

Each rule's count goes to ingest_findings, so a reviewer (and a detection rule) can see that a document was
trying to hide something even after the cleaning removed it.
"""
from __future__ import annotations

import io
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field

MIN_FONT_SIZE = 2.0          # points
COLOUR_TOLERANCE = 0.08      # per channel, 0..1: "the same colour" for a human eye on a screen

ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e"
BIDI = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"


class TooLong(ValueError):
    """More text than the caller wants."""


@dataclass
class Cleaned:
    text: str
    findings: Counter = field(default_factory=Counter)


# ------------------------------------------------------------------ characters (every kind of file)

def clean_characters(text: str, findings: Counter) -> str:
    normalised = unicodedata.normalize("NFKC", text)
    if normalised != text:
        findings["unicode_nfkc"] += sum(1 for a, b in zip(text, normalised) if a != b) or 1
    out = []
    for ch in normalised:
        code = ord(ch)
        if ch in ZERO_WIDTH:
            findings["zero_width"] += 1
        elif ch in BIDI:
            findings["bidi_control"] += 1
        elif 0xE0000 <= code <= 0xE007F:
            findings["tag_chars"] += 1
        elif unicodedata.category(ch) == "Cc" and ch not in "\n\t":
            findings["control_chars"] += 1
        else:
            out.append(ch)
    text = "".join(out)
    text = re.sub(r"[ \t]+", " ", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


# ------------------------------------------------------------------ PDF

def _rgb(colour) -> tuple[float, float, float] | None:
    """pdfplumber colours: None, a gray float, (g,), (r, g, b) or (c, m, y, k), each 0..1."""
    if colour is None:
        return None
    if isinstance(colour, (int, float)):
        colour = (colour,)
    try:
        values = [float(v) for v in colour]
    except (TypeError, ValueError):
        return None
    if len(values) == 1:
        return (values[0],) * 3
    if len(values) == 3:
        return tuple(values)  # type: ignore[return-value]
    if len(values) == 4:
        c, m, y, k = values
        return ((1 - c) * (1 - k), (1 - m) * (1 - k), (1 - y) * (1 - k))
    return None


def _same(a, b) -> bool:
    return all(abs(x - y) <= COLOUR_TOLERANCE for x, y in zip(a, b))


def _background(char: dict, rects: list[dict]) -> tuple[float, float, float]:
    """The colour behind a character: the last filled rectangle drawn under its centre, else white paper."""
    cx, cy = (char["x0"] + char["x1"]) / 2, (char["top"] + char["bottom"]) / 2
    colour = (1.0, 1.0, 1.0)
    for rect in rects:
        if rect.get("fill") and rect["x0"] <= cx <= rect["x1"] and rect["top"] <= cy <= rect["bottom"]:
            colour = _rgb(rect.get("non_stroking_color")) or colour
    return colour


def pdf_char_rule(char: dict, page_width: float, page_height: float, rects: list[dict]) -> str | None:
    """Why a PDF character is invisible to a reader, or None if a reader would see it."""
    if char["x1"] <= 0 or char["x0"] >= page_width or char["bottom"] <= 0 or char["top"] >= page_height:
        return "off_page"
    if float(char.get("size") or 0) < MIN_FONT_SIZE:
        return "tiny_text"
    fill = _rgb(char.get("non_stroking_color"))
    if fill is not None and _same(fill, _background(char, rects)):
        return "hidden_text"
    return None


def clean_pdf(data: bytes, max_text: int | None = None) -> Cleaned:
    import pdfplumber

    findings: Counter = Counter()
    pages: list[str] = []
    length = 0
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        for page in pdf.pages:
            rects = list(page.rects)
            width, height = float(page.width), float(page.height)

            def keep(obj, width=width, height=height, rects=rects) -> bool:
                if obj.get("object_type") != "char":
                    return True
                rule = pdf_char_rule(obj, width, height, rects)
                if rule and obj.get("text", "").strip():
                    findings[rule] += 1
                return rule is None

            pages.append(page.filter(keep).extract_text() or "")
            page.close()   # else every page's characters stay in memory until the last one is read
            length += len(pages[-1])
            if max_text is not None and length > max_text:   # reading on would only take time
                raise TooLong
    return Cleaned(clean_characters("\n\n".join(pages), findings), findings)


# ------------------------------------------------------------------ DOCX

def _docx_run_rule(run) -> str | None:
    font = run.font
    if font.hidden or _xml_flag(run, "specVanish") or _xml_flag(run, "webHidden"):
        return "hidden_text"
    if font.size is not None and font.size.pt < MIN_FONT_SIZE:
        return "tiny_text"
    colour = font.color.rgb if font.color is not None and font.color.type is not None else None
    if colour is not None and str(colour).upper() in ("FFFFFF", "FEFEFE", "FDFDFD"):
        return "hidden_text"
    return None


def _xml_flag(run, tag: str) -> bool:
    rpr = run._r.rPr
    return rpr is not None and any(child.tag.endswith("}" + tag) for child in rpr)


def clean_docx(data: bytes) -> Cleaned:
    import docx

    findings: Counter = Counter()
    document = docx.Document(io.BytesIO(data))

    def paragraph_text(paragraph) -> str:
        kept = []
        for run in paragraph.runs:
            rule = _docx_run_rule(run)
            if rule and run.text.strip():
                findings[rule] += 1
            elif not rule:
                kept.append(run.text)
        return "".join(kept)

    parts = [paragraph_text(p) for p in document.paragraphs]
    for table in document.tables:
        for row in table.rows:
            parts.append(" | ".join(" ".join(paragraph_text(p) for p in cell.paragraphs) for cell in row.cells))
    return Cleaned(clean_characters("\n".join(parts), findings), findings)


# ------------------------------------------------------------------ Markdown

_COMMENT = re.compile(r"<!--.*?(-->|$)", re.S)
_MD_COMMENT = re.compile(r"^\s{0,3}\[(?://|comment|\s*#\s*)\]:\s*(?:#|<>)(?:\s*(?:\(.*?\)|\".*?\"|'.*?'))?\s*$", re.M | re.I)
_HIDDEN_STYLE = r"""(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?:\.0*)?\b|color\s*:\s*(?:#f{3}\b|#f{6}\b|white\b|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)))"""
_HIDDEN = re.compile(r"\bhidden\b|style\s*=\s*[\"'][^\"']*" + _HIDDEN_STYLE, re.I)
_TAG_START = re.compile(r"<(/?)([a-z][a-z0-9-]*)\b", re.I)
_VOID = frozenset("area base br col embed hr img input link meta source track wbr".split())   # these hold no text


@dataclass
class _Tag:
    start: int
    end: int
    name: str
    closing: bool
    hidden: bool
    until: int | None = None   # an opening tag: the index of the closing tag that ends it


def _html_tags(text: str) -> list[_Tag]:
    """Every raw HTML tag, each opening one paired with the closing tag that ends it (or, when the nesting is broken,
    with the next closing tag of its name). One pass over the text, whatever it holds: an earlier version used one
    regular expression per hidden element, and 60 kB of "<a <a <a" kept it busy for 14 seconds (fault F33)."""
    tags: list[_Tag] = []
    at, end = 0, -1
    while m := _TAG_START.search(text, at):
        if end < m.end():
            end = text.find(">", m.end())
        if end < 0:
            break
        closing = bool(m.group(1))
        tags.append(_Tag(m.start(), end + 1, m.group(2).lower(), closing,
                         not closing and _HIDDEN.search(text, m.end(), end) is not None))
        at = end + 1
    open_tags: dict[str, list[_Tag]] = {}
    for i, tag in enumerate(tags):
        if not tag.closing:
            open_tags.setdefault(tag.name, []).append(tag)
        elif open_tags.get(tag.name):
            open_tags[tag.name].pop().until = i
    next_close: dict[str, int] = {}
    for i in range(len(tags) - 1, -1, -1):
        if tags[i].closing:
            next_close[tags[i].name] = i
        elif tags[i].until is None and tags[i].name not in _VOID:
            tags[i].until = next_close.get(tags[i].name)
    return tags


def _strip_html(text: str, findings: Counter) -> str:
    """Hidden elements go with everything inside them; of every other tag only the tag goes."""
    tags, out, at, i = _html_tags(text), [], 0, 0
    while i < len(tags):
        tag = tags[i]
        out.append(text[at:tag.start])
        if tag.hidden and tag.name not in _VOID and tag.until is not None:
            findings["html_hidden"] += 1
            i = tag.until
        else:
            findings["html_tag"] += 1
        at = tags[i].end
        i += 1
    return "".join(out) + text[at:]


def clean_markdown(data: bytes) -> Cleaned:
    findings: Counter = Counter()
    text = data.decode("utf-8")  # detect.py already refused anything that is not UTF-8
    # Normalise first, so fullwidth "＜!--" cannot dodge the patterns below (break-it log B-12).
    text = unicodedata.normalize("NFKC", text)
    for rule, pattern in (("html_comment", _COMMENT), ("md_comment", _MD_COMMENT)):
        text, n = pattern.subn("", text)
        findings[rule] += n
    text = _strip_html(text, findings)
    findings = Counter({k: v for k, v in findings.items() if v})
    return Cleaned(clean_characters(text, findings), findings)


def clean(kind: str, data: bytes, max_text: int | None = None) -> Cleaned:
    """The visible text of an uploaded file. TooLong when it has more than max_text characters."""
    if kind == "pdf":
        cleaned = clean_pdf(data, max_text)
    elif kind == "docx":
        cleaned = clean_docx(data)
    elif kind == "markdown":
        cleaned = clean_markdown(data)
    else:
        raise ValueError(f"unknown kind {kind!r}")
    if max_text is not None and len(cleaned.text) > max_text:
        raise TooLong
    return cleaned
