"""Hidden text in a Markdown file: in its raw HTML and in Markdown's own notes (Flow 2 step 6, part of cleaning.py).

Markdown may hold HTML, and HTML can hide text: a person who opens the file sees nothing, the assistant reads it. An
element that hides its text goes with everything inside it. Where that text ends must be plain: the closing tag has
to be there, in the right order, and with nothing in between that Markdown might read as code. If it isn't plain,
the whole file is refused (HiddenTextRefused), because a wrong guess would leave hidden text in the knowledge base.

- What hides: the element's name (NEVER_SHOWN, from the HTML standard), its attributes (hidden, popover) and its
  style (hides()), read the way a browser reads them: with or without quotes, with entities and CSS escapes.
- What is only an example: `<template>` in backticks is text that everybody sees. Whether a tag is code or HTML is
  not guessed here: the Markdown library reads the file with a mark in every tag that matters, and says where the
  marks came out.
- "[note]: # (text)" is a link's address, and no reader shows it. Its text goes, like the text behind the ``` that
  begins a code block.
- What is not found: text hidden by a style sheet outside the file, a closed <details>, a picture's alternative
  text, a link's address or title, a footnote that nothing refers to.

Every step takes time in proportion to the text, whatever it holds (fault F33: "<a <a <a").
"""
from __future__ import annotations

import html
import re
import secrets
from bisect import bisect_left
from collections import Counter
from dataclasses import dataclass, field

from markdown_it import MarkdownIt



def _names(names: str) -> frozenset[str]:
    return frozenset(names.split())


VOID = _names("area base br col embed hr img input link meta param source track wbr")   # these hold no text
# https://html.spec.whatwg.org/multipage/rendering.html#hidden-elements, then what is shown only when something else
# doesn't work (noscript, canvas) or only after a click (dialog, select). Drawings and formulas have their own rules
# for what is shown, so their text goes too.
NEVER_SHOWN = _names("datalist head noembed noframes rp script style template title "
                     "noscript canvas audio video iframe object dialog select optgroup option svg math")
COMMENT = "!--"

# Groups: 1 the "/" of a closing tag, 2 the name, 3 a comment, which "<!-->" ends at once.
_START = re.compile(r"<(?:(/?)([a-z][^\s/><]*)|(!--(?:-?>)?)|[?]|!(?:\[CDATA\[|[a-z]?)|/(?=[^a-z>]))", re.I)
_COMMENT_END = re.compile(r"--!?>")
_ATTRIBUTE = re.compile(r"""[\s/]*([^\s/>][^\s/>=]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|(?!["'])([^\s>]*)))?""")
_VALUE = re.compile(r"\s*=")
_TAG_END = re.compile(r"[\s/]*>")
_CLOSING_END = re.compile(r"\s*>")
# Between a hidden element's tags: things that can make the closing tag mean something else in Markdown.
_NOT_PLAIN = re.compile(r"[`\\|\[]|~~~|\n[ \t]*\n[ \t]*(?: {4}|\t)")
_BLANK_LINE = re.compile(r"\n[ \t]*\n")
# Their closing tag ends them although a paragraph inside is still open; a browser passes over that of any other element
# (https://html.spec.whatwg.org/multipage/parsing.html#parsing-main-inbody). Markdown puts text into paragraphs, so
# any other element has to end in the paragraph it begins in.
_BLOCKS = _names("address article aside blockquote button center details dialog div dl fieldset figcaption figure "
                 "footer header iframe main menu nav object ol p pre script section select style summary template "
                 "textarea title ul")
# Elements that Markdown makes itself, and how: the closing tag may end that one instead.
_ITEM = re.compile(r"\n[ \t]*(?:[-+*]|\d+[.)])")
_STARS = re.compile(r"[*_]")
_MADE_BY_MARKDOWN = {"em": _STARS, "strong": _STARS, "ul": _ITEM, "ol": _ITEM, "li": _ITEM,
                     "blockquote": re.compile(r"\n[ \t]*>")}
_READERS = (MarkdownIt("commonmark"), MarkdownIt("commonmark").enable("table"))   # in a table, "|" ends code
_DEFINITION = re.compile(r"([^\[]*\[((?:[^\[\]\\]|\\.)*)\]:\s*(<[^<>\n]*>|\S+))", re.S)
MAX_LABEL = 40
_LANGUAGE = re.compile(r"\S{1,20}")


class HiddenTextRefused(ValueError):
    """Hidden text, and no telling where it ends. str() is the element's name, or empty."""

    def __init__(self, element: str):
        super().__init__(re.sub(r"[^a-z0-9-]", "", element)[:20])


@dataclass
class _Tag:
    start: int
    end: int
    name: str                  # COMMENT, or "" for <?...>, <!...> and </ ...>: a browser takes those for comments too
    closing: bool
    real: bool = True          # HTML in the finished page; otherwise code, or text that only looks like a tag
    sure: bool = True          # ... for every reader
    block_end: int = 0         # where the paragraph or block that it is in ends
    attributes: list[tuple[str, str]] = field(default_factory=list)

    @property
    def hides(self) -> bool:
        if self.closing:
            return False
        if self.name == "plaintext" or self.is_style_sheet:
            return True
        if self.name in NEVER_SHOWN and not (self.name == "dialog" and any(n == "open" for n, _ in self.attributes)):
            return True
        return any(name in ("hidden", "popover") or name == "class" and re.search(r"\bhidden\b", value, re.I)
                   or name == "style" and hides(value) or name == "color" and _no_colour(value.strip().lower())
                   for name, value in self.attributes)

    @property
    def is_style_sheet(self) -> bool:
        return self.name == "link" and any(name == "rel" and "stylesheet" in value.lower()
                                           for name, value in self.attributes)


# ------------------------------------------------------------------ styles

_CSS_COMMENT = re.compile(r"/\*.*?(?:\*/|$)", re.S)
_CSS_ESCAPE = re.compile(r"\\(?:([0-9a-f]{1,6})\s?|(.))", re.I | re.S)
_ALMOST_WHITE = _names("white snow ivory azure mintcream ghostwhite floralwhite whitesmoke canvas")
_NUMBER = r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)"
_EXPONENT = re.compile(rf"(?<![#\w.]){_NUMBER}e[+-]?\d+")   # 1e-9px is a size too
_AWAY = re.compile(r"-\d{3}|\d{4}|\d{3}(?:\.\d+)?(?:r?em|v[wh]|%)|-\d\d(?:\.\d+)?(?:r?em|v[wh])")
_PLACE = re.compile(r"left|right|top|bottom|inset.*|margin.*|text-indent|translate|transform")


def hides(style: str) -> bool:
    """Whether a style attribute makes its element's text invisible, or puts it where nobody sees it."""
    css = _CSS_ESCAPE.sub(_css_character, _CSS_COMMENT.sub("", style)).lower()
    css = _EXPONENT.sub(lambda number: f"{max(-1e6, min(1e6, float(number[0]))):.3f}", css)
    rules = set()   # all of them: of two for the same thing a browser takes the last one it understands
    for rule in css.split(";"):
        name, _, value = rule.partition(":")
        rules.add((name.strip(), value.replace("!important", "").strip()))
    behind = {value for name, value in rules if name in ("background", "background-color")}
    return any(_hides(name, value) or name == "color" and value in behind for name, value in rules)


def _css_character(escape: re.Match) -> str:
    code, character = escape.groups()
    if code is None:
        return character
    number = int(code, 16)
    return chr(number) if 0 < number < 0x110000 else "\ufffd"


_VALUES = {"display": ("none",), "visibility": ("hidden", "collapse"), "content-visibility": ("hidden",)}
_FONT = {"": 1e-9, "px": 2.7, "pt": 2, "em": 0.2, "rem": 0.2, "%": 20}   # like MIN_FONT_SIZE for a PDF: 2 points
_BOX = {"": 1e-9, "px": 8, "pt": 6, "em": 0.5, "rem": 0.5, "%": 5}
_FACTOR = {"": 0.1, "%": 10}
_LIMITS = {"height": _BOX, "width": _BOX, "max-height": _BOX, "max-width": _BOX,
           "opacity": _FACTOR, "scale": _FACTOR, "zoom": _FACTOR}   # a smaller value hides the text
_ELSEWHERE = re.compile(r"(?:var|calc|min)\(")   # the value is somewhere else, or has to be worked out
_FACTORS = re.compile(r"(?:scale(?:x|y|z|3d)?|opacity)\(([^()]*)")   # a browser closes the bracket itself at the end


def _hides(name: str, value: str) -> bool:
    if name in ("font-size", "font"):
        return _ELSEWHERE.search(value) is not None or any(_below(size, _FONT) for size in re.split(r"[\s/]+", value))
    if name in ("color", "-webkit-text-fill-color"):
        return _no_colour(value)
    if name in ("clip", "clip-path"):
        return value not in ("auto", "none", "")
    if name in ("display", "visibility", "opacity", "scale", "transform", "filter") and _ELSEWHERE.search(value):
        return True
    away = _PLACE.fullmatch(name) and _AWAY.search(value)
    shrunk = name in ("transform", "filter") and any(   # -1 mirrors the text, so only the size counts
        _below(factor.strip(" +-"), _FACTOR) for found in _FACTORS.finditer(value) for factor in found[1].split(","))
    return bool(away or shrunk) or value in _VALUES.get(name, ()) or _below(value, _LIMITS.get(name, {}))


def _below(value: str, limits: dict[str, float]) -> bool:
    """Whether value is a size under the limit for its unit."""
    size = re.fullmatch(rf"({_NUMBER})([a-z%]*)", value)
    return size is not None and size[2] in limits and float(size[1]) < limits[size[2]]


def _no_colour(value: str) -> bool:
    """White, almost white, or see-through: not to be seen on a white page."""
    if value in _ALMOST_WHITE or value == "transparent":
        return True
    if re.fullmatch(r"#?(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})", value):
        digits = value.lstrip("#")
        parts = [int(d * 2, 16) for d in digits] if len(digits) < 5 else [int(digits[i:i + 2], 16)
                                                                         for i in range(0, len(digits), 2)]
        return min(parts[:3]) >= 235 or len(parts) == 4 and parts[3] < 26
    function = re.fullmatch(r"(rgb|hsl)a?\(([^()]*)\)", value)
    numbers = re.findall(rf"({_NUMBER})(%?)", function[2]) if function else []
    if len(numbers) < 3:
        return False
    amounts = [float(number) for number, _ in numbers]
    if len(numbers) > 3 and amounts[3] < (10 if numbers[3][1] else 0.1):
        return True
    if function[1] == "hsl":
        return amounts[2] >= 95
    return all(amount >= (92 if percent else 235) for amount, (_, percent) in zip(amounts[:3], numbers, strict=False))


# ------------------------------------------------------------------ tags

def _tags(text: str) -> list[_Tag]:
    """Every tag, in order, up to the ">" that ends it for a browser: one inside a quoted value doesn't."""
    starts = list(_START.finditer(text))
    if not starts:
        return []
    # A closing tag has no room for a mark. "</b x" is none, except for a browser.
    closers = {n for n, m in enumerate(starts) if m[1] and _CLOSING_END.match(text, m.end())}
    comments = _comment_ends(text, starts)
    marks = [(m.end(), n) for n, m in enumerate(starts) if n not in closers]
    marks += [(end.start(), n + len(starts)) for n, end in comments.items() if end and end is not starts[n]]
    real, code = _where(text, sorted(marks))
    paragraph_ends = [m.start() for m in _BLANK_LINE.finditer(text)] + [len(text)]
    real_starts = [m.start() for n, m in enumerate(starts) if n in real or n in closers] + [len(text)]
    tags: list[_Tag] = []
    at, bracket, odd = 0, -1, 0
    for n, m in enumerate(starts):
        if m.start() < at or n in code and not m[2]:
            continue
        found = real.get(n, _Found())
        if n in comments:
            end = comments[n]
            if n not in real or end and end is not m and n + len(starts) not in real:
                raise HiddenTextRefused("comment")   # a comment for some readers, text for others
            at = end.end() if end else len(text)   # never closed: a browser takes the rest for the comment
            tags.append(_Tag(m.start(), at, COMMENT, False, sure=found.sure))
            continue
        name = (m[2] or "").lower()
        certain = n in real or n in closers
        limit = min(_next(paragraph_ends, m.end()),
                    found.block_end if n in real else len(text) if certain else _next(real_starts, m.end()))
        if bracket < m.end():
            bracket = text.find(">", m.end())
            bracket = len(text) if bracket < 0 else bracket
        end, attributes = None, []
        if bracket < limit and not text.startswith("<", m.end()) and (certain or name and odd < 20):
            end = _attributes(text, m.end(), limit, attributes) if name else bracket + 1
            odd += end is None   # every ">" is inside a value: strange, and costs a look at the whole paragraph
        if end:
            at = end
            tags.append(_Tag(m.start(), end, name, m[1] == "/", certain, found.sure or n in closers, found.block_end,
                             attributes))
        elif certain:
            raise HiddenTextRefused(name)
    return tags


def _next(places: list[int], at: int) -> int:
    return places[bisect_left(places, at)]


def _comment_ends(text: str, starts: list[re.Match]) -> dict[int, re.Match | None]:
    """For each start of a comment, what ends it: itself if it is "<!-->"."""
    ends: dict[int, re.Match | None] = {}
    end: re.Match | None = None
    more = True
    for n, m in enumerate(starts):
        if m[3] and m[3].endswith(">"):
            ends[n] = m
        elif m[3]:
            if more and (end is None or end.start() < m.end()):
                end = _COMMENT_END.search(text, m.end())
                more = end is not None
            ends[n] = end if more else None
    return ends


def _attributes(text: str, at: int, limit: int, found: list[tuple[str, str]]) -> int | None:
    """Fills found; the place after the tag's ">", or None when there is none before limit."""
    while m := _ATTRIBUTE.match(text, at, limit):
        value = next((v for v in m.groups()[1:] if v is not None), "")
        found.append((m.group(1).lower(), html.unescape(value)))
        at = m.end()
        if _VALUE.match(text, at, limit):   # what follows is a quote that nothing closes
            return None
    end = _TAG_END.match(text, at, limit)
    return end.end() if end else None


def _end_of(tags: list[_Tag], first: int, text: str) -> int | None:
    """The index of the closing tag that ends tags[first], if that is plain."""
    if tags[first].name == "plaintext" or tags[first].is_style_sheet:   # nothing ends it
        return None
    waiting = [tags[first].name]
    for i in range(first + 1, len(tags)):
        tag = tags[i]
        if not tag.sure:
            return None
        if tag.closing:
            if waiting.pop() != tag.name:
                return None
            if not waiting:
                inside = text[tags[first].end:tag.start]
                made = _MADE_BY_MARKDOWN.get(tag.name)
                if _NOT_PLAIN.search(inside) or made and made.search(inside) \
                        or tag.name not in _BLOCKS and tag.start >= tags[first].block_end:
                    return None
                return i
        elif tag.name not in VOID and tag.name not in ("", COMMENT):
            waiting.append(tag.name)
    return None


@dataclass(frozen=True)
class _Found:
    sure: bool = False    # in HTML for every reader
    block_end: int = 0


def _where(text: str, marks: list[tuple[int, int]]) -> tuple[dict[int, _Found], set[int]]:
    """marks: places inside HTML that begins or ends there, and a number for each. The numbers that come out in HTML
    for at least one reader, and those that come out in code for all. The others are in text: "a <b"."""
    if not marks:
        return {}, set()
    key = f"z{secrets.token_hex(8)}"   # new each time, so that a file can't bring marks of its own
    mark = re.compile(rf" {key}n(\d+) ")
    out, at = [], 0
    for place, n in marks:
        out += [text[at:place], f" {key}n{n} "]
        at = place
    marked = "".join(out) + text[at:]
    line_ends = [m.start() for m in re.finditer("\n", text)] + [len(text)]
    html_in: list[dict[int, int]] = []
    code_in: list[set[int]] = []
    for reader in _READERS:
        html_in.append({})
        code_in.append(set())
        for block in reader.parse(marked):
            block_end = line_ends[min(block.map[1], len(line_ends)) - 1] if block.map else 0
            for token in (block, *(block.children or ())):
                numbers = [int(n) for n in mark.findall(token.content)]
                if token.type in ("html_block", "html_inline"):
                    html_in[-1].update(dict.fromkeys(numbers, block_end))
                elif token.type in ("fence", "code_block", "code_inline"):
                    code_in[-1].update(numbers)
    found = {n: _Found(all(n in h for h in html_in), min(h[n] for h in html_in if n in h))
             for n in set().union(*html_in)}
    return found, set.intersection(*code_in)


def strip(text: str, findings: Counter) -> str:
    """The text without its HTML: hidden elements go with everything inside them, of the others only the tags go.
    Raises HiddenTextRefused."""
    text = _without_notes(text, findings)
    tags, out, at, i = _tags(text), [], 0, 0
    while i < len(tags):
        tag, last = tags[i], i
        if tag.name in ("", COMMENT):
            findings["html_comment"] += 1
        elif tag.real and tag.hides and (tag.name not in VOID or tag.is_style_sheet):
            end = _end_of(tags, i, text)
            if end is None or tag.name == "style" and _sheet_hides(text[tag.end:tags[end].start]):
                raise HiddenTextRefused(tag.name)
            findings["html_hidden"] += 1
            last = end
        else:
            findings["html_tag"] += 1
        out.append(text[at:tag.start])
        at = tags[last].end
        i = last + 1
    return "".join(out) + text[at:]


def _sheet_hides(css: str) -> bool:
    return "@import" in css.lower() or any(hides(rules) for rules in re.findall(r"[^{}]+", css))


# ------------------------------------------------------------------ what Markdown itself doesn't show

def _without_notes(text: str, findings: Counter) -> str:
    """Two places where no reader shows the text:
    - "[docs]: https://... "title"" keeps its address, for the links that use it. Its title goes, and all of it when it
      is no address or has a sentence for a label.
    - Behind the ``` that begins a code block everything goes. A language's name is no finding, more than that is."""
    if not any(sign in text for sign in ("]:", "```", "~~~")):
        return text
    env: dict = {}
    blocks = _READERS[0].parse(text, env)
    lines = text.split("\n")
    for definition in [*env.get("references", {}).values(), *env.get("duplicate_refs", [])]:
        first, end = definition["map"]
        m = _DEFINITION.match("\n".join(lines[first:end]))
        useful = m and m[3].strip("<>#") and len(m[2]) <= MAX_LABEL
        if definition["title"] or not useful:
            findings["md_comment"] += 1
            lines[first:end] = [m[1] if useful else "", *[""] * (end - first - 1)]
    for block in blocks:
        if block.type == "fence" and block.info.strip():
            findings["md_comment"] += _LANGUAGE.fullmatch(block.info.strip()) is None
            before, fence, _ = lines[block.map[0]].partition(block.markup)
            lines[block.map[0]] = before + fence
    return "\n".join(lines)
