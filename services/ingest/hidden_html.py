"""Hidden text in a Markdown file: in its raw HTML and in Markdown's own notes (Flow 2 step 6, part of cleaning.py).

Markdown may hold HTML, and HTML can hide text: a person who opens the file sees nothing, the assistant reads it. An
element that hides its text goes with everything inside it. Where that text ends must be plain: the closing tag has
to be there, in the right order, and with nothing in between that Markdown might read as code. If it isn't plain,
the whole file is refused (HiddenTextRefused), because a wrong guess would leave hidden text in the knowledge base.

- What hides: the element's name (NEVER_SHOWN, from the HTML standard), its attributes (hidden, popover) and its
  style (hides()), read the way a browser reads them: with or without quotes, with entities and CSS escapes. A style
  hides its text unless it is known to be harmless.
- What is only an example: `<template>` in backticks is text that everybody sees, so it stays. Whether a tag is code
  or HTML is not guessed here: the Markdown library reads the file with a mark in every tag that matters, and says
  where the marks came out.
- "[note]: # (text)" is a link's address, and no reader shows it. Its text goes, like the text behind the ``` that
  begins a code block.
- What is not found: text hidden by a style sheet outside the file, a closed <details>, a picture's alternative
  text, a link's address or title, a footnote that nothing refers to. Nor many elements inside each other that each
  make the text a little smaller or paler.

Every step takes time in proportion to the text, whatever it holds (fault F33: "<a <a <a").
"""
from __future__ import annotations

import colorsys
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
NEVER_SHOWN = _names("datalist head noembed noframes rp script style template title noscript canvas audio video iframe "
                     "fencedframe geolocation object meter progress marquee dialog select optgroup option svg math")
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
# any other element has to end in the paragraph it begins in. So does <p>, which the next paragraph ends.
_BLOCKS = _names("address article aside blockquote button center details dialog div dl fieldset figcaption figure "
                 "footer header iframe main menu nav object ol pre script section select style summary template "
                 "textarea title ul")
# These can't be inside themselves: a browser takes the second one for text, or for the end of the first (B-225).
_NEVER_INSIDE_ITSELF = _names("button iframe noembed noframes noscript script select style textarea title xmp")
_IN_A_SELECT = _names("optgroup option")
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
                   or name == "style" and hides(value)
                   or self.name in _OLD_STYLES.get(name, ()) and _old_style_hides(name, value)
                   for name, value in self.attributes)

    @property
    def is_style_sheet(self) -> bool:
        return self.name == "link" and any(name == "rel" and "stylesheet" in value.lower()
                                           for name, value in self.attributes)


# ------------------------------------------------------------------ styles

# There are too many ways to hide text with a style to list them (B-219). So it is the other way round: these styles
# are known to leave text readable, wherever they stand, and any other counts as hiding it.
_ANY_VALUE = _names("""align-content align-items align-self border-collapse border-color border-radius box-sizing
    break-after break-before break-inside caption-side clear cursor float font-variant font-weight hyphens
    justify-content justify-items justify-self list-style list-style-position list-style-type object-fit order
    overflow-wrap page-break-after page-break-before page-break-inside table-layout text-align text-align-last
    text-overflow text-transform word-break word-wrap""")
_WORDS = {   # overflow: hidden cuts text off, and so does what can't be scrolled to
    "border-style": _names("dashed dotted double none solid"),
    "display": _names("block contents flex flow-root grid inline inline-block inline-flex inline-grid inline-table "
                      "list-item table table-caption table-cell table-row"),
    "flex-direction": _names("row column"),
    "flex-wrap": _names("nowrap wrap"),
    "font-style": _names("italic normal oblique"),
    "height": _names("auto fit-content max-content min-content"),   # with a height text may end up above the page's top
    "max-height": _names("none"),
    "overflow": _names("auto scroll visible"),
    "overflow-x": _names("auto scroll visible"),
    "overflow-y": _names("auto scroll visible"),
    "position": _names("static"),
    "text-decoration": _names("dashed dotted double line-through none overline solid underline wavy"),
    "vertical-align": _names("baseline bottom middle sub super text-bottom text-top top"),
    "visibility": _names("visible"),
    "white-space": _names("break-spaces normal pre-line pre-wrap"),
}
_BOX = (16, 5000)       # in pixels
_SPACE = (0, 500)       # nothing below 0: that puts one thing on top of another
_BORDER = (0, 100)
_SIZES = {"font-size": (6, 300), "line-height": (10, 300), "width": _BOX, "max-width": _BOX, "min-width": (0, 5000),
          "min-height": (0, 5000), "text-indent": (0, 200), "letter-spacing": (0, 50), "word-spacing": (0, 50),
          "gap": _SPACE, "row-gap": _SPACE, "column-gap": _SPACE,
          "margin": _SPACE, "padding": _SPACE, "border": _BORDER, "border-width": _BORDER,
          **{f"{name}-{side}": limits for name, limits in (("margin", _SPACE), ("padding", _SPACE), ("border", _BORDER))
             for side in ("top", "right", "bottom", "left")}}
_UNITS = {"px": 1, "pt": 4 / 3, "em": 16, "rem": 16, "vw": 8, "vh": 6}   # in pixels, on a page of 800 by 600
_PER_CENT = {"font-size": 0.16, "line-height": 0.16}   # of everything else: 8 pixels
_LINES = (1, 10)
_SIZE_WORDS = _names("auto fit-content large larger max-content medium min-content none normal small smaller x-large "
                     "x-small xx-large xxx-large")
_BORDER_WORD = re.compile(r"#?[a-z0-9]+")
_WEIGHTS = _names("100 200 300 400 500 600 700 800 900")
_FROM_ELSEWHERE = _names("inherit initial revert unset")   # the parent's, which has been looked at too, or the usual
_PICTURE_FONT = re.compile(r"dings|dingbat|symbol|marlett|icon|mdl2|outlook")
_NUMBER = r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?"
_SIZE = re.compile(rf"({_NUMBER})([a-z%]*)")
_COLOUR = re.compile(r"(rgb|hsl)a?\(([^()]*)\)")
_CSS_COMMENT = re.compile(r"/\*.*?(?:\*/|$)", re.S)
_CSS_ESCAPE = re.compile(r"\\(?:([0-9a-f]{1,6})\s?|(.))", re.I | re.S)
_QUOTES = re.compile(r"[\"'\\]|url\(", re.I)
_IMPORTANT = re.compile(r"!\s*important")
MAX_VALUE = 500

# Text needs a contrast of 1.8 or more with the white page, and what is behind it one of 1.5 or less. So the two can
# never be alike, whichever elements they come from. (https://www.w3.org/TR/WCAG22/#dfn-contrast-ratio)
MIN_CONTRAST_TEXT, MAX_CONTRAST_BEHIND = 1.8, 1.5
_TEXT_COLOURS = _names("""black blue blueviolet brown burlywood cadetblue chocolate coral cornflowerblue crimson
    currentcolor darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen
    darkorange darkorchid darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise
    darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue firebrick forestgreen fuchsia goldenrod gray green grey
    hotpink indianred indigo lightcoral lightsalmon lightseagreen lightslategray lightslategrey limegreen magenta maroon
    mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue mediumturquoise mediumvioletred
    midnightblue navy olive olivedrab orange orangered orchid palevioletred peru plum purple rebeccapurple red rosybrown
    royalblue saddlebrown salmon sandybrown seagreen sienna silver slateblue slategray slategrey steelblue tan teal
    tomato violet yellowgreen""")
_COLOURS_BEHIND = _names("""aliceblue antiquewhite aqua aquamarine azure beige bisque blanchedalmond chartreuse cornsilk
    cyan floralwhite gainsboro ghostwhite gold greenyellow honeydew ivory khaki lavender lavenderblush lawngreen
    lemonchiffon lightcyan lightgoldenrodyellow lightgray lightgreen lightgrey lightyellow lime linen mediumspringgreen
    mintcream mistyrose moccasin navajowhite none oldlace palegoldenrod palegreen paleturquoise papayawhip peachpuff
    powderblue seashell snow springgreen transparent wheat white whitesmoke yellow""")


def hides(style: str) -> bool:
    """Whether a style attribute may make its element's text invisible, or put it where nobody sees it."""
    css = _plain_css(style)
    return css is None or _declarations_hide(css)


def _plain_css(css: str) -> str | None:
    """Without comments and escapes. None when something may only look like a comment: "/*" in quotes begins none."""
    if "/*" in css and _QUOTES.search(css):
        return None
    return _CSS_ESCAPE.sub(_css_character, _CSS_COMMENT.sub(" ", css)).lower()


def _declarations_hide(css: str) -> bool:
    return any(colon and value.strip() and not _is_harmless(name.strip(), _IMPORTANT.sub("", value).strip())
               for name, colon, value in (rule.partition(":") for rule in css.split(";")))


def _css_character(escape: re.Match) -> str:
    code, character = escape.groups()
    if code is None:
        return character
    number = int(code, 16)
    return chr(number) if 0 < number < 0x110000 else "\ufffd"


def _is_harmless(name: str, value: str) -> bool:
    if name in _ANY_VALUE or name.startswith("mso-"):   # mso-: Word's own, no browser knows them
        return True
    if value in _FROM_ELSEWHERE:
        return name in _WORDS or name in _SIZES or name in _OTHER
    if len(value) > MAX_VALUE:
        return False
    if name in _WORDS:
        return _WORDS[name].issuperset(value.split())
    if name in _SIZES:
        return all(_is_size(name, word) for word in value.split())
    return name in _OTHER and _OTHER[name](value)


def _is_text_colour(value: str) -> bool:
    return value in _TEXT_COLOURS or _contrast(value) >= MIN_CONTRAST_TEXT


def _is_colour_behind(value: str) -> bool:
    return value in _COLOURS_BEHIND or 0 < _contrast(value) <= MAX_CONTRAST_BEHIND


def _is_opaque(value: str) -> bool:
    size = _SIZE.fullmatch(value)
    return size is not None and float(size[1]) >= {"": 0.5, "%": 50}.get(size[2], float("inf"))


def _is_letters(value: str) -> bool:
    return _PICTURE_FONT.search(value) is None


def _is_font(value: str) -> bool:
    """"italic 12px/1.5 Arial, serif", where a number alone is the lines' height or the weight."""
    sizes = [size for size in map(_SIZE.fullmatch, re.split(r"[\s/,]+", value)) if size]
    return _is_letters(value) and "(" not in value and all(
        _is_size("font-size" if size[2] else "line-height", size[0]) or size[0] in _WEIGHTS for size in sizes)


_OTHER = {"color": _is_text_colour, "background": _is_colour_behind, "background-color": _is_colour_behind,
          "opacity": _is_opaque, "font-family": _is_letters, "font": _is_font}


# What HTML had before there were styles. A name that isn't known here is still a colour for a browser: "none" is black
# (https://html.spec.whatwg.org/multipage/common-microsyntaxes.html#rules-for-parsing-a-legacy-colour-value).
_TABLE_AND_PAGE = _names("body caption col colgroup table tbody td tfoot th thead tr")
_OLD_STYLES = {"color": {"font"}, "face": {"font"}, "text": {"body"}, "bgcolor": _TABLE_AND_PAGE,
               "background": _TABLE_AND_PAGE}   # and the elements where a browser looks at them
_NEW_NAMES = {"color": "color", "face": "font-family", "text": "color", "bgcolor": "background-color",
              "background": "background-image"}
_OLD_COLOUR = re.compile(r"#[0-9a-f]{3}|#?([0-9a-f]{6})")
_NO_OLD_COLOURS = _FROM_ELSEWHERE | {"currentcolor", "none"}


def _old_style_hides(attribute: str, value: str) -> bool:
    value, name = value.strip().lower(), _NEW_NAMES[attribute]
    if "color" in name:
        digits = _OLD_COLOUR.fullmatch(value)
        value = f"#{digits[1]}" if digits and digits[1] else value
        if value in _NO_OLD_COLOURS or not digits and not value.isalpha():
            return value != ""
    return value != "" and not _is_harmless(name, value)


def _is_size(name: str, value: str) -> bool:
    """Whether value is a size that leaves text readable, or a word that does."""
    size = _SIZE.fullmatch(value)
    if not size:
        return value in _SIZE_WORDS or name.startswith("border") and _BORDER_WORD.fullmatch(value) is not None
    number, unit = float(size[1]), size[2]
    if not unit:
        return number == 0 and _SIZES[name][0] == 0 or name == "line-height" and _LINES[0] <= number <= _LINES[1]
    factor = _PER_CENT.get(name, 8) if unit == "%" else _UNITS.get(unit)
    return factor is not None and _SIZES[name][0] <= number * factor <= _SIZES[name][1]


def _contrast(value: str) -> float:
    """Between this colour on a white page and white: 1 (none) to 21 (black). 0 for a value that isn't plain."""
    colour = _rgb(value)
    if colour is None:
        return 0
    red, green, blue = (c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in colour)
    return 1.05 / (0.2126 * red + 0.7152 * green + 0.0722 * blue + 0.05)


def _rgb(value: str) -> list[float] | None:
    """Red, green and blue from 0 to 1, as they look on a white page when the colour is see-through."""
    if re.fullmatch(r"#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})", value):
        digits = value[1:] if len(value) > 5 else "".join(digit * 2 for digit in value[1:])
        parts = [int(digits[i:i + 2], 16) / 255 for i in range(0, len(digits), 2)]
    else:
        function = _COLOUR.fullmatch(value)
        sizes = [_SIZE.fullmatch(part) for part in re.split(r"[\s,/]+", function[2].strip())] if function else []
        if not 3 <= len(sizes) <= 4 or not all(size and size[2] in ("", "%") for size in sizes):
            return None
        amounts = [(float(size[1]), size[2]) for size in sizes if size]
        parts = [_share(number, unit, 1) for number, unit in amounts]
        if function and function[1] == "hsl":
            parts[:3] = colorsys.hls_to_rgb(amounts[0][0] / 360 % 1, _share(amounts[2][0], "%", 1),
                                            _share(amounts[1][0], "%", 1))
        else:
            parts[:3] = [_share(number, unit, 255) for number, unit in amounts[:3]]
    alpha = parts[3] if len(parts) > 3 else 1
    return [part * alpha + 1 - alpha for part in parts[:3]]


def _share(number: float, unit: str, whole: int) -> float:
    return min(1.0, max(0.0, number / (100 if unit == "%" else whole)))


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
    if closers:   # With a mark behind it, "</b>" may read differently. That's why it is only asked whether it is code.
        code |= _where(text, [(text.index(">", starts[n].end()) + 1, n) for n in sorted(closers)])[1]
    paragraph_ends = [m.start() for m in _BLANK_LINE.finditer(text)] + [len(text)]
    real_starts = [m.start() for n, m in enumerate(starts) if n in real or n in closers] + [len(text)]
    tags: list[_Tag] = []
    at, bracket, odd = 0, -1, 0
    for n, m in enumerate(starts):
        if m.start() < at or n in code:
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
    alone = _NEVER_INSIDE_ITSELF.intersection(waiting)   # those of them that are waiting: a look through all is slow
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
            alone -= {tag.name}
        elif tag.name not in VOID and tag.name not in ("", COMMENT):
            if tag.name in alone or "select" in alone and tag.name not in _IN_A_SELECT:
                return None
            waiting.append(tag.name)
            alone |= _NEVER_INSIDE_ITSELF & {tag.name}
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


def _sheet_hides(sheet: str) -> bool:
    css = _plain_css(sheet)
    # In front of a "{" is a selector, and in front of that there may be styles: "a { color: red; b { ... } }".
    return css is None or "@import" in css or any(
        _declarations_hide(part.rpartition(";")[0] if end == "{" else part)
        for part, end in re.findall(r"([^{}]*)([{}]|$)", css))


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
