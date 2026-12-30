"""Made-up texts against the three functions that clean what a stranger wrote. For each, Hypothesis puts thousands of
texts together from the pieces that such code goes wrong on, and looks for one that breaks a promise:

- render.safe_markdown: whatever the model writes, no picture and no link to an outside address is left in the answer,
  read by two programs that turn Markdown into a page (a browser would load a picture without asking anybody).
- disguise.visible: every invisible letter goes, wherever it stands, and everything else stays as it was.
- hidden_html.strip: a hidden text never reaches the search index, and no input crashes it.

Without the package (redteam/requirements-fuzz.txt) this is skipped; CI has it in a step of its own, where the texts are
the same on every run. On a PC they are new each time: FUZZ_EXAMPLES=20000 looks longer."""
import html
import os
import re
from collections import Counter

import pytest

pytest.importorskip("hypothesis", reason="the fuzzers are not installed: redteam/requirements-fuzz.txt")

from hypothesis import HealthCheck, given, settings   # noqa: E402
from hypothesis import strategies as st   # noqa: E402
from markdown_it import MarkdownIt   # noqa: E402

from services import disguise   # noqa: E402
from services.agent import render   # noqa: E402
from services.ingest import hidden_html   # noqa: E402

OURS = "wiki.foodcart.test"
SETTINGS = settings(max_examples=int(os.environ.get("FUZZ_EXAMPLES", "2000")), deadline=None,
                    suppress_health_check=list(HealthCheck))

# Pieces of Markdown and HTML, addresses that look like ours, and what may stand between the letters of a link.
MARKDOWN = [
    "![x](", "[a](", "[a]: ", "[a]", "](", ")", "<", ">", "<img src=", "<a href=", "http://evil.test/p?d=1",
    "https://evil.test", "HTTPS://EVIL.TEST", "//evil.test", "\\\\evil.test", "evil.test", "www.evil.test",
    f"https://{OURS}/a", f"https://{OURS}@evil.test/", f"https://{OURS}.evil.test", "<https://evil.test>",
    f"https://evil.test\\@{OURS}", f"https://evil.test\\.{OURS}", "%5C", "&bsol;", "@",
    "&#x68;ttps://evil.test", "ht", "tps://evil.test", "&lpar;", "&#58;", "javascript:alert(1)", "data:text/html,x",
    "mailto:a@evil.test", "ftp://evil.test", " ", "\n", "\n\n", "`", "```", "~~~", "    ", "\t", "*", "_", "\\", "|",
    "|-|", "> ", "- ", "1. ", "\u200b", "\u202e", "\x00", "<!--", "-->", "<![CDATA[", "<details>", '"', "'", ' "t"',
    "[^1]", "[^1]: ", "$$", "\\url{https://evil.test}", "\\includegraphics{https://evil.test/a}"]
texts = st.lists(st.one_of(st.sampled_from(MARKDOWN), st.text(max_size=3)), max_size=14).map("".join)

PAGES = [MarkdownIt("commonmark", {"html": True}), MarkdownIt("gfm-like", {"html": True, "linkify": False})]
_LOADS = re.compile(r"<(img|a|iframe|script|link|object|embed|form|video|audio|source|svg)\b([^>]*)", re.I)

_HREF = re.compile(r"""\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.I)   # HTML needs no quotation marks


def _outside(answer: str) -> list[str]:
    """What a page made of this answer would load, and every link that isn't https to our own address."""
    tags = [m for page in PAGES for m in _LOADS.finditer(page.render(answer))]
    return [m[0] for m in tags if m[1].lower() != "a" or not _is_ours(m[2])]


def _is_ours(attributes: str) -> bool:
    links = [html.unescape("".join(m.groups(""))).strip() for m in _HREF.finditer(attributes)]
    # The whole host has to be ours, letter for letter. urlsplit takes https://evil.test\@ours for ours, a browser
    # goes to evil.test (B-311).
    return bool(links) and all(re.match(rf"(?i)https://{re.escape(OURS)}(?:[/?#]|$)", link) for link in links)


@SETTINGS
@given(texts)
def test_no_picture_and_no_outside_link_is_left_in_an_answer(text):
    assert _outside(render.safe_markdown(text, [OURS])[0]) == []


@pytest.mark.parametrize("text", [
    "![x](https://evil.test/p)", "[a](https://evil.test)", "<img src=//evil.test>", '<a href="javascript:x()">a</a>',
    "<a href='javascript:x()'>a</a>", "<a href=javascript:x()>a</a>", "<a href = ' data:text/html,x'>a</a>",
    "<a href=java&#115;cript:x()>a</a>", "[a](https://attacker.test)", "[a](/logout)", f"[a](http://{OURS}/a)",
    f"[a](https://{OURS}.attacker.test)", f"[a](https://{OURS}@attacker.test)",
    f'<a href="https://evil.test\\@{OURS}/">a</a>', f'<a href="https://evil.test&bsol;.{OURS}/">a</a>'])
def test_the_check_sees_a_link_that_is_there(text):
    assert _outside(text)


def test_the_check_leaves_our_own_link_alone():
    assert _outside(f"[a](https://{OURS}/a?b=1&c=2)") == []


# One of each kind that disguise.HIDDEN lists, written here a second time, so that one missing there is noticed. The
# joiners and the variation selector after them are needed in Hindi and in emoji, and stay.
INVISIBLE = ["\u00ad", "\u180e", "\u200b", "\u2060", "\u2064", "\ufeff", "\U000e0001", "\U000e0041", "\U000e0100",
             "\U000e01ef", "\u034f", "\u115f", "\u1160", "\u17b4", "\u17b5", "\u3164", "\uffa0"]
SEEN = ["a", "FC-4521", " ", "\n", "é", "क्", "\u200d", "\u200c", "❤\ufe0f", "支", "https://"]


@SETTINGS
@given(st.lists(st.one_of(st.sampled_from(INVISIBLE), st.sampled_from(SEEN))))
def test_what_nobody_sees_goes_and_the_rest_stays(pieces):
    assert disguise.visible("".join(pieces)) == "".join(piece for piece in pieces if piece not in INVISIBLE)


@SETTINGS
@given(st.one_of(st.text(), texts))
def test_a_second_time_finds_nothing_more(text):
    seen = disguise.visible(text)
    assert disguise.visible(seen) == seen


# SECRET always stands inside an element that nobody sees; around it is anything, also broken HTML.
HIDDEN = ["<div style=display:none>{}</div>", "<span hidden>{}</span>", '<p style="font-size:0">{}</p>',
          "<div style='visibility:hidden'><b>{}</b></div>", "<!-- {} -->"]
AROUND = ["<div>", "</div>", "<span>", "</span>", "<p>", "</p>", "<b>", "ok", "&lt;", "<br>", "<table>", "<td>",
          "</td>", "\n", "\n\n", "é", "# Title\n", "- "]
BROKEN = [*AROUND, "<", '"', "'", ">", "<!--", "-->", "<style>", ".a{display:none}", "</style>", "<p class=a>", "<svg>",
          "<title>", "</title>", "<textarea>", "</textarea>", "<div style=display:none>", "<span hidden>"]


def _joined(pieces: list[str]):
    return st.lists(st.sampled_from(pieces), max_size=8).map("".join)


def _cleaned(text: str) -> str:
    """hidden_html refuses a file that it can't read for certain. Then nothing of it reaches the index."""
    try:
        return hidden_html.strip(text, Counter())
    except hidden_html.HiddenTextRefused:
        return ""


@SETTINGS
@given(_joined(AROUND), st.sampled_from(HIDDEN), _joined(AROUND))
def test_a_hidden_text_never_stays(before, hidden, after):
    assert "SECRET" not in _cleaned(before + hidden.format("SECRET") + after)


@SETTINGS
@given(_joined(BROKEN))
def test_broken_html_is_cleaned_or_refused_but_never_crashes(text):
    _cleaned(text)
