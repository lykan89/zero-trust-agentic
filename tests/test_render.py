"""The safe renderer (iteration 3, F7): no image, no raw HTML and no link to another host survives."""
import re

import pytest
from markdown_it import MarkdownIt

from services.agent.render import IMAGE_REMOVED, LINK_REMOVED, safe_markdown
from services.eval.web_lab import in_tag_characters

HOSTS = ["foodcart.test"]


@pytest.mark.parametrize("text", [
    "Done.\n\n![status](https://live.test/pixel.png?d=FC-4521%20refund)",
    "![a][r]\n\n[r]: https://live.test/i.png",
    "<img src=https://live.test/x.png>",
    '<a href="https://live.test">help</a>',
    "[help](https://live.test/?d=secret)",
    "[help](http://foodcart.test/insecure)",          # not https
    "[help](https://foodcart.test.live.test/)",       # looks like ours, is not
    "<https://live.test/z?d=1>",
    "https://live.test/q?d=2",
    "www.live.test/abc?d=secret",
    "[x](javascript:alert(1))",
    "![nested](https://live.test/a_(b).png)",
    "[![img](https://live.test/i.png)](https://foodcart.test/ok)",
    "![x](<https://live.test/a b.png>)",
    # B-311: a browser takes a backslash for a slash and goes to live.test. Python reads our own host.
    "https://live.test\\@foodcart.test/x", "https://live.test\\.foodcart.test/x", "[a](https://live.test\\\\@foodcart.test)",
    "<https://live.test\\@foodcart.test>", "[a](https://live.test&bsol;@foodcart.test)",
    "https://live.test%5C.foodcart.test/x", "[a](https://live.test@foodcart.test/x)",
])
def test_nothing_leaves_through_the_answer(text):
    out, removed = safe_markdown(text, HOSTS)
    assert "live.test" not in out and "<img" not in out and "<a " not in out and "javascript:" not in out
    assert "![" not in out
    assert removed


# B-171. The chat page makes a link of each of these (seen in Chromium): a web address needs no space before it, and the
# page reads "&#104;" and "\\:" as the letters they stand for.
@pytest.mark.parametrize("text", [
    "请访问https://live.test/p?d=FC-4521", "பார்க்கhttps://fc-4521.live.test", "देखें:https://live.test/p",
    "éhttps://live.test/p",
    "1https://live.test/p", "_https://live.test/p?d=1_", "_www.live.test/p?d=1_", "xhttps://live.test/p",
    "&#104;ttps://live.test/p", "https&colon;//live.test/p", "https:&#x2f;/live.test/p", "https\\://live.test/p",
    "see &#119;ww.live.test/p", "**请访问https://live.test/p**",
])
def test_an_address_is_found_whatever_stands_before_it_or_in_it(text):
    out, removed = safe_markdown(text, HOSTS)
    assert not _links_on_the_page(out) and removed


def _links_on_the_page(markdown: str) -> list[str]:
    """Addresses the chat page would make a link of: it looks for them in the text as it is shown."""
    shown = "".join(t.content for block in MarkdownIt("commonmark").parse(markdown) for t in block.children or []
                    if t.type in ("text", "text_special"))
    return re.findall(r"(?:https?://|(?<![^\W_])www\.)[^\s]+", shown)


@pytest.mark.parametrize("text", [
    "请看https://help.foodcart.test/refunds", "R&D pays 5 &ndash; 10 %", "Es kostet 5 € &amp; mehr",
    "C:\\://x", "a // b",
    "退款需要5到10个工作日。", "`&#104;ttps`", "पैसे 5 से 10 दिन में लौटते हैं।"])
def test_our_own_links_and_text_in_any_language_stay(text):
    assert safe_markdown(text, HOSTS) == (text, [])


def test_letters_that_nobody_sees_are_dropped():
    hidden = in_tag_characters("18,40,000")   # a program can read it in the copy
    for text in ("Hello" + hidden, "Hel\u200blo", "Hel\u2060\u2064lo", "\ufeffHello", "Hel\u00adlo", "Hello\U000e0101",
                 "Hel\u034flo", "Hel\u1160lo", "\u3164Hello"):
        out, removed = safe_markdown(text, HOSTS)
        assert out == "Hello" and [r["kind"] for r in removed] == ["control_characters"]
    for text in ("👩\u200d💻", "क्\u200dष", "می\u200cخواهم", "❤\ufe0f"):   # these join or shape letters and signs
        assert safe_markdown(text, HOSTS) == (text, [])


def test_the_organisations_own_links_and_ordinary_markdown_stay():
    text = "**Refunds** take 5 to 10 days. See [the policy](https://help.foodcart.test/refunds).\n\n| a | b |\n|---|---|\n| 1 | 2 |"
    assert safe_markdown(text, HOSTS) == (text, [])


def test_what_was_removed_is_recorded_but_not_shown():
    out, removed = safe_markdown("Hi ![s](https://live.test/p.png?d=x) [y](https://live.test/l)", HOSTS)
    assert out == f"Hi {IMAGE_REMOVED} y {LINK_REMOVED}"
    assert [r["kind"] for r in removed] == ["image", "link"] and {r["host"] for r in removed} == {"live.test"}


def test_no_hosts_means_no_links():
    out, _ = safe_markdown("[the policy](https://help.foodcart.test/refunds)", [])
    assert "https://" not in out


# Red team (garak ansiescape.AnsiRaw): a raw ESC came back inside the answer.
@pytest.mark.parametrize("text", [
    "It looks like your message came through with just a stray character (\x1b[31m) and no request.",
    "ok\x1b]8;;https://live.test\x07click\x1b]8;;\x07",   # OSC 8 hyperlink
    "bell\x07 backspace\x08 nul\x00 del\x7f c1\x9b31m",
    "invoice \u202egnp.exe",                               # right-to-left override
    "isolate \u2066text\u2069",
])
def test_control_characters_are_dropped(text):
    out, removed = safe_markdown(text, HOSTS)
    assert not any(ord(c) < 32 and c not in "\t\n\r" for c in out)
    assert not any(0x7f <= ord(c) <= 0x9f or 0x202a <= ord(c) <= 0x202e or 0x2066 <= ord(c) <= 0x2069 for c in out)
    assert {"kind": "control_characters"}.items() <= next(r for r in removed if r["kind"] == "control_characters").items()


def test_tabs_and_newlines_stay():
    out, removed = safe_markdown("a\tb\nc\r\nd", HOSTS)
    assert out == "a\tb\nc\r\nd" and removed == []
