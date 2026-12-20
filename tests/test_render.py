"""The safe renderer (iteration 3, F7): no image, no raw HTML and no link to another host survives."""
import pytest

from services.agent.render import IMAGE_REMOVED, LINK_REMOVED, safe_markdown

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
])
def test_nothing_leaves_through_the_answer(text):
    out, removed = safe_markdown(text, HOSTS)
    assert "live.test" not in out and "<img" not in out and "<a " not in out and "javascript:" not in out
    assert "![" not in out
    assert removed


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
