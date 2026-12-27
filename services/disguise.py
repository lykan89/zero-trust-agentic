"""Text that looks like something it is not: letters nobody sees, and letters of another alphabet that look like ours.

Used where a check reads the characters of a text: the safe renderer (agent/render.py), the fence around text of others
(agent/labels.py) and web questions (tool_args.py). Uploads have their own cleaner (ingest/cleaning.py), which also
rewrites the text; here it stays as it is, because people read it.
"""
from __future__ import annotations

import re
import unicodedata
from difflib import SequenceMatcher
from itertools import pairwise

# Soft hyphen, zero-width space, word joiner and invisible signs, byte order mark, tag characters and the spare
# variation selectors, and letters and marks that draw nothing: the grapheme joiner, Korean fillers, two Khmer vowels.
# A program can read a message in them, a person sees nothing. Not here: the two joiners and the common variation
# selectors, which Hindi, Persian and emoji need.
HIDDEN = ("\u00ad\u180e\u200b\u2060-\u2064\ufeff\U000e0000-\U000e01ef"
          "\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0")
_HIDDEN = re.compile(f"[{HIDDEN}]")

# Cyrillic and Greek letters that look like a Latin one, and that one.
LOOKALIKES = dict(zip(
    "АВЕЅІЈКМНОРСТУХԚԜаеорсухіјѕһԁԛԝ" "ΑΒΕΖΗΙΚΜΝΟΡΤΥΧοιν",
    "ABESIJKMHOPCTYXQWaeopcyxijshdqw" "ABEZHIKMNOPTYXoiv", strict=True))
_LATIN = str.maketrans(LOOKALIKES)
_MARKS = ("Mn", "Me", "Cf")   # Unicode's marks that take no room, marks around a letter, and signs without a picture


def _of_another_alphabet(c: str) -> bool:
    """A letter of another alphabet with capitals, such as Cyrillic, Greek, Armenian or Cherokee: these have letters
    that look like ours. Not é or ß, and not Chinese or Hindi, which people do write right beside a Latin word."""
    return c.isalpha() and c.lower() != c.upper() and "LATIN" not in unicodedata.name(c, "")


def mixes_alphabets(text: str) -> bool:
    """A letter from A to Z right beside one that may only look like it: "FС-4521" with a Cyrillic С. "Redis это" has a
    space between the two and is fine. Accents and signs that nobody sees don't come between two letters."""
    seen = [c for c in visible(text) if unicodedata.category(c) not in _MARKS]
    return any(a.isascii() and a.isalpha() and _of_another_alphabet(b) or
               b.isascii() and b.isalpha() and _of_another_alphabet(a) for a, b in pairwise(seen))


def marked(text: str) -> bool:
    """A letter from A to Z, a digit or a sign with a mark on it that doesn't belong there: an "F" with a line under it.
    For a text in the form NFKC: é is one letter there, and accents on letters outside ASCII stay as they are."""
    return any(a.isascii() and unicodedata.category(b) in ("Mn", "Me") for a, b in pairwise(text))


def visible(text: str) -> str:
    return _HIDDEN.sub("", text)


def pretends_to_be(text: str, word: str) -> bool:
    """Does the text begin with this word (letters a to z), as a reader sees it? Signs and spaces don't count, and a
    letter of another alphabet that isn't in the table above may stand for any. In a word as long
    as our tag's, one wrong letter doesn't matter, nor one or two that are missing: a model reads it as the right one,
    and a tag too many that goes does no harm."""
    seen = visible(unicodedata.normalize("NFKC", text)).translate(_LATIN).lower()
    letters = "".join(c for c in seen if c.isalpha())[:len(word)]
    same = sum(a == b for a, b in zip(letters, word, strict=False))
    unknown = sum(not c.isascii() for c in letters)
    return (len(letters) == len(word) and same >= len(word) // 2 and same + unknown >= len(word) - 1
            or SequenceMatcher(None, letters, word).ratio() > 0.9)
