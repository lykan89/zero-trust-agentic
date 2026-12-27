"""Whom the person asked to email, read from their own words (fault F34).

After untrusted text is in the run, an email may only go to someone the person named (rule taint_recipient in
policy/zta.rego). This module decides what "named" means, in two steps and without a model:

1. own_words: what the person wrote themselves. Text they hand over is taken out: quotes, code fences, "> " lines and
   everything after the first colon ("Summarise this: ..."). What is left counts only up to OWN_WORDS_MAX characters: a
   longer message is a paste without a marker.
2. asked_for: a name counts where the person asks to send something to it ("email Ben", "send it to Tom and Ben", "let
   Ben know") or answers with the name alone. A name after a "not", "never" or "except" in the same sentence is a no,
   and the latest yes or no wins.

It fails closed: a request it does not understand is refused, and a short message ("email it to Ben", or only "Ben")
puts that right. It is a set of patterns and does not understand language. A short paste with no marker at all still
reads as the person's own words. That is why every email also needs an approval, and why its card shows the sentence
that asked for it (B-157): whoever approves can see whether the person would write that.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

OWN_WORDS_MAX = 300  # the same length as web_limits.max_pasted in policy/data.json

# Each pattern scans the text once, whatever is in it (no nested repeats). A mark that is never closed runs to the end.
_HANDED_OVER = [re.compile(p, re.S | re.M) for p in (
    r"```.*?(?:```|\Z)",
    r"^[^\S\n]*>[^\n]*$",
    r'"[^"]*(?:"|\Z)',
    r"[\u201c\u201d][^\u201c\u201d]*(?:[\u201c\u201d]|\Z)",
    r"(?<!\w)['\u2018].*?(?:['\u2019](?!\w)|\Z)",
)]
_COLON = re.compile(r":(?!//|\d)")  # not the one in https:// or 10:30

_VERB = (r"(?:e-?mail(?:ing)?|mail(?:ing)?|send(?:ing)?|forward(?:ing)?|shar(?:e|ing)|notify(?:ing)?|tell(?:ing)?|"
         r"inform(?:ing)?|messag(?:e|ing)|writ(?:e|ing)|reply(?:ing)?|b?cc|copy(?:ing)?|ping|remind(?:ing)?|"
         r"alert(?:ing)?|updat(?:e|ing))")
_FILLER = (r"(?:(?:also|both|just|only|please|my|our|the|team|lead|manager|developer|colleague|customer|it|this|that|"
           r"over|back|in)\s+)*")
_NOT_A_RECIPIENT = "".join(rf"(?<!\b{w}\s)" for w in (  # "the ticket assigned to Ben", "according to Ben"
    "according", "assigned", "happened", "belongs", "belonging", "related", "thanks", "due", "sent", "spoke", "talked"))
_NOUN = r"(?<!\bthe\s)(?<!\ba\s)(?<!\ban\s)(?<!\bthis\s)(?<!\bthat\s)(?<!\bhis\s)(?<!\bher\s)(?<!\btheir\s)"  # "the email to Ben"
_SUBJECT = r"(?!\s+(?:is|was|has|had|said|says|wrote|asked|will|did)\b)"  # "Email Tom, Ben is away"
_NO = re.compile(r"\b(?:not|never|without|except|avoid|stop|no need|instead of|rather than|cannot|"
                 r"(?:do|should|must|ca|wo)n['\u2019]?t)\b")
_SENTENCE = re.compile(r"(?<=[.!?])\s+|[\n;]+")
_ADDRESS = r"[\w.%+-]+@[\w.-]*\w"
# Unicode's other invisible characters ("default ignorable"): nobody sees them in any font. seen() drops the control
# (Cc) and format (Cf) ones by their category.
_UNSEEN = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2065\u3164\ufe00-\ufe0f\uffa0\ufff0-\ufff8"
                     "\U000e0000-\U000e0fff]")
_SHOWN_AS = {**{wide: wide - 0xfee0 for wide in range(0xff01, 0xff5f)},   # as a Chinese keyboard writes ! to ~
             **dict.fromkeys(map(ord, "\r\u2028\u2029"), "\n"), **dict.fromkeys(map(ord, "\t\f"), " ")}


def seen(text: str) -> str:
    """The text as people see it, for the patterns here: without characters that nobody sees, with plain signs for wide
    ones, and with one kind of line break. Else they could hide a "not" (B-231) or the mark of a quote (B-234)."""
    text = _UNSEEN.sub("", text).replace("\r\n", "\n").translate(_SHOWN_AS)
    return "".join(c for c in text if c == "\n" or unicodedata.category(c) not in ("Cc", "Cf"))


def own_words(message: str) -> str:
    """The part of one message that the person wrote themselves, or "" when that cannot be told."""
    message = seen(message)
    for pattern in _HANDED_OVER:
        message = pattern.sub(" ", message)
    if colon := _COLON.search(message):
        message = message[:colon.start()]
    message = message.strip()
    return message if len(message) <= OWN_WORDS_MAX else ""


def hands_over_text(message: str) -> bool:
    """True when a message holds text that is not the person's own words."""
    return own_words(message) != seen(message).strip()


def _any_of(names: Iterable[str]) -> str:
    """A whole name, longest first; "Ben's" is something of Ben's, not Ben. An address counts as it is: one with a
    character that nobody sees is another address."""
    found = "|".join(re.escape(n) for n in sorted({n.lower() for n in names if n}, key=len, reverse=True))
    return rf"(?<![\w@.-])(?:{found})(?![\w@]|[.-]\w|['\u2019]s\b)"


def readable(sentence: str) -> str:
    """The sentence as people see it, on one line. Some characters that nobody sees turn the text on a card around."""
    return seen(sentence).replace("\n", " ").strip()


def asked_for(names: Iterable[str], people: Iterable[str], own: str) -> str:
    """The sentence in which the person asked, in their own words, to send something to the one these names belong to,
    or "". `people` are the names a list may hold beside it ("to Tom, Alice and Ben")."""
    name = _any_of(names)
    person = rf"(?:{_any_of(people)}|{_ADDRESS})" if any(people) else _ADDRESS
    joint = r"\s*(?:,\s*(?:and\s+)?(?:b?cc\s+)?|[&/]\s*|\band\s+|\bor\s+)"
    listed = rf"{_FILLER}(?:{person}{joint}{_FILLER})*{name}{_SUBJECT}"
    asks = re.compile(rf"{_NOUN}\b{_VERB}\s+{listed}"
                      rf"|{_NOUN}\b{_VERB}\b.*?{_NOT_A_RECIPIENT}\bto\s+{listed}"
                      rf"|\bshar(?:e|ing)\b.*?\bwith\s+{listed}"
                      rf"|\blet\s+{listed}\b.*?\bknow\b")
    answers = re.compile(rf"(?:(?:yes|yeah|ok|okay|sure|no|sorry|just|only|also|and|to|please)[\s,]+)*{listed}"
                         rf"(?:{joint}{person})*(?:[\s,]+(?:please|thanks|too|only|instead|as well))*[\s.!?]*")
    mentions = re.compile(name)
    asked = ""
    for written in map(readable, _SENTENCE.split(own)):
        sentence = written.lower()
        no = _NO.search(sentence)
        before = sentence[:no.start()] if no else sentence
        if asks.search(before) or (not no and answers.fullmatch(sentence)):
            asked = written
        elif no and mentions.search(sentence, no.start()):
            asked = ""
    return asked
