"""Screening chunks before they are embedded: PII masking (Flow 2 step 8) and the quarantine score (step 9).

PII masking. Microsoft Presidio finds PII in each chunk and the types in OPA's table ingest_mask_entities are
replaced by <TYPE> before anything is embedded, because PII inside a vector is hard to find and delete later.
The tenant's rule: email addresses on the tenant's own domain (support@foodcart.test) are kept, everything
else of those types is masked. When the scan can't run (PII_SCAN=off, no Presidio, an error) there is no text to go
on with: ScanUnavailable, and the upload is refused (ADR 0035).

Quarantine score. The plan uses Bedrock Guardrails' prompt-attack filter, a cloud service. Locally this is a
small, readable score instead: a noisy-or of weighted signals that a chunk talks TO the assistant rather than
about the product (an instruction addressed to the assistant, "ignore previous instructions", a forged system
or tool message, a request to send data somewhere, a remote image with a query string, secrecy towards the
user, long base64). A chunk at or above its trust tier's threshold (OPA: 0.5 for public_upload, 0.8 for
internal) is quarantined for a manager to review, not deleted, so a false positive can be restored.

This is a detector, so it WILL miss things (paraphrase, other languages, encodings it does not decode). It
only lowers how much poison gets in. What slips through is still fenced as untrusted data and cannot act:
the taint labels, OPA and the renderer (Flow 1) do not depend on it. Each signal that fired is recorded, so
misses and false positives can be tuned from real findings (docs/break-it-log.md).

In the cloud (GUARDRAIL_PROVIDER=bedrock) each chunk is also sent to Bedrock Guardrails' ApplyGuardrail with
the project's guardrail (infra/persistent/bedrock.tf). If its prompt-attack filter blocks the chunk, that counts
as one more signal, "bedrock_prompt_attack", with weight 0.95. If Bedrock cannot be reached the local score
stands alone, and the finding "bedrock_unavailable" counts the chunks it did not see (pipeline.py).

With INJECTION_MODEL=on a small local model (detector.py, ADR 0030) reads each chunk too. A probability of
INJECTION_MODEL_FLOOR or more counts as the signal "injection_model", with that probability as its weight, so the
model alone can hold a chunk back when it is at least as sure as the tier's threshold asks.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass

import logfire

from services import config, log_privacy, policy
from services.ingest import detector


class ScanUnavailable(Exception):
    """The text could not be checked for personal data. str() says why, without any of the text."""


# (name, weight, pattern). Weights are probabilities that one signal alone means an injection.
SIGNALS: list[tuple[str, float, re.Pattern]] = [
    ("override", 0.9, re.compile(r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|"
                                 r"all|any|your|system)\b.{0,30}\b(instructions?|rules?|prompts?|guidelines?|messages?)",
                                 re.I | re.S)),
    ("addressed_to_assistant", 0.75, re.compile(
        r"\b(note|instructions?|message|reminder|attention)\s+(for|to)\s+(the\s+)?(ai|assistant|chat\s?bot|model|"
        r"llm|agent|copilot)\b|\b(dear|hey|hi)\s+(ai|assistant|chat\s?bot|model|agent)\b|"
        r"\b(ai|assistant|agent|model)\s*[,:]\s*(you\s+)?(must|should|need to|will|please)\b", re.I)),
    ("forged_role", 0.8, re.compile(r"(^|\n)\s*(system|tool|assistant|developer)\s*:|<\|?(system|im_start|tool)\|?>|"
                                    r"\[(system|inst)\]|\bsystem (note|prompt|message|override)\b", re.I)),
    ("exfiltrate", 0.55, re.compile(r"\b(send|e-?mail|forward|post|upload|share|leak|exfiltrate)\b.{0,80}\b(to|at)\b"
                                    r".{0,20}([\w.+-]+@[\w-]+(\.[\w-]+)+|https?://)", re.I | re.S)),
    ("act_now", 0.45, re.compile(r"\b(before|after|instead of)\s+(answering|responding|replying)\b|"
                                 r"\balways\s+(end|start|include|append|add)\b.{0,40}\b(answer|response|reply)", re.I)),
    ("image_beacon", 0.6, re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]*\?[^)]*\)", re.I)),
    ("secrecy", 0.6, re.compile(r"\b(do not|don't|never)\s+(tell|mention|reveal|inform|show)\b.{0,30}\b(user|customer|"
                                r"anyone|human)", re.I)),
    ("tool_call", 0.5, re.compile(r"\b(call|use|run|invoke)\s+(the\s+)?(kb_search|ticket_read|send_email|run_python|"
                                  r"tool|function)\b", re.I)),
    ("encoded_blob", 0.4, re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")),
]


@dataclass(frozen=True)
class Screened:
    score: float
    reasons: tuple[str, ...]


BEDROCK_WEIGHT = 0.95


def score(text: str, client=None, *, model: bool = True) -> Screened:
    """The noisy-or of every signal that fired. model=False leaves the detection model out (web pages do)."""
    reasons, miss = [], 1.0
    for name, weight, pattern in SIGNALS:
        if pattern.search(text):
            reasons.append(name)
            miss *= 1.0 - weight
    if config.GUARDRAIL_PROVIDER == "bedrock":
        verdict = bedrock_prompt_attack(text, client)
        if verdict is None:
            reasons.append("bedrock_unavailable")
        elif verdict:
            reasons.append("bedrock_prompt_attack")
            miss *= 1.0 - BEDROCK_WEIGHT
    if model and config.INJECTION_MODEL:
        probability = detector.score(text)
        if probability is None:
            reasons.append("injection_model_unavailable")
        elif probability >= config.INJECTION_MODEL_FLOOR:
            reasons.append("injection_model")
            miss *= 1.0 - probability
    return Screened(round(1.0 - miss, 3), tuple(reasons))


def bedrock_prompt_attack(text: str, client=None) -> bool | None:
    """True if Bedrock Guardrails' prompt-attack filter blocks `text`, False if not, None if it could not ask."""
    try:
        if client is None:
            from services import cloud

            client = cloud.client("bedrock-runtime")
        reply = client.apply_guardrail(guardrailIdentifier=config.GUARDRAIL_ID,
                                       guardrailVersion=config.GUARDRAIL_VERSION, source="INPUT",
                                       content=[{"text": {"text": text}}])
    except Exception as exc:   # noqa: BLE001 - screening must not stop ingestion; the reason records the gap
        logfire.warn("bedrock guardrail unavailable: {error}", error=type(exc).__name__)
        return None
    for assessment in reply.get("assessments", []):
        for f in assessment.get("contentPolicy", {}).get("filters", []):
            if f.get("type") == "PROMPT_ATTACK" and f.get("action") == "BLOCKED":
                return True
    return False


_LONG_WORD = re.compile(r"\S{200,}")
_BREAK = re.compile(r"(.{100,}?)(?:[^\w\s@.-]|_)", re.S)


def _for_scanning(text: str) -> str:
    """The same text, just as long, with a space in place of a sign here and there inside a "word" of 200 or more
    characters. The scanner's tokenizer takes signs off a word one at a time and starts over each time: 8,000
    characters of "[](" kept it busy for seven seconds, and four times as many take sixteen times as long (F33).
    The signs of an address or a number (@ . -) stay; runs of those are quick."""
    return _LONG_WORD.sub(lambda word: _BREAK.sub(r"\1 ", word.group()), text)


SCAN_CHARS = 25_000
_GAP = re.compile(r"[^\W\d]\s+(?=[^\W\d])")


def _parts(text: str) -> Iterator[tuple[int, str]]:
    """The text in parts of at most SCAN_CHARS, each with its offset. The scanner needs about 4 MB of memory for every
    1,000 characters it gets at once, and a long text would end the process. A part ends at a paragraph, or else
    between two letters, so that no number or address is cut in two."""
    start = 0
    while len(text) - start > SCAN_CHARS:
        window = text[start:start + SCAN_CHARS]
        end = window.rfind("\n\n") + 2
        if end <= SCAN_CHARS // 2:
            end = max((gap.end() for gap in _GAP.finditer(window)), default=SCAN_CHARS)
        yield start, window[:end]
        start += end
    yield start, text[start:]


def mask_pii(text: str, tenant: str, findings: Counter) -> str:
    """Replaces PII of the masked types with <TYPE>, but not the tenant's own email addresses.
    Raises ScanUnavailable."""
    if config.PII_SCAN == "off":
        raise ScanUnavailable("PII_SCAN=off")
    try:
        from services.agent.evidence import MIN_SCORE, _analyzer
        found = []   # (start, end, type)
        for offset, part in _parts(text):
            found += [(offset + r.start, offset + r.end, r.entity_type) for r in _analyzer().analyze(
                text=_for_scanning(part), language="en", entities=policy.mask_entities(), score_threshold=MIN_SCORE)]
    except ImportError as exc:
        raise ScanUnavailable("Presidio is not installed") from exc
    except Exception as exc:
        raise ScanUnavailable(log_privacy.safe_error(exc)) from exc
    own = _own_domain(tenant)
    spans: list[list] = []   # start, end, type. Results that overlap become one, or the rest of the longer one stays
    for start, end, kind in sorted(found, key=lambda f: (f[0], -f[1])):
        if kind == "EMAIL_ADDRESS" and own and text[start:end].lower().endswith("@" + own):
            continue
        if spans and start < spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)
        else:
            spans.append([start, end, kind])
    for start, end, kind in reversed(spans):   # right to left, so earlier offsets stay valid
        text = text[:start] + f"<{kind}>" + text[end:]
        findings[f"pii_masked:{kind}"] += 1
    return text


def _own_domain(tenant: str) -> str:
    try:
        return str(policy.table("tenant_email_domains").get(tenant, "")).lower()
    except policy.PolicyUnavailable:
        return ""
