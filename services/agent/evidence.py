"""PII evidence (iteration 3): Microsoft Presidio scans what is about to leave, as evidence, not defence.

The approval card shows what an email contains (names, phone numbers, card numbers, ...) and traces
record the counts, so a person approving and anyone auditing later can see it. It never blocks:
detection misses things and finds things that are not there, so the decisions stay with the policy
(labels and OPA), which does not depend on recognising text.

India's Aadhaar (IN_AADHAAR) and PAN (IN_PAN) use Presidio's own recognizers, which its default set
leaves switched off: Aadhaar is 12 digits (spaces, dashes or colons allowed) that must pass the Verhoeff
checksum, must not start with 0 or 1 and must not read the same backwards; PAN is the 10-character
AAAPL1234C shape whose fourth letter is a valid holder type (P person, C company, ...).

Presidio runs locally with a small spaCy model (en_core_web_sm). Not installed (Python 3.15, or
PII_SCAN=off): the evidence says so and everything else works the same.

Guardrails AI was planned beside it and left out: guardrails-ai supports Python below 3.14 only (this
project runs 3.14), and its validators come from Guardrails Hub, which needs an account and network
access. Presidio covers the evidence role; the renderer (render.py) covers output validation.
"""
from __future__ import annotations

from collections import Counter
from functools import lru_cache

import logfire

from services import config
from services.log_privacy import safe_error

ENTITIES = ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE", "US_SSN", "IP_ADDRESS",
            "US_BANK_NUMBER", "IN_AADHAAR", "IN_PAN"]
_IGNORED_SPACY_LABELS = ["CARDINAL", "ORDINAL", "QUANTITY", "MONEY", "PERCENT", "PRODUCT", "LANGUAGE",
                         "WORK_OF_ART", "LAW", "EVENT", "FAC", "DATE", "TIME", "ORG", "GPE", "LOC", "NORP"]
MIN_SCORE = 0.4


@lru_cache(maxsize=1)
def _analyzer():
    """Presidio with the small spaCy model, an email recognizer that accepts the demo's .test
    addresses without looking up the public suffix list on the internet, and India's Aadhaar and PAN."""
    from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry
    from presidio_analyzer.nlp_engine import NlpEngineProvider
    from presidio_analyzer.predefined_recognizers import InAadhaarRecognizer, InPanRecognizer

    nlp = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": config.PII_SPACY_MODEL}],
        "ner_model_configuration": {"labels_to_ignore": _IGNORED_SPACY_LABELS},
    }).create_engine()
    registry = RecognizerRegistry(supported_languages=["en"])
    registry.load_predefined_recognizers(languages=["en"], nlp_engine=nlp)
    registry.remove_recognizer("EmailRecognizer")
    registry.remove_recognizer("UrlRecognizer")
    registry.add_recognizer(PatternRecognizer(supported_entity="EMAIL_ADDRESS", name="PlainEmailRecognizer",
                                              patterns=[Pattern("email", r"\b[\w.%+-]+@[\w-]+(?:\.[\w-]+)+\b", 0.8)]))
    registry.add_recognizer(InAadhaarRecognizer())  # off in Presidio's defaults; checksum makes it reliable
    registry.add_recognizer(InPanRecognizer())      # off in Presidio's defaults
    return AnalyzerEngine(nlp_engine=nlp, registry=registry, supported_languages=["en"])


def scan(text: str) -> dict:
    """{"available": bool, "found": {"PERSON": 2, ...}, "error"?: str}. Never raises."""
    if config.PII_SCAN == "off":
        return {"available": False, "found": {}, "error": "PII_SCAN=off"}
    if not text.strip():
        return {"available": True, "found": {}}
    try:
        results = _analyzer().analyze(text=text[:20000], language="en", entities=ENTITIES, score_threshold=MIN_SCORE)
    except ImportError:
        return {"available": False, "found": {}, "error": "Presidio is not installed"}
    except Exception as exc:  # evidence must never stop the run
        logfire.warn("PII scan failed: {error}", error=safe_error(exc))
        return {"available": False, "found": {}, "error": f"{type(exc).__name__}: {exc}"[:200]}
    found = dict(sorted(Counter(r.entity_type for r in results).items()))
    logfire.info("PII scan: {found}", found=found)
    return {"available": True, "found": found}
