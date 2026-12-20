# ADR 0006: Safe renderer before output; PII findings are evidence, not a gate

Status: accepted (2026-12-16, Iteration 3)

## Context

Answers can exfiltrate through a remote image or link (F7). PII detectors miss things and invent things.

## Decision

- `services/agent/render.py` removes images, shows raw HTML as text, keeps links only to the tenant's
  hosts, then parses the result again; anything left unsafe turns the answer into plain text.
- Presidio counts PII on approval cards and answers (incl. IN_AADHAAR and IN_PAN), never blocks.
- Guardrails AI was planned and skipped: no Python 3.14 support and checks fetched from an online hub.

## Why

Rendering rules are exact; PII detection is statistical and belongs in front of a person, not in a gate.

## Consequences

Ingest (ADR 0012) does mask PII in uploaded documents, because there the text is stored, not shown.

## Where

services/agent/render.py, services/agent/evidence.py, tests/test_pii_evidence.py
