# ADR 0005: Taint labels decide; fencing and plan mode reduce the chance

Status: accepted (2026-12-16, Iteration 3)

## Context

Indirect prompt injection (F6, ASI01/ASI06): text in an article or ticket comment can steer the model.
No prompt wording makes obeying impossible.

## Decision

- Every tool result is labelled untrusted; confidential articles keep their readers. OPA rules use the
  labels: after untrusted text, email only to someone the person named; no write-down to someone who may not
  read what the conversation read; links only to the tenant's sites.
- Tool results are fenced in `<untrusted_data>` (spotlighting) as a second, weaker layer.
- `AGENT_MODE=plan` (CaMeL-style): the plan is written from the person's message alone; a quarantined model
  without tools turns data into text.

## Why

Deterministic checks on labels hold whatever the model does; the prompt layers only lower how often the
checks have to say no. Plan mode trades flexibility for not reading data before planning.

## Consequences

React mode loses some utility (a write-down refusal blocks the legitimate email too); plan mode keeps it.
Later iterations reuse the labels: run_python after untrusted text needs approval (ADR 0014); another agent's
answer is untrusted (ADR 0015).

## Where

services/agent/labels.py, services/agent/plan.py, tests/attacks/test_iteration3_taint.py, services/eval/compare.py
