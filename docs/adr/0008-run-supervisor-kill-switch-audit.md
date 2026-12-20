# ADR 0008: A run supervisor with budgets, a kill switch and a hash-chained audit log

Status: accepted (2026-12-17, Iteration 4)

## Context

A looping agent (F8) burned calls; nothing could stop a run (F9); traces held raw content (F12).

## Decision

- Budgets come from OPA per role and are frozen at run start; the hub node checks them every pass.
- Kill switch by conversation, user or tenant; it revokes tokens issued before it and blocks new turns (423).
- `audit_log` is append-only and hash-chained per tenant; `GET /audit/verify`.
- Conversations are checkpointed in Postgres under RLS on the thread prefix.
- OTel GenAI spans carry digests; content only with `TRACE_CONTENT=on`.

## Why

Stopping and recording are the supervisor's job, not the model's.

## Consequences

Every later control writes to the same audit log (gateway decisions, ingest, integrity, A2A).

## Where

services/agent/supervisor.py, services/killswitch.py, services/audit.py, tests/attacks/test_iteration4_supervisor.py
