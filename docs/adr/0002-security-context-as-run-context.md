# ADR 0002: Identity travels as LangGraph run context, never as tool arguments

Status: accepted (2026-12-15, Iteration 1)

## Context

The insecure core let the model choose the tenant (F2) and passed identity through state the model could
influence.

## Decision

- A frozen Pydantic `SecurityContext` is passed as LangGraph run context (`context_schema`, `Runtime`,
  `ToolRuntime`). It is not graph state: never checkpointed, never rewritten by a node, tool result or model.
- Tools have no tenant or user parameter. The thread id is built by the server: `tenant:user:conversation_id`.

## Why

The model cannot fill in what it is never offered. The thread id shape lets row-level security protect
checkpoints by prefix (ADR 0008).

## Consequences

Every tool and service takes identity from the context or, past the gateway, from the tool token only.

## Where

services/auth/models.py, services/agent/graph.py, tests/attacks/test_iteration1_identity.py
