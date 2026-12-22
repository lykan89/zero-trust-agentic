# ADR 0015: A2A with signed, pinned Agent Cards and delegation tokens

Status: accepted (2026-12-17, Iteration 8). Since 2026-12-22 the second agent is web-researcher
([ADR 0026](0026-web-researcher.md)); where this page says kb-researcher, read it as history. Cards, pins, delegation
tokens and "no chains" are unchanged.

## Context

ASI07: between agents, a forged or changed Agent Card can redirect work to an impostor or widen what an agent
does; forwarding the person's access token lets the other agent do anything the person can.

## Decision

- A2A 1.0, JSON-RPC binding (`SendMessage`, header `A2A-Version: 1.0`), hand-written (no gRPC/protobuf deps).
- Cards are signed at release with the release key (detached JWS over RFC 8785 JSON, in the card's
  `signatures`) and pinned (digest + URL) in the release manifest. Before every delegation: signature, pin,
  URL, skill. Agents serve their pre-signed card and never hold the key.
- Delegation token: aud `zta-agents/<agent>`, scope `skill:<id>`, `act.sub` = delegating agent, the person's
  sub/tenant/role, `parent_jti` for the kill switch, 120 s. OPA `delegations` (no chains) and `agent_tools`
  (kb-researcher: kb_search only), checked at token exchange and at the gateway.
- The support assistant is itself an A2A server (`POST /a2a`, card at `/.well-known/agent-card.json`); approvals
  stay with the person (`TASK_STATE_INPUT_REQUIRED`).

## Why

Pinning makes a card change a release decision; token exchange keeps the second agent no stronger than the
person and narrower than the first agent.

## Consequences

The support card's URL comes from `API_URL` at signing; a machine with another `API_URL` must re-sign.
Since 2026-12-17 the researcher has its own model (no tools, prompt pinned as `a2a.researcher`, output through
the safe renderer, article ids from the search). The support assistant labels the run with the articles the
researcher read, looked up in Postgres as the person (an id it cannot look up counts as confidential), so the
no-write-down rule covers delegated reads too. `MODEL_PROVIDER=scripted` keeps a scripted researcher for tests.

## Where

services/a2a/, services/auth/agent_tokens.py, tests/attacks/test_iteration8_a2a.py
