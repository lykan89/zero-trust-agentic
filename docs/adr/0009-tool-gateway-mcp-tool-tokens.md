# ADR 0009: Every tool call passes a gateway with a one-tool, one-minute token

Status: accepted (2026-12-17, Iteration 5)

## Context

Tools ran inside the agent's process with the person's full access token.

## Decision

- Tools are MCP servers (FastMCP, spec 2026-07-28, stateless, JSON responses). The agent's tools are thin
  clients that exchange the access token (RFC 8693) for a tool token: aud `zta-tools/<server>`, scope
  `tool:<name>`, 60 s, `parent_jti`, an approval id only for an approved call. Since 2026-12-26 also `parent_iat`, when
  the access token was issued: the gateway asks the kill switch with that time, not with the tool token's (B-185).
- The gateway checks token, audience, MCP headers, kill switch and OPA before it forwards; the server checks
  the token again for its own audience.

## Why

One choke point to decide and record; a stolen tool token is worth one tool for one minute, and since 2026-12-29 only with
the arguments it was made for: every tool server compares them with the digest in the token (B-272). It can still ask the
same question twice in that minute, except where an approval is used up. A token that a person's own program fetches at
`POST /oauth/token` names no arguments; it works for the article search and the tickets only.

## Consequences

Since 2026-12-17 one server per tool (ADR 0010); since iteration 6 the gateway also pins tool definitions
(ADR 0013); since iteration 8 each agent has its own tool list (ADR 0015).

## Where

services/gateway/, services/auth/tool_tokens.py, services/mcp_servers/, tests/attacks/test_iteration5_gateway.py
