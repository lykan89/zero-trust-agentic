# ADR 0010: Vault dynamic credentials, one MCP server and one Vault identity per tool

Status: accepted (2026-12-17, Iteration 5 + plan gap). On AWS pods log in without a secret id since 2026-12-26 (ADR 0045)

## Context

Static passwords in `.env` (F10). One MCP server with one database login could read everything any tool needed.

## Decision

- Vault dev server: database secrets engine issues short-lived Postgres logins; SMTP in KV.
- One FastMCP server per tool: kb-search, tickets, email, code-runner, each with its own token audience,
  its own Postgres group (`zta_kb_reader`, `zta_ticket_reader`) and its own AppRole
  (`zta-kb-search`, `zta-tickets`, `zta-email`, `zta-ingest`, `zta-sandbox`) that reads only its own path.
- With Vault on, the static demo logins are set NOLOGIN (break-it B-09).

## Why

Compromising one tool server yields that tool's data only; credentials expire.

## Consequences

Dev AppRole secret ids are fixed values in `.env.example`; in the cloud each server logs in with its
Kubernetes service account instead.

## Where

vault/init.sh, services/secrets.py, services/mcp_servers/, tests/attacks/test_tool_servers.py
