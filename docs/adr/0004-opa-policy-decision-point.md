# ADR 0004: OPA is the policy decision point, and it fails closed

Status: accepted (2026-12-16, Iteration 2)

## Context

Tool permissions, approval rules, email limits, route rules and later gateway, upload, sandbox and agent rules
were spreading through Python.

## Decision

- Open Policy Agent (1.23.2, Rego v1) holds every rule in `policy/zta.rego` and every table in
  `policy/data.json`. Python only asks (`services/policy.py`).
- No answer from OPA means deny: no tools, 503 for routes, no uploads.
- Rules have their own unit tests: `docker compose run --rm opa test /policy`.

## Why

One place to read and test the rules; the same engine works in the cloud (sidecar or central).

## Consequences

Restarting OPA while a run is in flight refuses that run (seen as ~39 failures when OPA was restarted
during a test run: correct, fails closed). On Windows, edits to the mounted files need `docker compose restart opa`.

## Where

policy/, services/policy.py, tests/attacks/test_iteration2_opa.py, tests/attacks/test_routes.py
