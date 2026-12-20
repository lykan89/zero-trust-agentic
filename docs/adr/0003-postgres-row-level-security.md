# ADR 0003: Row-level security decides which rows anyone can read

Status: accepted (2026-12-15, Iterations 1-2)

## Context

Application-level filters are one forgotten WHERE clause away from a cross-tenant leak (F3), and role rules
for the knowledge base (F15) would have to be repeated in every query.

## Decision

- `tenant_isolation` on every tenant table (FORCE RLS), plus restrictive `role_visibility` and
  `customer_portal` policies. Tenant, role and user are set per transaction with `set_config(..., true)` from
  the verified token only; not set means no rows.
- The runtime login `zta_app` is not a superuser, has no BYPASSRLS and may only SELECT; each tool server has
  its own group (ADR 0010).

## Why

The rule lives next to the data and holds for every query, including ones not written yet.

## Consequences

Migrations run as a separate login. Tests check a forged query from the runtime role returns nothing.

## Where

seed/005_row_level_security.sql, seed/006_role_rules.sql, services/db.py, tests/attacks/test_iteration1_rls.py
