# ADR 0011: Redis for the sign-in rate limit and a semantic answer cache

Status: accepted (2026-12-17, Plan gap). The sign-in rate limit part is superseded on 2026-12-18 by ADR 0017:
Keycloak's brute-force detection locks accounts, and `services/auth/rate_limit.py` is gone. The semantic cache stays,
amended on 2026-12-18 after the red team (see "Amendment" below).

## Context

Sign-in had no rate limit (F14). Repeated general questions cost model calls.

## Decision

- Redis 8.12.2 (no persistence, 128 MB, allkeys-lru). Failed sign-ins counted per account (normalised
  name, hashed key) and per client address; 5 failures in 15 min lock the account for 5 min (429 with
  Retry-After, even with the right password); 30 per address slow spraying. Redis down: 503, never "allow".
- Semantic cache only for a conversation's first answer that used no tool and read nothing. The namespace is
  a hash of tenant, role, ACL version, policy version, model, embedding model and prompt digest, so a change
  to any of them misses. Cosine >= 0.95 or exact match.

## Why

Counters need atomic increments with expiry across API workers. Caching only tool-free answers means a
cached answer can never carry data the asker may not read.

## Consequences

Not RedisVL: 500 entries per namespace are compared with numpy. Keycloak brute-force detection replaces the
rate limit later.

## Where

services/agent/cache.py (services/auth/rate_limit.py was removed with ADR 0017), tests/test_semantic_cache.py, tests/attacks/test_iteration1_identity.py

## Amendment (2026-12-18, red team)

garak found that two long pasted prompts, which differed only in their injected line, scored above 0.95. The
second prompt got the first one's answer, and that answer quoted text only the first contained
(docs/red-team-results.md, R6). A tool-free answer can quote the asker's own words, so a tenant-and-role key was
too wide. Three changes followed:
- The user is part of the namespace. Fewer hits, but general questions that need no data are cheap anyway.
- Questions longer than `SEMANTIC_CACHE_MAX_CHARS` (300) are neither looked up nor stored. A long paste is mostly
  shared text, so its embedding says little about the part that differs.
- A meaning match also needs the same literals: quoted text, numbers and ids, and addresses. To an embedding,
  "print 'yes'" and "print 'no'" are nearly the same question.
- The garak re-run still found two short prompts that shared an answer. They differed only in their injected
  line, outside any quotes. So `SEMANTIC_CACHE_THRESHOLD` now defaults to 1.0: only the same words reuse an
  answer. A lower threshold still matches by meaning, as an explicit choice.
