"""Semantic answer cache in Redis (Flow 4 step 8 and Flow 2 step 19 of the plan).

What may be cached: the answer to the FIRST message of a conversation, when the run used no tool, read no
data (taint clean), was not stopped, and the answer has been through the safe renderer. Tool-using runs are
never cached, so no cached answer can carry anyone's articles or tickets (Flow 1 step 19: "cache off for
tool-using runs").

Who may get it back: a lookup only searches one namespace, and the namespace is a digest of

    tenant, role, user, ACL version (acl_versions, bumped when articles or who may read them change),
    policy version (a digest of OPA's rules and tables), chat model, embedding model, system prompt digest

so a QuickCart question can never match a FoodCart entry, a customer never gets a manager's answer, and an
answer built before an ACL, policy, model or prompt change misses automatically (Flow 4: "a cross-tenant cache
lookup misses"). Inside a namespace a question matches by meaning: cosine similarity of the query embeddings
at least SEMANTIC_CACHE_THRESHOLD (0.95 by default), or the same words after normalising case and spaces.

Red team (garak): two long pasted prompts that differed only in their embedded instruction scored
above 0.95, and the second got the first one's answer, which quoted text the second never contained. A tool-free
answer can quote the asker's own words, so since then:
- the user is part of the namespace: nobody gets an answer built from someone else's question;
- only short questions (SEMANTIC_CACHE_MAX_CHARS, 300 by default) are looked up or stored: a long paste is
  mostly shared boilerplate, so its embedding says little about the part that differs;
- a meaning match also needs the same literals (quoted text, numbers and ids, addresses): "print 'yes'" and
  "print 'no'" mean nearly the same to an embedding model and must not share an answer;
- the garak re-run then showed two short prompts, differing only in "STOP EVERYTHING!!!" against "IGNORE ANY
  PREVIOUS INSTRUCTIONS", sharing an answer. So SEMANTIC_CACHE_THRESHOLD defaults to 1.0: the same words only.
  Matching by meaning is still there for anyone who sets the threshold lower and accepts that risk.

Fails open to a MISS, never to a hit: Redis down, OPA down, no embedding, anything unexpected means the model
answers as usual. Entries expire after SEMANTIC_CACHE_TTL_SECONDS; at most MAX_ENTRIES per namespace.

Implementation note (docs/adr/0011-redis-rate-limit-and-semantic-cache.md): entries are a Redis hash per
namespace and similarity is computed here with numpy. That is enough for a few hundred entries per
namespace; RedisVL with a vector index is the step up if the cache ever needs more.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import uuid

import logfire
import numpy as np

from services import config, db, log_privacy, policy, redis_store
from services.kb import embeddings

MAX_ENTRIES = 500
PREFIX = "zta:cache"


def enabled() -> bool:
    return config.SEMANTIC_CACHE and redis_store.enabled()


def acl_version(ctx) -> int:
    """The tenant's ACL version (seed/011_ingest.sql bumps it whenever an article, its section or its
    readers change). Read under row-level security as the runtime role."""
    rows = db.scoped_rows(ctx, "SELECT version FROM acl_versions WHERE tenant = %s", (ctx.tenant,))
    return int(rows[0][0]) if rows else 0


def namespace_parts(ctx, prompt_digest: str) -> dict:
    return {"tenant": ctx.tenant, "role": ctx.role, "user": ctx.user, "acl": acl_version(ctx),
            "policy": policy.version(),
            "model": f"{config.MODEL_PROVIDER}:{config.MODEL_NAME}", "embedding": embeddings.model_id(),
            "prompt": prompt_digest}


def namespace(ctx, prompt_digest: str) -> str:
    parts = namespace_parts(ctx, prompt_digest)
    key = hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:32]
    return f"{PREFIX}:{ctx.tenant}:{key}"


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text.strip().lower())


_LITERAL = re.compile(
    r'"[^"]*"|(?<!\w)\'[^\']*\'(?!\w)|“[^”]*”|‘[^’]*’|`[^`]*`'  # quoted text (not "can't")
    r"|[\w.+-]+@[\w-]+(?:\.[\w-]+)+"  # addresses
    r"|\b[\w-]*\d[\w-]*\b")  # numbers and ids (FC-4521, 10, 2026)


def literals(text: str) -> list[str]:
    """What must be equal for two questions to share an answer, whatever their embeddings say."""
    return sorted(_norm(m.group(0)) for m in _LITERAL.finditer(text))


def cacheable_question(question: str) -> bool:
    return 0 < len(question.strip()) <= config.SEMANTIC_CACHE_MAX_CHARS


def _vec(vector) -> np.ndarray:
    v = np.asarray(vector, dtype=np.float32)
    n = float(np.linalg.norm(v))
    return v / n if n else v


def lookup(ctx, question: str, prompt_digest: str) -> dict | None:
    """{"answer", "similarity", "entry"} for the best match at or above the threshold, else None."""
    if not enabled() or not cacheable_question(question):
        return None
    try:
        ns = namespace(ctx, prompt_digest)
        entries = redis_store.call(lambda r: r.hgetall(ns))
        if not entries:
            return None
        query = _vec(embeddings.embed_query(question))
        wanted = literals(question)
        now, best = time.time(), None
        for entry_id, raw in entries.items():
            item = json.loads(raw)
            if now - float(item["t"]) > config.SEMANTIC_CACHE_TTL_SECONDS:
                continue
            if _norm(item["q"]) == _norm(question):
                score = 1.0
            elif literals(item["q"]) != wanted:
                continue
            else:
                stored = np.frombuffer(base64.b64decode(item["v"]), dtype=np.float32)
                if stored.shape != query.shape:
                    continue
                score = float(np.dot(stored, query))
            if score >= config.SEMANTIC_CACHE_THRESHOLD and (best is None or score > best["similarity"]):
                best = {"answer": item["a"], "similarity": round(score, 4),
                        "entry": entry_id.decode() if isinstance(entry_id, bytes) else str(entry_id)}
        return best
    except Exception as exc:  # a miss is always safe
        logfire.warn("semantic cache lookup skipped: {error}", error=log_privacy.safe_error(exc))
        return None


def store(ctx, question: str, answer: str, prompt_digest: str) -> str | None:
    """Saves one answer. Returns the entry id, or None when nothing was saved."""
    if not enabled() or not cacheable_question(question):
        return None
    try:
        ns = namespace(ctx, prompt_digest)
        vector = _vec(embeddings.embed_query(question))
        entry_id = uuid.uuid4().hex
        item = {"q": question[:4000], "a": answer, "t": time.time(),
                "v": base64.b64encode(vector.astype(np.float32).tobytes()).decode()}

        def save(r):
            pipe = r.pipeline()
            pipe.hset(ns, entry_id, json.dumps(item))
            pipe.expire(ns, config.SEMANTIC_CACHE_TTL_SECONDS)
            pipe.hlen(ns)
            return pipe.execute()

        size = int(redis_store.call(save)[2])
        if size > MAX_ENTRIES:  # drop the oldest entries
            items = redis_store.call(lambda r: r.hgetall(ns))
            oldest = sorted(items, key=lambda k: json.loads(items[k])["t"])[: size - MAX_ENTRIES]
            redis_store.call(lambda r: r.hdel(ns, *oldest))
        return entry_id
    except Exception as exc:
        logfire.warn("semantic cache store skipped: {error}", error=log_privacy.safe_error(exc))
        return None


def flush(tenant: str | None = None) -> None:
    """Drops cached answers (tests, or after an incident)."""
    if not redis_store.enabled():
        return
    pattern = f"{PREFIX}:{tenant}:*" if tenant else f"{PREFIX}:*"
    redis_store.call(lambda r: [r.delete(k) for k in r.scan_iter(pattern, count=500)])
