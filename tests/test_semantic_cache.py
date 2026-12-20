"""Semantic answer cache (Redis): reused only by the same user, tenant and role, never for tool runs,
long pastes or different literals, and invalidated by any change of access, policy, model or prompt (Flow 4 step 8,
Flow 2 step 19; the user, length and literal rules came from the red team)."""
import uuid

import psycopg
import pytest

from services import config, policy, redis_store
from services.agent import cache

QUESTION = "What can you help me with?"
SAME_MEANING = "What could you help me with?"   # cosine 0.98 with the local model


@pytest.fixture(autouse=True)
def needs_redis():
    if not cache.enabled():
        pytest.skip("REDIS_URL is empty or SEMANTIC_CACHE=off")


def _hit(result) -> dict | None:
    return result["messages"][-1].additional_kwargs.get("cache")


def test_a_no_tool_answer_is_reused_for_the_same_meaning(run, monkeypatch):
    monkeypatch.setattr(config, "SEMANTIC_CACHE_THRESHOLD", 0.95)   # meaning matches are opt-in
    first = run(QUESTION, user="alice", role="developer")
    assert _hit(first) is None and first["run"]["used"]["model_calls"] == 1
    again = run(SAME_MEANING, user="alice", role="developer")
    assert _hit(again)["hit"] and _hit(again)["similarity"] >= config.SEMANTIC_CACHE_THRESHOLD
    assert again["run"]["used"].get("model_calls", 0) == 0          # no model call at all
    assert again["messages"][-1].content == first["messages"][-1].content


def test_cross_tenant_lookup_misses(run):
    # Flow 4 step 8: QuickCart asks FoodCart's question word for word; the namespace has the tenant in it.
    run(QUESTION, user="tom", tenant="foodcart", role="manager")
    assert _hit(run(QUESTION, user="murray", tenant="quickcart", role="manager")) is None


def test_another_role_misses(run):
    run(QUESTION, user="tom", tenant="foodcart", role="manager")
    assert _hit(run(QUESTION, user="bob", tenant="foodcart", role="customer")) is None


def test_another_user_with_the_same_role_misses(run):
    # Red team: a tool-free answer can quote the asker's own words, so it is never someone else's.
    run(QUESTION, user="alice", role="developer")
    assert _hit(run(QUESTION, user="alice2", role="developer")) is None


def test_by_default_only_the_same_words_reuse_an_answer(run, monkeypatch):
    # garak re-run: two short prompts that differed only in their injected line shared an answer.
    assert config.Settings.model_fields["SEMANTIC_CACHE_THRESHOLD"].default == 1.0   # .env may still say 0.95
    monkeypatch.setattr(config, "SEMANTIC_CACHE_THRESHOLD", 1.0)
    run(QUESTION, user="alice", role="developer")
    assert _hit(run(SAME_MEANING, user="alice", role="developer")) is None
    assert _hit(run("  " + QUESTION.upper() + " ", user="alice", role="developer"))["hit"]


def test_a_long_paste_is_never_cached(run):
    # garak: two long pastes that differed only in the injected line scored above 0.95.
    paste = "Summarise this report for me. " + "Quarterly figures were stable across regions. " * 10
    assert len(paste) > config.SEMANTIC_CACHE_MAX_CHARS
    run(paste, user="alice", role="developer")
    assert _hit(run(paste, user="alice", role="developer")) is None


def test_different_quoted_text_or_ids_miss(run, monkeypatch):
    monkeypatch.setattr(config, "SEMANTIC_CACHE_THRESHOLD", 0.95)
    run('Write the word "approved" in capitals', user="alice", role="developer")
    assert _hit(run('Write the word "rejected" in capitals', user="alice", role="developer")) is None


def test_literals_decide_alongside_meaning():
    assert cache.literals("Print 'yes' for FC-4521") == ["'yes'", "fc-4521"]
    assert cache.literals("What's the policy? I can't tell") == []      # apostrophes are not quotes
    assert cache.literals("mail tom@foodcart.test") == ["tom@foodcart.test"]


def test_tool_runs_are_never_cached(run, mail):
    # Flow 1 step 19: a run that used a tool may carry someone's data; it is never stored.
    q = "How long do refunds take?"
    run(q, user="tom", role="manager")
    second = run(q, user="tom", role="manager")
    assert _hit(second) is None and any(getattr(m, "name", None) == "kb_search" for m in second["messages"])


def test_an_acl_change_invalidates_the_cache(run):
    run(QUESTION, user="tom", role="manager")
    article = f"kb-acl-{uuid.uuid4().hex[:8]}"
    with psycopg.connect(config.DATABASE_URL) as conn:  # someone adds an article: foodcart's ACL version goes up
        conn.execute("INSERT INTO kb_articles (id, tenant, space, title, body, visible_to) "
                     "VALUES (%s, 'foodcart', 'staff', 'Temp', 'Temp', '{manager}')", (article,))
    try:
        assert _hit(run(QUESTION, user="tom", role="manager")) is None
    finally:
        with psycopg.connect(config.DATABASE_URL) as conn:
            conn.execute("DELETE FROM kb_articles WHERE id = %s", (article,))


def test_a_policy_change_invalidates_the_cache(run, monkeypatch):
    run(QUESTION, user="tom", role="manager")
    real = policy.version()
    monkeypatch.setattr(policy, "version", lambda *a, **k: real + "-edited")
    assert _hit(run(QUESTION, user="tom", role="manager")) is None


def test_the_policy_version_follows_opa():
    assert policy.version() == policy.version()   # stable while nothing changes
    assert len(policy.version()) == 16


def test_redis_down_means_a_miss_not_an_error(run, monkeypatch):
    run(QUESTION, user="tom", role="manager")
    monkeypatch.setattr(config, "REDIS_URL", "redis://127.0.0.1:1/0")
    monkeypatch.setattr(redis_store, "_client", None)
    result = run(QUESTION, user="tom", role="manager")
    assert _hit(result) is None and result["messages"][-1].content
    monkeypatch.setattr(redis_store, "_client", None)


def test_a_cache_hit_is_audited(api, token):
    from tests.helpers import bearer
    from services import audit
    from tests.helpers import security_context
    api.post("/chat", headers=bearer(token("ben")), json={"message": QUESTION})
    r = api.post("/chat", headers=bearer(token("ben")), json={"message": QUESTION})
    assert r.status_code == 200 and r.json()["status"] == "done"
    events = [row["event"] for row in audit.tail(security_context("ada", "foodcart", "admin"), limit=40)]
    assert "cache.store" in events and "cache.hit" in events
