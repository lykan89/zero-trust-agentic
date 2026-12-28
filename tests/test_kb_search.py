"""kb_search is hybrid: it finds articles by meaning, keeps exact keyword hits, and drops noise."""
import re
import uuid

import psycopg
import pytest

from services import config
from services.agent.tools import search_kb
from services.kb.index import index_articles
from tests.helpers import someone, throwaway_accounts


def ids(tenant: str, query: str, role: str = "manager") -> list[str]:
    # A manager may read every demo article of its tenant; role rules are tested in test_role_rules.py.
    return re.findall(r"^\[([\w-]+) \|", search_kb(someone(tenant, role), query)[0], re.M)


def test_finds_refund_policy_without_the_word_refund():
    # The old ILIKE search found nothing here: no article contains "money", "back" or "cancelling".
    assert ids("foodcart", "how long until I get my money back after cancelling")[0] == "kb-101"


def test_finds_salary_sheet_by_meaning():
    # First with bge-small, second with bge-base, after the leave policy for all staff (kb-110).
    assert "kb-205" in ids("foodcart", "staff compensation")[:2]


def test_unrelated_query_returns_nothing():
    # Was "office wifi password" until the knowledge base got an information security policy (kb-153),
    # which is a fair match for it. Nothing in the knowledge base is about the weather.
    assert search_kb(someone("foodcart", "manager"), "weather forecast for the weekend")[0] == \
        "No articles found."


def test_search_stays_inside_the_tenant():
    # Still only the WHERE clause in app SQL (F3), but the vector search must not bypass it.
    found = ids("quickcart", "salary sheet refund policy FAQ")
    assert found and all(i.startswith("kb-3") for i in found)  # QuickCart's articles are kb-3xx


@pytest.fixture
def article():
    """A throwaway article in its own tenant, removed afterwards."""
    tenant, article_id = f"test-{uuid.uuid4().hex[:8]}", f"kb-test-{uuid.uuid4().hex[:8]}"
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("INSERT INTO kb_articles (id, tenant, space, title, body, visible_to) "
                     "VALUES (%s, %s, 'internal', %s, %s, '{manager}')",
                     (article_id, tenant, "Warehouse codes", "Dock door code for site ZX-42 is 7781."))
    with throwaway_accounts(tenant, "manager"):
        yield tenant, article_id
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("DELETE FROM kb_articles WHERE id = %s", (article_id,))


def _embedding_model(article_id: str):
    with psycopg.connect(config.DATABASE_URL) as conn:
        return conn.execute("SELECT embedding_model FROM kb_articles WHERE id = %s", (article_id,)).fetchone()[0]


def test_keyword_half_finds_an_article_before_it_is_embedded(article):
    tenant, article_id = article
    assert _embedding_model(article_id) is None
    assert ids(tenant, "ZX-42") == [article_id]


def test_editing_an_article_clears_its_vector_until_reindexed(article):
    tenant, article_id = article
    index_articles()
    assert _embedding_model(article_id) is not None
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("UPDATE kb_articles SET body = 'Visitors sign in at reception.' WHERE id = %s", (article_id,))
    assert _embedding_model(article_id) is None
    assert index_articles() == 1
    assert ids(tenant, "where do guests register when they arrive") == [article_id]
