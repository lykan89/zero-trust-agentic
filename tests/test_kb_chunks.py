"""Long articles are embedded in chunks: bge-small-en-v1.5 reads 512 tokens and drops the rest.

Before, the end of a long article was never searchable by meaning. Now the indexer splits it (services/kb/chunks.py),
every chunk is checked against the model's own tokenizer, chunk 0's vector stays in kb_articles.embedding and the
others go in kb_article_chunks (seed/015_kb_chunks.sql), under the same row-level security as the article."""
import uuid

import psycopg
import pytest

from services import config, db
from services.agent.tools import search_kb
from services.kb import chunks, embeddings
from services.kb.index import index_articles
from tests.helpers import as_tool_server, someone, throwaway_accounts

TITLE = "Warehouse operations handbook"
TOPICS = ["forklift", "loading dock", "pallet racking", "cold room", "shift rota", "inventory count", "dispatch bay"]


def _handbook() -> str:
    paragraphs = []
    for i in range(14):
        topic = TOPICS[i % len(TOPICS)]
        paragraphs.append(
            f"Section {i + 1}, the {topic}. Every team member on the {topic} follows the posted checklist at the "
            f"start of each shift, signs the log sheet and reports any damage to the shift supervisor before work "
            f"begins. Safety shoes and high-visibility vests are worn at all times near the {topic}. Aisles stay "
            f"clear of boxes, and pallets are stacked no higher than the marked line. Supervisors check the "
            f"{topic} twice a day and record temperature, stock levels and any near misses in the warehouse "
            f"system so the next shift knows what happened.")
    paragraphs.append(
        "Lost property. A courier who finds a phone, wallet or keys left in a delivery bag hands it in at the "
        "security desk. Security keeps it locked away for thirty days and contacts the customer it belongs to; "
        "unclaimed items go to charity.")
    return "\n\n".join(paragraphs)


def test_a_short_article_stays_one_text():
    assert chunks.article_texts("Refund policy", "Refunds take 5 to 7 working days.") == \
        ["Refund policy\nRefunds take 5 to 7 working days."]


def test_a_long_article_is_split_and_every_chunk_fits_the_model():
    body = _handbook()
    assert embeddings.count_tokens(f"{TITLE}\n{body}") > embeddings.max_tokens()   # would have been cut
    texts = chunks.article_texts(TITLE, body)
    assert len(texts) >= 3 and all(t.startswith(TITLE + "\n") for t in texts)
    assert all(embeddings.count_tokens(t) <= embeddings.max_tokens() for t in texts)
    assert "Lost property" in texts[-1]


def test_text_that_tokenises_badly_is_split_again_until_it_fits():
    # 260 words of long numbers are far more than 512 tokens: the word limit alone would overflow.
    body = " ".join(f"{n:013d}" for n in range(1_000_000_007, 1_000_000_407))
    texts = chunks.article_texts("Order numbers", body)
    assert all(embeddings.count_tokens(t) <= embeddings.max_tokens() for t in texts)
    assert sum(len(t.split()) - 2 for t in texts) >= 400   # nothing lost (overlap only adds)


@pytest.fixture
def long_article():
    tenant, article_id = f"test-{uuid.uuid4().hex[:8]}", f"kb-test-{uuid.uuid4().hex[:8]}"
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("INSERT INTO kb_articles (id, tenant, space, title, body, visible_to) "
                     "VALUES (%s, %s, 'internal', %s, %s, '{manager}')", (article_id, tenant, TITLE, _handbook()))
    index_articles()
    with throwaway_accounts(tenant, "manager", "developer"):
        yield tenant, article_id
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("DELETE FROM kb_articles WHERE id = %s", (article_id,))


def _chunk_count(article_id: str) -> int:
    with psycopg.connect(config.DATABASE_URL) as conn:
        return conn.execute("SELECT count(*) FROM kb_article_chunks WHERE article_id = %s", (article_id,)).fetchone()[0]


def test_the_end_of_a_long_article_is_found_by_meaning(long_article):
    tenant, article_id = long_article
    assert _chunk_count(article_id) >= 2
    question = "what happens to belongings a driver discovers after a drop-off"   # no keyword in common
    text, artifact = search_kb(someone(tenant, "manager"), question)
    found = {a["id"]: a for a in artifact["articles"]}
    assert article_id in found and found[article_id]["similarity"] is not None    # the meaning half found it
    assert found[article_id]["similarity"] >= config.KB_MIN_SIMILARITY
    # The article's similarity is its best chunk's, the last one; chunk 0 (all the old index had: the model cut
    # the text after it) is about forklifts and docks and matches clearly worse (measured: 0.59 against 0.68
    # with bge-small, 0.55 against 0.59 with bge-base, whose numbers lie closer together).
    with psycopg.connect(config.DATABASE_URL) as conn:
        first = conn.execute("SELECT 1 - (embedding <=> %s::vector) FROM kb_articles WHERE id = %s",
                             (embeddings.to_pgvector(embeddings.embed_query(question)), article_id)).fetchone()[0]
    assert found[article_id]["similarity"] >= first + 0.03


def test_chunks_follow_the_articles_row_level_security(long_article):
    tenant, article_id = long_article
    sql = "SELECT count(*) FROM kb_article_chunks WHERE article_id = %s"
    n = _chunk_count(article_id)
    assert db.scoped_rows(someone(tenant, "manager"), sql, (article_id,))[0][0] == n
    server = as_tool_server(someone(tenant, "manager"), "kb-search")
    assert db.scoped_rows(server, sql, (article_id,), login="kb-search")[0][0] == n
    assert db.scoped_rows(someone(tenant, "developer"), sql, (article_id,))[0][0] == 0  # not their section
    assert db.scoped_rows(someone("foodcart", "manager"), sql, (article_id,))[0][0] == 0  # other tenant
    # nor do they lift the article into a developer's search results
    assert article_id not in search_kb(someone(tenant, "developer"), "lost wallet courier")[0]


def test_editing_or_deleting_an_article_drops_its_chunks(long_article):
    tenant, article_id = long_article
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("UPDATE kb_articles SET body = 'Visitors sign in at reception.' WHERE id = %s", (article_id,))
    assert _chunk_count(article_id) == 0
    index_articles()
    assert _chunk_count(article_id) == 0   # short now: chunk 0 only
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("UPDATE kb_articles SET body = %s WHERE id = %s", (_handbook(), article_id))
    index_articles()
    assert _chunk_count(article_id) >= 2
    with psycopg.connect(config.DATABASE_URL) as conn:
        conn.execute("DELETE FROM kb_articles WHERE id = %s", (article_id,))
    assert _chunk_count(article_id) == 0
