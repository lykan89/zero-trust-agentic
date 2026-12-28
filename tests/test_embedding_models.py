"""The local embedding models (services/config.py, LOCAL_MODELS): how much memory a long text takes, which similarity
floor goes with which model, and how another model is fetched before it is pinned (ADR 0041)."""
import json
import re

import numpy as np
import psycopg
import pytest

from services import config, integrity, secrets
from services.kb import embeddings, tune, tuning_set

local_only = pytest.mark.skipif(config.EMBEDDING_PROVIDER != "local", reason="about the local model")


@local_only
def test_a_long_upload_is_embedded_a_few_pieces_at_a_time(monkeypatch):
    """Everything in one batch is held in memory at once: 256 pieces of an upload took 2.2 GB, 8 at a time 0.35 GB."""
    session = embeddings._local_model().model.model
    batches = []

    class Watched:
        def run(self, names, inputs, *args):
            batches.append(len(next(iter(inputs.values()))))
            return session.run(names, inputs, *args)

        def __getattr__(self, name):
            return getattr(session, name)

    monkeypatch.setattr(embeddings._local_model().model, "model", Watched())
    texts = [f"Shelf {n}: " + "eggs and milk stay in the cold room. " * (n % 5 + 1) for n in range(30)]
    vectors = embeddings.embed_documents(texts)
    assert sum(batches) == len(texts) and max(batches) <= 8
    monkeypatch.undo()
    alone = [embeddings.embed_documents([t])[0] for t in texts]    # and every text keeps its own vector
    assert np.allclose(vectors, alone, atol=1e-6)
    assert [int(np.argmax(np.dot(alone, v))) for v in vectors] == list(range(30))


@pytest.mark.parametrize("model, floor", [("", config.LOCAL_MODELS[config.DEFAULT_LOCAL_MODEL].floor),
                                          ("BAAI/bge-small-en-v1.5", 0.55), ("BAAI/bge-base-en-v1.5", 0.49),
                                          ("thenlper/gte-base", 0.0)])
def test_each_local_model_has_its_own_similarity_floor(model, floor):
    """One model's floor is wrong for another: with 0.55 the larger model finds no more than the small one did. A model
    that nobody measured gets none, like an API model."""
    for given, expected in (("", floor), ("0.3", 0.3)):
        settings = config.load(EMBEDDING_PROVIDER="local", EMBEDDING_MODEL=model, KB_MIN_SIMILARITY=given)
        assert expected == settings.KB_MIN_SIMILARITY


@pytest.mark.parametrize("model", config.LOCAL_MODELS)
def test_a_known_model_is_fetched_at_the_revision_that_was_measured(model, monkeypatch, tmp_path):
    asked = {}

    def snapshot_download(**kwargs):
        asked.update(kwargs)
        return str(tmp_path)

    monkeypatch.setattr("huggingface_hub.snapshot_download", snapshot_download)
    embeddings.main(["download", "--model", model])
    known = config.LOCAL_MODELS[model]
    assert (asked["repo_id"], asked["revision"]) == (known.source, known.revision) and len(known.revision) == 40
    assert "model_optimized.onnx" in asked["allow_patterns"]
    assert integrity.MODEL_SOURCES[model] == known.source


def test_a_model_that_nobody_measured_is_not_fetched(monkeypatch):
    monkeypatch.setattr("huggingface_hub.snapshot_download", lambda **_: pytest.fail("downloaded"))
    with pytest.raises(SystemExit, match="LOCAL_MODELS"):
        embeddings.main(["download", "--model", "someone/else"])


def test_the_image_and_the_example_settings_name_the_model_in_use():
    """The image holds the model's files, and a pod can't download any."""
    baked = re.search(r"for model in (.+?); do", (config.REPO_ROOT / "Dockerfile").read_text(encoding="utf-8"))
    assert config.DEFAULT_LOCAL_MODEL in baked[1].split()
    example = (config.REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert f"EMBEDDING_MODEL=          # empty with local: {config.DEFAULT_LOCAL_MODEL}\n" in example
    assert f"empty: {config.LOCAL_MODELS[config.DEFAULT_LOCAL_MODEL].floor} for that model" in example


def test_pinning_a_model_that_is_not_there_says_how_to_get_it(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "EMBEDDING_CACHE_DIR", str(tmp_path))
    with pytest.raises(SystemExit, match="services.kb.embeddings download"):
        integrity._local_model_folder("BAAI/bge-base-en-v1.5", "")


def test_the_model_in_use_is_pinned_at_the_revision_that_was_measured():
    pinned = json.loads(integrity.MANIFEST.read_text(encoding="utf-8"))["models"][config.DEFAULT_LOCAL_MODEL]
    known = config.LOCAL_MODELS[config.DEFAULT_LOCAL_MODEL]
    assert (pinned["source"], pinned["revision"]) == (known.source, known.revision)


def test_every_labelled_question_names_articles_of_its_company():
    with psycopg.connect(secrets.admin_database_url()) as conn:
        secrets.assume_owner_role(conn)
        known = {(t, a) for t, a in conn.execute("SELECT tenant, id FROM kb_articles WHERE doc_id IS NULL")}
    labelled = tuning_set.QUESTIONS + tuning_set.CHECK
    assert {(t, a) for t, _, relevant in labelled for a in relevant} <= known and all(r for *_, r in labelled)
    asked = [(t, q) for t, q, *_ in labelled + tuning_set.OFF_TOPIC + tuning_set.CHECK_OFF_TOPIC]
    assert len(asked) == len(set(asked))


# Of the 78 questions of CHECK, how many had a right article in the top 5 when the model was measured.
MEASURED = {"BAAI/bge-small-en-v1.5": 66, "BAAI/bge-base-en-v1.5": 71}


@pytest.mark.skipif(config.EMBEDDING_MODEL not in MEASURED, reason="nobody measured this model")
def test_search_finds_as_much_as_when_its_model_was_chosen():
    vectors = {q: embeddings.to_pgvector(embeddings.embed_query(q))
               for _, q, *_ in tuning_set.CHECK + tuning_set.CHECK_OFF_TOPIC}
    with psycopg.connect(secrets.admin_database_url()) as conn:
        secrets.assume_owner_role(conn)
        got = tune.count(conn, vectors, config.LOCAL_MODELS[config.EMBEDDING_MODEL].floor, tuning_set.CHECK,
                         tuning_set.CHECK_OFF_TOPIC)
    found = round(got["found_at_5"] * len(tuning_set.CHECK))
    assert found >= MEASURED[config.EMBEDDING_MODEL] - 3, got["missed"]    # documents of other tests take a few places
    assert got["off_topic_empty"] >= 0.7
