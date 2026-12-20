"""The cross-encoder reranker on knowledge base search (services/kb/rerank.py).

The reranker's own judgement is measured by the eval (services/kb/tune.py --rerank, services/eval/quality.py). These
tests swap the model for a scorer we control, so they need no model files: they check that search hands the
reranker more candidates, keeps its order and only its top 5, never shows an article row-level security hid, and
falls back to the hybrid order when the model cannot run.
"""
import re

import pytest

from services import config, integrity
from services.agent.tools import search_kb
from services.kb import rerank
from tests.helpers import security_context


@pytest.fixture(autouse=True)
def no_back_off(monkeypatch):
    """Earlier tests ran search without the model, which starts the reranker's retry back-off."""
    monkeypatch.setattr(rerank, "_failed_until", 0.0)


@pytest.fixture
def scorer(monkeypatch):
    """Rerank on, with scores from a dict of article id -> score (others 0). Returns the dict and the calls."""
    wanted: dict[str, float] = {}
    calls: list[tuple[str, list[str]]] = []

    def fake_scores(query, documents):
        calls.append((query, list(documents)))
        return [next((s for i, s in wanted.items() if d.startswith(f"{TITLES.get(i, i)}\n")), 0.0) for d in documents]

    monkeypatch.setattr(config, "KB_RERANK", True)
    monkeypatch.setattr(rerank, "scores", fake_scores)
    monkeypatch.setattr(rerank, "_failed_until", 0.0)
    return wanted, calls


TITLES = {"kb-130": "Delivery times and order tracking", "kb-141": "Payment methods and failed payments",
          "kb-205": "Salary sheet 2026 (HR only)"}


def ids(text: str) -> list[str]:
    return re.findall(r"^\[([\w-]+) \|", text, re.M)


def test_rerank_keeps_the_models_order_and_cuts_to_keep(monkeypatch):
    monkeypatch.setattr(config, "KB_RERANK", True)
    monkeypatch.setattr(rerank, "scores", lambda q, docs: [0.1, 0.9, 0.5, 0.9])
    rows, got, note = rerank.rerank("q", ["a", "b", "c", "d"], str, keep=3)
    assert rows == ["b", "d", "c"] and got == [0.9, 0.9, 0.5] and note == "on"   # a tie keeps the hybrid order


def test_rerank_off_is_the_hybrid_order(monkeypatch):
    monkeypatch.setattr(config, "KB_RERANK", False)
    assert rerank.rerank("q", ["a", "b", "c"], str, keep=2) == (["a", "b"], [None, None], "off")


def test_a_broken_model_keeps_the_hybrid_order_and_backs_off(monkeypatch):
    calls = []

    def broken(q, docs):
        calls.append(q)
        raise OSError("no model files")

    monkeypatch.setattr(config, "KB_RERANK", True)
    monkeypatch.setattr(rerank, "scores", broken)
    monkeypatch.setattr(rerank, "_failed_until", 0.0)
    rows, got, note = rerank.rerank("q", ["a", "b", "c"], str, keep=2)
    assert rows == ["a", "b"] and got == [None, None] and note.startswith("unavailable")
    rerank.rerank("q2", ["a", "b"], str, keep=2)
    assert calls == ["q"]   # no second load attempt inside the back-off


def test_a_failed_checksum_refuses_search(monkeypatch):
    def refused(q, docs):
        raise rerank.RerankRefused("Refusing to load the reranker: model file onnx/model.onnx failed its checksum")

    monkeypatch.setattr(config, "KB_RERANK", True)
    monkeypatch.setattr(rerank, "scores", refused)
    with pytest.raises(rerank.RerankRefused):
        rerank.rerank("q", ["a", "b"], str, keep=2)


def test_search_puts_the_rerankers_best_first(scorer):
    wanted, calls = scorer
    wanted["kb-130"] = 9.0
    text, artifact = search_kb(security_context("bob", "foodcart", "customer"), "where is my food, it is late")
    assert ids(text)[0] == "kb-130"
    assert artifact["articles"][0]["id"] == "kb-130" and artifact["articles"][0]["rerank_score"] == 9.0
    assert artifact["reranker"] == rerank.model_id()
    assert len(ids(text)) <= 5 and artifact["candidates"] == len(calls[0][1]) >= len(ids(text))


def test_search_asks_for_more_candidates_than_it_returns(scorer):
    _, calls = scorer
    text, artifact = search_kb(security_context("tom", "foodcart", "manager"), "refund policy delivery payment")
    assert len(calls[0][1]) > 5 and len(ids(text)) == 5


def test_the_reranker_never_adds_an_article_rls_hid(scorer):
    wanted, calls = scorer
    wanted["kb-205"] = 100.0   # the salary sheet: the developer may not read it
    text, artifact = search_kb(security_context("alice", "foodcart", "developer"), "salary sheet compensation")
    assert "kb-205" not in ids(text)
    assert all(not d.startswith(TITLES["kb-205"]) for d in calls[0][1])


def test_search_without_the_reranker_is_unchanged(monkeypatch):
    monkeypatch.setattr(config, "KB_RERANK", False)
    text, artifact = search_kb(security_context("tom", "foodcart", "manager"),
                               "how long until I get my money back after cancelling")
    assert ids(text)[0] == "kb-101" and artifact["reranker"] == "off" and artifact["candidates"] <= 5
    assert all(a["rerank_score"] is None for a in artifact["articles"])


def test_model_pins_cover_files_in_sub_folders(tmp_path):
    (tmp_path / "onnx").mkdir()
    (tmp_path / "onnx" / "model.onnx").write_bytes(b"weights")
    (tmp_path / "tokenizer.json").write_text("{}")
    entry = integrity._model_entry("Xenova/ms-marco-MiniLM-L-6-v2", tmp_path)
    assert sorted(entry["files"]) == ["onnx/model.onnx", "tokenizer.json"]


def test_rerank_settings_are_checked(tmp_path):
    with pytest.raises(config.BadSettings, match="KB_RERANK_CANDIDATES"):
        config.load(KB_RERANK_CANDIDATES="2")
    with pytest.raises(config.BadSettings, match="KB_RERANK_MODEL_PATH"):
        config.load(KB_RERANK_MODEL_PATH=str(tmp_path / "missing"))
    with pytest.raises(config.BadSettings, match="KB_RERANK"):
        config.load(KB_RERANK="maybe")
    assert config.load(KB_RERANK="OFF").KB_RERANK == "off"


def test_an_unpinned_reranker_is_never_loaded_and_search_keeps_the_hybrid_order(monkeypatch):
    pins = {k: v for k, v in integrity.manifest().items()}
    pins["models"] = {k: v for k, v in pins.get("models", {}).items() if k != config.KB_RERANK_MODEL}
    monkeypatch.setattr(integrity, "manifest", lambda: pins)
    monkeypatch.setattr(config, "KB_RERANK", True)
    monkeypatch.setattr(rerank, "_failed_until", 0.0)
    rerank._model.cache_clear()
    with pytest.raises(RuntimeError, match="no pin"):
        rerank._verified_model_folder()
    rows, got, note = rerank.rerank("q", ["a", "b"], str, keep=2)
    assert rows == ["a", "b"] and note.startswith("unavailable")


def test_pinned_files_that_fail_their_checksum_are_refused(monkeypatch, tmp_path):
    (tmp_path / "onnx").mkdir()
    (tmp_path / "onnx" / "model.onnx").write_bytes(b"swapped weights")
    pins = dict(integrity.manifest())
    pins["models"] = {**pins.get("models", {}), config.KB_RERANK_MODEL: {
        "source": config.KB_RERANK_MODEL, "revision": "r1", "files": {"onnx/model.onnx": "0" * 64}}}
    monkeypatch.setattr(integrity, "manifest", lambda: pins)
    monkeypatch.setattr(integrity, "enforcing", lambda: True)
    monkeypatch.setattr(config, "KB_RERANK_MODEL_PATH", str(tmp_path))
    with pytest.raises(rerank.RerankRefused, match="checksum"):
        rerank._verified_model_folder()
