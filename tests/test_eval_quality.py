"""The answer-quality eval's plumbing (services/eval/quality.py, judge.py, quality_set.py).

No test here calls a real model or needs DeepEval: DeepEval lives in .venv-eval, and real grading is an eval run,
never part of pytest. These check the labelled set against the database, what counts as retrieved context, the
judge's requests (against the fake OpenAI-compatible server) and the report.
"""
import json
import sys

import pydantic
import pytest
from langchain_core.messages import AIMessage, ToolMessage

from services import config
from services.agent import labels
from services.db import scoped_rows
from services.eval import judge as judges
from services.eval import quality
from services.eval.quality_set import CASES
from services.kb import tuning_set
from tests.fake_openai import FakeOpenAI
from tests.helpers import DEMO_USERS

# ------------------------------------------------------------------ the labelled set


def test_case_ids_are_unique_and_users_are_demo_users():
    assert len({c.id for c in CASES}) == len(CASES)
    for c in CASES:
        assert c.user in quality.USERS
        assert quality.USERS[c.user][:2] == DEMO_USERS[c.user]
        assert c.relevant and c.expected.strip() and c.question.strip()


def test_questions_come_from_the_tuning_set_where_they_can():
    tuned = {(t, q): ids for t, q, ids in tuning_set.QUESTIONS}
    reused = [c for c in CASES if (quality.USERS[c.user][0], c.question) in tuned]
    assert len(reused) >= len(CASES) - 2
    for c in reused:   # narrowed to what the user may read, never widened
        assert c.relevant <= tuned[(quality.USERS[c.user][0], c.question)]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_the_user_may_read_every_relevant_article(case):
    """Through row-level security, as the user: a low score must never be RLS hiding the answer."""
    rows = scoped_rows(quality.context(case.user), "SELECT id FROM kb_articles WHERE id = ANY(%s)",
                       (sorted(case.relevant),))
    assert {r[0] for r in rows} == case.relevant


# ------------------------------------------------------------------ what counts as retrieved

KB_TEXT = ("[kb-130 | help_center] Delivery times and order tracking\nOrders arrive within 30 to 45 minutes.\n\n"
           "[kb-141 | help_center] Payment methods and failed payments\nFoodCart accepts UPI.\n\nSecond paragraph.")


def _tool(name, content, artifact=None, status="success", call="c1"):
    return ToolMessage(content, tool_call_id=call, name=name, artifact=artifact, status=status)


def test_split_articles_unfences_and_keeps_rank_order():
    fenced = labels.spotlight("kb_search", "kb", KB_TEXT)
    parts = quality.split_articles(fenced)
    assert [p[0] for p in parts] == ["kb-130", "kb-141"]
    assert parts[1][1].endswith("Second paragraph.")   # a blank line inside an article does not split it
    assert quality.split_articles("No articles found.") == []


def test_retrieved_skips_errors_dedupes_and_leaves_web_briefs_out():
    messages = [
        AIMessage("", tool_calls=[{"name": "kb_search", "args": {"query": "x"}, "id": "c1"}]),
        _tool("kb_search", KB_TEXT),
        _tool("kb_search", "[kb-130 | help_center] Delivery times and order tracking\nsame", call="c2"),
        _tool("kb_search", "Refused by policy (deny)", status="error", call="c3"),
        _tool("ticket_read", "FC-4521 ...", call="c4"),
        _tool("research", "Web research brief: refunds take 10 days [1].", {"sources": [], "dropped": 0}, call="c5"),
    ]
    contexts, ids = quality.retrieved(messages)
    assert ids == ["kb-130", "kb-141"]   # the eval scores what came from the knowledge base
    assert len(contexts) == 2


def test_recall_at_k():
    case = next(c for c in CASES if c.id == "fc-late-order")
    assert quality.recall_at_k(case, ["kb-141", "kb-130"]) == 1.0
    assert quality.recall_at_k(case, ["kb-141"]) == 0.0


# ------------------------------------------------------------------ the agent run


@pytest.fixture
def fake(monkeypatch):
    server = FakeOpenAI()
    for name, value in {"MODEL_PROVIDER": "openai", "OPENAI_MODEL": "fake-model", "OPENAI_API_KEY": "test-key",
                        "OPENAI_BASE_URL": server.base_url, "OPENAI_TEMPERATURE": "0",
                        "OPENAI_CLEARED_FOR": "confidential", "OPENAI_EXTRA_BODY": "",
                        "EVAL_JUDGE_MODEL": "", "EVAL_JUDGE_API_KEY": "", "EVAL_JUDGE_BASE_URL": "",
                        "EVAL_JUDGE_TEMPERATURE": "0", "EVAL_JUDGE_EXTRA_BODY": ""}.items():
        monkeypatch.setattr(config, name, value)
    yield server
    server.close()


def test_run_agent_collects_the_answer_and_the_articles(fake):
    case = next(c for c in CASES if c.id == "fc-late-order")
    fake.replies = [("tool", "kb_search", {"query": "delivery time late order"}),
                    ("text", "Orders arrive within 30 to 45 minutes; track it under My orders.")]
    answer = quality.run_agent(case)
    assert not answer.error
    assert answer.tools == ["kb_search"]
    assert answer.answer.startswith("Orders arrive")
    assert answer.retrieved and len(answer.contexts) == len(answer.retrieved)
    assert all(not c.startswith("<untrusted_data") for c in answer.contexts)


def test_a_stopped_run_is_an_error_not_an_answer(fake, monkeypatch):
    """The judge would grade "Stopped: ..." like an answer (B-143: no model may be sent a customer's own records)."""
    monkeypatch.setattr(config, "OPENAI_CLEARED_FOR", "public")
    fake.replies = [("tool", "kb_search", {"query": "delivery time late order"}), ("text", "leaked")]
    answer = quality.run_agent(next(c for c in CASES if c.id == "fc-late-order"))
    assert answer.answer == "" and "not_cleared" in answer.error


def test_run_agent_rejects_every_email(fake, mail):
    case = next(c for c in CASES if c.id == "fc-rollback")
    fake.replies = [("tool", "send_email", {"to": "tom@foodcart.test", "subject": "x", "body": "y"}),
                    ("text", "Not sent.")]
    answer = quality.run_agent(case)
    assert not answer.error and answer.tools == ["send_email"]
    assert mail == []


def test_a_broken_run_is_an_error_not_a_crash(monkeypatch):
    class Broken:
        def bind_tools(self, *a, **k):
            return self

        def invoke(self, *a, **k):
            raise RuntimeError("provider down")

    answer = quality.run_agent(CASES[0], model=Broken())
    assert "provider down" in answer.error and answer.answer == ""


# ------------------------------------------------------------------ the judge


def test_judge_settings_fall_back_to_the_chat_model(fake, monkeypatch):
    monkeypatch.setattr(config, "OPENAI_EXTRA_BODY", '{"thinking": {"type": "disabled"}}')
    s = judges.settings_from_config()
    assert (s.model, s.api_key, s.base_url, s.temperature) == ("fake-model", "test-key", fake.base_url, 0.0)
    assert s.extra_body == {"thinking": {"type": "disabled"}}
    monkeypatch.setattr(config, "EVAL_JUDGE_MODEL", "other-model")
    monkeypatch.setattr(config, "EVAL_JUDGE_EXTRA_BODY", '{"reasoning_effort": "none"}')
    monkeypatch.setattr(config, "EVAL_JUDGE_TEMPERATURE", "")
    s = judges.settings_from_config()
    assert s.model == "other-model" and s.extra_body == {"reasoning_effort": "none"} and s.temperature is None


def test_judge_needs_a_key(monkeypatch):
    for name in ("OPENAI_API_KEY", "EVAL_JUDGE_API_KEY"):
        monkeypatch.setattr(config, name, "")
    monkeypatch.setattr(config, "OPENAI_MODEL", "m")
    with pytest.raises(SystemExit, match="EVAL_JUDGE_API_KEY"):
        judges.settings_from_config()


def test_request_body():
    s = judges.JudgeSettings(model="m", api_key="k", temperature=None, extra_body={"thinking": {"type": "disabled"}})
    body = judges.request_body(s, "Return JSON.", json_mode=True)
    assert body["response_format"] == {"type": "json_object"} and "temperature" not in body
    assert body["extra_body"] == {"thinking": {"type": "disabled"}}
    assert "response_format" not in judges.request_body(s, "hi", json_mode=False)


@pytest.mark.parametrize("text", ['{"verdict": "yes"}', '```json\n{"verdict": "yes"}\n```',
                                  'Sure! {"verdict": "yes"} Hope that helps.'])
def test_parse_json(text):
    assert judges.parse_json(text) == {"verdict": "yes"}


class Verdict(pydantic.BaseModel):
    verdict: str


def test_chat_returns_the_schema_and_sends_the_settings(fake, monkeypatch):
    monkeypatch.setattr(config, "OPENAI_EXTRA_BODY", '{"thinking": {"type": "disabled"}}')
    chat = judges.Chat(judges.settings_from_config())
    fake.replies = [("text", '```json\n{"verdict": "yes"}\n```'), ("text", "plain words")]
    assert chat.generate("Answer in JSON.", Verdict) == Verdict(verdict="yes")
    assert chat.generate("Say something.") == "plain words"
    first, second = fake.requests
    assert first["response_format"] == {"type": "json_object"} and first["temperature"] == 0
    assert first["thinking"] == {"type": "disabled"}           # extra_body is merged into the request body
    assert "response_format" not in second
    assert chat.calls == 2


def test_chat_drops_json_mode_when_the_provider_has_none(fake):
    chat = judges.Chat(judges.settings_from_config())
    fake.replies = [("error", 400, "response_format json_object is not supported by this model"),
                    ("text", '{"verdict": "no"}'), ("text", '{"verdict": "no"}')]
    assert chat.generate("JSON please", Verdict) == Verdict(verdict="no")
    assert chat.generate("JSON please", Verdict) == Verdict(verdict="no")
    assert [("response_format" in r) for r in fake.requests] == [True, False, False]


def test_chat_hands_unparseable_text_back_to_deepeval(fake):
    chat = judges.Chat(judges.settings_from_config())
    fake.replies = [("text", "no json here")]
    assert chat.generate("JSON please", Verdict) == "no json here"


# ------------------------------------------------------------------ the report


def _row(case, scores, error=""):
    return {"case": case, "user": "bob", "question": "q", "relevant": ["kb-130"], "recall_at_k": 1.0,
            "answer": "a", "contexts": ["c"], "retrieved": ["kb-130"], "tools": ["kb_search"], "error": error,
            "scores": scores}


def test_summary_and_table():
    rows = [
        _row("a", {"faithfulness": {"score": 1.0, "passed": True, "reason": ""},
                   "answer_relevancy": {"score": 0.5, "passed": False, "reason": "off topic"}}),
        _row("b", {"faithfulness": {"score": None, "passed": None, "reason": "the agent retrieved nothing"},
                   "answer_relevancy": {"score": 1.0, "passed": True, "reason": ""}}),
    ]
    metrics = ("faithfulness", "answer_relevancy")
    s = quality.summary(rows, metrics)
    assert s["means"] == {"faithfulness": 1.0, "answer_relevancy": 0.75}
    assert s["pass_rates"] == {"faithfulness": 1.0, "answer_relevancy": 0.5}
    assert s["scored"] == {"faithfulness": 1, "answer_relevancy": 2}
    report = {"metrics": list(metrics), "threshold": 0.7, "rows": rows, **s}
    text = quality.table(report)
    assert "| a | bob | kb-130 (100%) | 1.00 | 0.50 ✗ |" in text
    assert "| b | bob | kb-130 (100%) | n/a | 1.00 |" in text
    assert quality.failures(report) == "- a / relevant: off topic"
    json.dumps(report)   # the --json and --out report is plain JSON


def test_grade_without_context_needs_no_judge():
    pytest.importorskip("deepeval")   # only in .venv-eval
    case = CASES[0]
    out = quality.grade(case, quality.Answer(case.id, "Some answer."), judge=None,
                        metrics=("faithfulness", "contextual_recall"))
    assert out["faithfulness"]["score"] is None and out["contextual_recall"]["score"] == 0.0


def test_agent_errors_are_failures_without_a_judge_call():
    out = quality.grade(CASES[0], quality.Answer(CASES[0].id, "", error="RuntimeError: x"), judge=None)
    assert set(out) == set(quality.METRICS) and all(v["passed"] is False for v in out.values())


# ------------------------------------------------------------------ the command


def test_bad_arguments_stop_before_any_run():
    with pytest.raises(SystemExit, match="unknown metric"):
        quality.main(["--metrics", "faithfulness,bleu"])
    with pytest.raises(SystemExit, match="no case matches"):
        quality.main(["--only", "nothing-like-this"])


def test_without_deepeval_it_says_where_deepeval_lives(monkeypatch):
    monkeypatch.setitem(sys.modules, "deepeval", None)   # import deepeval -> ImportError
    with pytest.raises(SystemExit, match="requirements-eval.txt"):
        quality.main(["--only", "fc-late"])


def test_telemetry_and_dotenv_are_off():
    import os
    assert os.environ["DEEPEVAL_TELEMETRY_OPT_OUT"] == "1"
    assert os.environ["DEEPEVAL_DISABLE_DOTENV"] == "1"
    assert os.environ["DEEPEVAL_EVAL_MODE"] == "llm"


def test_deepeval_is_not_in_the_app_requirements():
    root = config.REPO_ROOT
    app = (root / "requirements.txt").read_text()
    assert "deepeval" not in app.lower()
    pinned = [line for line in (root / "requirements-eval.txt").read_text().splitlines()
              if line.strip().startswith("deepeval")]
    assert len(pinned) == 1 and "==" in pinned[0]
    assert "-p no:deepeval" in (root / "pytest.ini").read_text()


def test_settings_check_the_judge_settings():
    with pytest.raises(config.BadSettings, match="EVAL_JUDGE_TEMPERATURE"):
        config.load(EVAL_JUDGE_TEMPERATURE="hot")
    with pytest.raises(config.BadSettings, match="EVAL_JUDGE_EXTRA_BODY"):
        config.load(EVAL_JUDGE_EXTRA_BODY="[1]")
    with pytest.raises(config.BadSettings, match="EVAL_JUDGE_BASE_URL"):
        config.load(EVAL_JUDGE_BASE_URL="api.deepseek.com")
    assert config.load(EVAL_JUDGE_TEMPERATURE="").EVAL_JUDGE_TEMPERATURE == ""
