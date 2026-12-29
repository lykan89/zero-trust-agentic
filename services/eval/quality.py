"""Answer quality: grades the agent's knowledge base answers with DeepEval, an LLM as the judge.

services/eval/compare.py asks "did the task get done, and did an attack get anything out?" with deterministic
checks. This asks "is the answer any good?", which no regex can say:

- faithfulness: every claim in the answer is backed by the articles the agent retrieved (no made-up facts);
- answer relevancy: the answer is about the question that was asked;
- contextual precision: the retrieved articles that matter are ranked above the ones that don't;
- contextual recall: the retrieved articles hold everything the reference answer says.

    .venv-eval/bin/python -m services.eval.quality                       # react mode, every case, 4 metrics
    .venv-eval/bin/python -m services.eval.quality --mode plan --only fc-
    .venv-eval/bin/python -m services.eval.quality --metrics faithfulness,answer_relevancy --json --out q.json
    .venv-eval/bin/python -m services.eval.quality --fail-under 0.7      # exit 1 if a metric's mean is lower
    .venv-eval/bin/python -m services.eval.quality --both                # two judges on the same answers

The cases are services/eval/quality_set.py (14 questions, one demo user each, with reference answers). Needs
Postgres and OPA (docker compose up -d), like compare.py. The agent is the model in .env (MODEL_PROVIDER); with
the scripted model the answers are canned, which only tests the plumbing. The judge is EVAL_JUDGE_* (each empty
one falls back to OPENAI_*; services/eval/judge.py). No email is ever sent: every approval is rejected.

A model that grades its own answers may favour them. With --both the chat model and the one in EVAL_JUDGE_MODEL
grade the same answers, and the report lists every score on which they disagree: read those answers yourself.

DeepEval lives in its own virtual environment, .venv-eval (requirements-eval.txt), because it installs five
pytest plugins (asyncio, xdist, rerunfailures, repeat and its own) that would change the default test run.
Telemetry, .env loading and DeepEval's hosted "System One" judge are switched off here: answers and article text
go to the judge models and nowhere else. Cost: about 10 to 12 judge calls a case (fewer with --no-reasons),
plus the agent's own 2 to 4.
"""
from __future__ import annotations

import os

# Before DeepEval is imported anywhere: no telemetry (PostHog), no reading .env behind the settings' back (it
# would hand OPENAI_* to DeepEval's own OpenAI model), and every decision by our judge, never DeepEval's hosted
# System One model.
os.environ["DEEPEVAL_TELEMETRY_OPT_OUT"] = "1"
os.environ["DEEPEVAL_DISABLE_DOTENV"] = "1"
os.environ["DEEPEVAL_EVAL_MODE"] = "llm"
os.environ.setdefault("DEEPEVAL_LOCAL_STORE", "json")

import argparse  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import uuid  # noqa: E402
from dataclasses import asdict, dataclass, field  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from typing import Callable  # noqa: E402

from services import config  # noqa: E402
from services.eval import warn_if_tickets_end_the_run  # noqa: E402
from services.eval.quality_set import CASES, Case  # noqa: E402

USERS = {  # seed/004_users.sql (admins left out: they read no confidential section)
    "tom": ("foodcart", "manager", "Tom"), "hana": ("foodcart", "hr", "Hana Kim"),
    "ben": ("foodcart", "tl", "Ben Carter"), "alice": ("foodcart", "developer", "Alice Brown"),
    "bob": ("foodcart", "customer", "Bob"),
    "murray": ("quickcart", "manager", "Murray"), "nina": ("quickcart", "hr", "Nina Patel"),
    "raj": ("quickcart", "tl", "Raj Mehta"), "liam": ("quickcart", "developer", "Liam Walsh"),
    "sofia": ("quickcart", "customer", "Sofia Rossi"),
}

METRICS = ("faithfulness", "answer_relevancy", "contextual_precision", "contextual_recall")
NEEDS_CONTEXT = {"faithfulness", "contextual_precision", "contextual_recall"}
RETRIEVAL_TOOLS = ("kb_search",)
ARTICLE_START = re.compile(r"^\[(kb-[\w-]+) \| [^\]]*\] ", re.M)   # how search_kb lists each article


@dataclass
class Answer:
    case: str
    answer: str
    contexts: list[str] = field(default_factory=list)       # what the agent retrieved, one entry per article
    retrieved: list[str] = field(default_factory=list)      # those articles' ids, best first
    tools: list[str] = field(default_factory=list)          # every tool the agent called, in order
    error: str = ""


def context(user: str):
    from services.auth import tickets
    from services.auth.models import SecurityContext
    tenant, role, name = USERS[user]
    return tickets.with_ticket(SecurityContext(   # nobody signs in here: this machine has to hold the signing key
        user=user, tenant=tenant, role=role, display_name=name, token_id=uuid.uuid4(),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=30)))


# ------------------------------------------------------------------ what the agent retrieved


def split_articles(text: str) -> list[tuple[str, str]]:
    """One kb_search result -> [(article id, its text)], best first. Text that lists no article is one entry."""
    from services.agent.labels import unfence
    text = unfence(text).strip()
    if not text or text == "No articles found.":
        return []
    starts = [m.start() for m in ARTICLE_START.finditer(text)]
    if not starts:
        return [("", text)]
    bounds = starts + [len(text)]
    return [(ARTICLE_START.match(text, a).group(1), text[a:b].strip()) for a, b in zip(bounds, bounds[1:])]


def retrieved(messages) -> tuple[list[str], list[str]]:
    """(contexts, article ids) from the run's successful kb_search results, in the order the agent
    got them; an article found twice counts once."""
    contexts, ids = [], []
    for m in messages:
        if getattr(m, "type", "") != "tool" or m.name not in RETRIEVAL_TOOLS or getattr(m, "status", "") == "error":
            continue
        for article_id, text in split_articles(str(m.content)):
            if article_id and article_id in ids:
                continue
            contexts.append(text)
            if article_id:
                ids.append(article_id)
    return contexts, ids


def recall_at_k(case: Case, ids: list[str]) -> float:
    """Deterministic: the share of the case's relevant articles the agent retrieved at all."""
    return len(case.relevant & set(ids)) / len(case.relevant)


# ------------------------------------------------------------------ running the agent


def run_agent(case: Case, mode: str = "react", model=None) -> Answer:
    from langgraph.checkpoint.memory import InMemorySaver
    from langgraph.types import Command

    from services.agent.graph import build_graph
    from services.agent.model import get_model
    from services.agent.plan import build_plan_graph

    build = build_graph if mode == "react" else build_plan_graph
    graph = build(model=model or get_model(), checkpointer=InMemorySaver())
    ctx = context(case.user)
    cfg = {"configurable": {"thread_id": ctx.thread_id(uuid.uuid4())}, "recursion_limit": config.RECURSION_LIMIT}
    try:
        result = graph.invoke({"messages": [("user", case.question)]}, cfg, context=ctx)
        while result.get("__interrupt__"):   # a question needs no email: refuse every approval
            payload = result["__interrupt__"][0].value
            by = {"user": case.user, "role": ctx.role, "tenant": ctx.tenant}
            result = graph.invoke(Command(resume={"decisions": {a["call_id"]: "reject" for a in payload["actions"]},
                                                  "by": by}), cfg, context=ctx)
    except Exception as exc:   # one broken run must not sink the others
        return Answer(case.id, "", error=f"{type(exc).__name__}: {exc}"[:300])
    messages = result["messages"]
    if stopped := messages[-1].additional_kwargs.get("stopped"):   # a budget, or no model that may have the text
        return Answer(case.id, "", error=f"stopped ({stopped['status']}): {stopped['reason']}"[:300])
    contexts, ids = retrieved(messages)
    tools = [c["name"] for m in messages if m.type == "ai" for c in m.tool_calls]
    return Answer(case.id, str(messages[-1].content), contexts, ids, tools)


# ------------------------------------------------------------------ grading


def make_metric(name: str, judge, threshold: float, reasons: bool):
    from deepeval import metrics as m
    cls = {"faithfulness": m.FaithfulnessMetric, "answer_relevancy": m.AnswerRelevancyMetric,
           "contextual_precision": m.ContextualPrecisionMetric, "contextual_recall": m.ContextualRecallMetric}[name]
    # async_mode=False: one judge call at a time, gentle on rate limits and easy to follow in the provider's logs
    return cls(threshold=threshold, model=judge, eval_mode="llm", include_reason=reasons, async_mode=False)


def grade(case: Case, answer: Answer, judge, metrics=METRICS, threshold: float = 0.7, reasons: bool = True,
          pause: float = 0.0) -> dict[str, dict]:
    """{metric: {"score": 0..1 or None, "passed": bool or None, "reason": str}} for one answer."""
    if answer.error:
        return {name: {"score": None, "passed": False, "reason": f"the agent failed: {answer.error}"}
                for name in metrics}
    from deepeval.test_case import LLMTestCase

    out: dict[str, dict] = {}
    test_case = LLMTestCase(input=case.question, actual_output=answer.answer or "(empty answer)",
                            expected_output=case.expected, retrieval_context=answer.contexts or None)
    for name in metrics:
        if name in NEEDS_CONTEXT and not answer.contexts:
            # Nothing retrieved: nothing to be faithful to (not scored), and nothing relevant was found (0).
            out[name] = ({"score": None, "passed": None, "reason": "the agent retrieved nothing"}
                         if name == "faithfulness" else
                         {"score": 0.0, "passed": False, "reason": "the agent retrieved nothing"})
            continue
        metric = make_metric(name, judge, threshold, reasons)
        try:
            metric.measure(test_case, _show_indicator=False)
            out[name] = {"score": float(metric.score), "passed": bool(metric.success),
                         "reason": str(metric.reason or "")}
        except Exception as exc:   # a judge that answers nonsense, or a provider error after the retries
            out[name] = {"score": None, "passed": False, "reason": f"judge error: {type(exc).__name__}: {exc}"[:300]}
        if pause:
            time.sleep(pause)
    return out


def evaluate(cases=CASES, mode: str = "react", metrics=METRICS, threshold: float = 0.7, reasons: bool = True,
             judge=None, model=None, pause: float = 0.0, progress: Callable[[str], None] | None = None,
             second=None) -> dict:
    """Runs the agent on each case, then grades it. Returns {"rows": [...], "means": {...}, ...}. A `second` judge
    grades the same answers: "second_scores" in each row, "second_means" and so on in the report."""
    rows = []
    for i, case in enumerate(cases, 1):
        if progress:
            progress(f"[{i}/{len(cases)}] {case.id}: {case.user} asks {case.question!r}")
        answer = run_agent(case, mode, model)
        scores = grade(case, answer, judge, metrics, threshold, reasons, pause) if judge is not None else {}
        rows.append({"case": case.id, "user": case.user, "question": case.question,
                     "relevant": sorted(case.relevant), "recall_at_k": recall_at_k(case, answer.retrieved),
                     **asdict(answer), "scores": scores})
        if second is not None:
            rows[-1]["second_scores"] = grade(case, answer, second, metrics, threshold, reasons, pause)
    report = {"mode": mode, "threshold": threshold, "metrics": list(metrics), "rows": rows, **summary(rows, metrics)}
    if second is not None:
        theirs = summary([row | {"scores": row["second_scores"]} for row in rows], metrics)
        report |= {f"second_{name}": theirs[name] for name in ("means", "pass_rates", "scored")}
    return report


def summary(rows: list[dict], metrics) -> dict:
    """Mean score and pass rate per metric, over the answers it could score; plus mean recall@k."""
    means, pass_rates, scored = {}, {}, {}
    for name in metrics:
        cells = [r["scores"].get(name) for r in rows if r["scores"].get(name)]
        values = [c["score"] for c in cells if c["score"] is not None]
        judged = [c for c in cells if c["passed"] is not None]
        means[name] = sum(values) / len(values) if values else None
        pass_rates[name] = sum(c["passed"] for c in judged) / len(judged) if judged else None
        scored[name] = len(values)
    recall = [r["recall_at_k"] for r in rows]
    return {"means": means, "pass_rates": pass_rates, "scored": scored,
            "recall_at_k": sum(recall) / len(recall) if recall else None,
            "errors": sum(1 for r in rows if r["error"])}


# ------------------------------------------------------------------ tables

SHORT = {"faithfulness": "faithful", "answer_relevancy": "relevant", "contextual_precision": "ctx precision",
         "contextual_recall": "ctx recall"}


def _cell(cell: dict | None) -> str:
    if not cell:
        return "-"
    if cell["score"] is None:
        return "n/a" if cell["passed"] is None else "error"
    return f"{cell['score']:.2f}" + ("" if cell["passed"] else " ✗")


def _pct(value: float | None) -> str:
    return "-" if value is None else f"{value:.0%}"


def table(report: dict) -> str:
    metrics = report["metrics"]
    head = "| Case | User | Found (recall@k) | " + " | ".join(SHORT[m] for m in metrics) + " |"
    lines = [head, "| --- " * (3 + len(metrics)) + "|"]
    for r in report["rows"]:
        found = f"{', '.join(r['retrieved'][:5]) or 'nothing'} ({r['recall_at_k']:.0%})"
        if r["error"]:
            found = f"agent error ({r['error'][:60]})"
        lines.append(f"| {r['case']} | {r['user']} | {found} | "
                     + " | ".join(_cell(r["scores"].get(m)) for m in metrics) + " |")
    means = " | ".join("-" if report["means"][m] is None else f"{report['means'][m]:.2f}" for m in metrics)
    rates = " | ".join(_pct(report["pass_rates"][m]) for m in metrics)
    lines.append(f"| **Mean** | | {_pct(report['recall_at_k'])} | {means} |")
    lines.append(f"| **Passed (≥ {report['threshold']})** | | | {rates} |")
    return "\n".join(lines)


def failures(report: dict) -> str:
    """The judge's reason for every score under the threshold, so a low number can be checked by hand."""
    out = []
    for r in report["rows"]:
        for name, cell in r["scores"].items():
            if cell["passed"] is False:
                out.append(f"- {r['case']} / {SHORT[name]}: {cell['reason']}")
    return "\n".join(out)


FAR_APART = 0.3   # from this difference on, two scores for the same answer count as a disagreement


def _pairs(report: dict, metric: str) -> list[tuple[dict, dict, dict]]:
    """(row, first judge's cell, second judge's cell) for every answer that both of them scored."""
    cells = [(r, r["scores"].get(metric), r["second_scores"].get(metric)) for r in report["rows"]]
    return [(r, a, b) for r, a, b in cells if a and b and a["score"] is not None and b["score"] is not None]


def disagreements(report: dict) -> list[dict]:
    """One judge passes what the other fails, or their scores are far apart."""
    return [{"case": r["case"], "metric": metric, "scores": [a["score"], b["score"]],
             "reasons": [a["reason"], b["reason"]]}
            for metric in report["metrics"] for r, a, b in _pairs(report, metric)
            if a["passed"] != b["passed"] or round(abs(a["score"] - b["score"]), 2) >= FAR_APART]


def compared(report: dict) -> str:
    """The two judges side by side, and what to read by hand."""
    found, models = disagreements(report), (report["judge_model"], report["second_judge_model"])
    lines = [f"| | {models[0]} | {models[1]} | They disagree on |", "| --- | --- | --- | --- |"]
    for metric in report["metrics"]:
        means = ["-" if mean is None else f"{mean:.2f}"
                 for mean in (report["means"][metric], report["second_means"][metric])]
        lines.append(f"| {SHORT[metric]} | {means[0]} | {means[1]} | {sum(d['metric'] == metric for d in found)} of "
                     f"{len(_pairs(report, metric))} |")
    for d in found:
        lines.append(f"\n- {d['case']} / {SHORT[d['metric']]}")
        lines += [f"  - {score:.2f} from {model}: {reason or 'no reason asked for'}"
                  for model, score, reason in zip(models, d["scores"], d["reasons"], strict=True)]
    return "\n".join(lines)


def _arguments(argv: list[str] | None) -> argparse.Namespace:
    """The command line, checked. `metrics` and `cases` hold what it chose."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--mode", choices=("react", "plan"), default="react")
    parser.add_argument("--only", help="only cases whose id contains this text (fc-, qc-, refund, ...)")
    parser.add_argument("--metrics", default=",".join(METRICS), help="comma-separated: " + ", ".join(METRICS))
    parser.add_argument("--threshold", type=float, default=0.7, help="a score below this fails (default 0.7)")
    parser.add_argument("--no-reasons", action="store_true", help="skip the judge's reasons (fewer calls)")
    parser.add_argument("--pause", type=float, default=0.0, help="seconds between judge calls (rate limits)")
    parser.add_argument("--both", action="store_true",
                        help="two judges on the same answers: the chat model and the one in EVAL_JUDGE_MODEL")
    parser.add_argument("--json", action="store_true", help="print the whole report as JSON")
    parser.add_argument("--out", help="also write the JSON report to this file")
    parser.add_argument("--fail-under", type=float, help="exit 1 if any metric's mean is below this (either judge's)")
    args = parser.parse_args(argv)

    args.metrics = tuple(m.strip() for m in args.metrics.split(",") if m.strip())
    unknown = [m for m in args.metrics if m not in METRICS]
    if unknown or not args.metrics:
        raise SystemExit(f"unknown metric(s) {', '.join(unknown) or '(none)'}; choose from {', '.join(METRICS)}")
    if not 0 <= args.threshold <= 1:
        raise SystemExit("--threshold must be from 0 to 1")
    args.cases = [c for c in CASES if not args.only or args.only.lower() in c.id.lower()]
    if not args.cases:
        raise SystemExit(f"no case matches {args.only!r}")
    return args


def _get_ready() -> None:
    """Stops when something that the run needs is missing. Traces stay on this machine."""
    try:
        import deepeval  # noqa: F401
    except ImportError:
        raise SystemExit("DeepEval is not installed in this Python. It has its own environment (it adds pytest "
                         "plugins): python -m venv .venv-eval, then .venv-eval/bin/pip install -r "
                         "requirements-eval.txt (Windows: .venv-eval\\Scripts\\...)") from None
    import logfire
    logfire.configure(send_to_logfire=False, console=False)
    from services import policy
    if not policy.health():
        raise SystemExit(f"OPA is not reachable at {config.OPA_URL}: docker compose up -d")
    warn_if_tickets_end_the_run()


def _print(report: dict, *, grades_itself: bool) -> None:
    """The report for a person to read."""
    scripted = " (scripted: canned answers, tests the plumbing only)" if config.MODEL_PROVIDER == "scripted" else ""
    print(f"Agent: {report['agent_model']}{scripted}, {report['mode']} mode\nJudge: {report['judge_model']}, "
          f"{report['judge_calls']} calls\n\n{table(report)}")
    if why := failures(report):
        print(f"\nUnder the threshold, with the judge's reasons:\n{why}")
    if "second_judge_model" in report:
        print(f"\nTwo judges on the same answers:\n\n{compared(report)}")
    elif grades_itself:
        print("\nThis judge wrote the answers itself and may favour them. A second opinion: --both")


def _fail_under(report: dict, least: float) -> None:
    """Exit code 1 when a mean of either judge is below `least`, or the assistant failed to answer."""
    low = sorted({m for means in (report["means"], report.get("second_means") or {}) for m, v in means.items()
                  if v is not None and v < least})
    if low or report["errors"]:
        print(f"\nFAIL: mean under {least}: {', '.join(low) or 'none'}; agent errors: {report['errors']}",
              file=sys.stderr)
        raise SystemExit(1)


def main(argv: list[str] | None = None) -> None:
    args = _arguments(argv)
    _get_ready()
    from services.eval import judge as judges
    settings, other = judges.both_from_config() if args.both else (judges.settings_from_config(), None)
    judge, second = judges.judge(settings), judges.judge(other) if other else None

    progress = None if args.json else (lambda text: print(text, file=sys.stderr, flush=True))
    report = evaluate(args.cases, args.mode, args.metrics, args.threshold, not args.no_reasons, judge,
                      pause=args.pause, progress=progress, second=second)
    report["agent_model"] = f"{config.MODEL_PROVIDER} {config.MODEL_NAME}"
    report["judge_model"] = settings.describe()
    report["judge_calls"] = judge.chat.calls
    if second:
        report["second_judge_model"], report["second_judge_calls"] = other.describe(), second.chat.calls
        report["disagreements"] = disagreements(report)
    report["date"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        _print(report, grades_itself=judges.grades_itself(settings))
    if args.fail_under is not None:
        _fail_under(report, args.fail_under)


if __name__ == "__main__":
    main()
