"""The pull request review bot (review_bot/, docs/adr/0028), against real git repositories, a fake GitHub and a fake
model. Needs none of the app's services. The scans need gitleaks, ruff and shellcheck on the PATH and skip without."""
import ast
import json
import re
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from review_bot import ai, diff, post, scan
from review_bot.findings import Check, Finding
from review_bot.github import BOT, GitHub, ai_seen_mark
from tests.fake_openai import FakeOpenAI

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = (ROOT / ".github/workflows/pr-review.yml").read_text(encoding="utf-8")
# Put together here, so that no scanner takes this file for a leak.
SECRET = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"


def needs(*tools: str):
    missing = [tool for tool in tools if not shutil.which(tool)]
    return pytest.mark.skipif(bool(missing), reason=f"not installed: {', '.join(missing)}")


class Repo:
    def __init__(self, folder: Path):
        self.folder = folder
        self.git("init", "-q", "-b", "main")

    def git(self, *args: str) -> str:
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t.test", *args], cwd=self.folder,
                              capture_output=True, text=True, check=True).stdout.strip()

    def commit(self, **files: str | None) -> str:
        """Names use __ for a dot and ___ for a slash; None deletes the file."""
        for name, text in files.items():
            path = self.folder / name.replace("___", "/").replace("__", ".")
            if text is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8", newline="\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return Repo(tmp_path)


class FakeGitHub:
    """Keeps comments as GitHub does. `refuse` maps a path ending to the status it answers with."""

    def __init__(self):
        self.reviews, self.issue, self.refuse = [], [], {}
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def handle_call(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                status, data = fake.answer(self.command, self.path, json.loads(raw or b"null"))
                payload = json.dumps(data).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = do_PATCH = handle_call

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.client = GitHub(self.url, "o/r", 7, "token")

    @property
    def inline(self) -> list[dict]:
        return [c for review in self.reviews for c in review["comments"]]

    def answer(self, method: str, path: str, body):
        path, _, query = path.partition("?")
        for ending, status in self.refuse.items():
            if method != "GET" and path.endswith(ending):
                return status, {}
        if method == "GET":
            page = int(re.search(r"page=(\d+)$", query)[1])
            every = self.issue if "/issues/" in path else [{"user": {"login": BOT}, **c} for c in self.inline]
            return 200, every[(page - 1) * 100:page * 100]
        if path.endswith("/reviews"):
            self.reviews.append(body)
        elif method == "PATCH":
            next(c for c in self.issue if c["id"] == int(path.rsplit("/", 1)[1]))["body"] = body["body"]
        else:
            self.issue.append({"id": len(self.issue) + 1, "user": {"login": BOT}, "body": body["body"]})
        return 200, {}


@pytest.fixture
def github():
    fake = FakeGitHub()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


@pytest.fixture
def model(monkeypatch):
    monkeypatch.setattr(ai, "RETRY_SECONDS", (0, 0))
    fake = FakeOpenAI()
    fake.env = {"REVIEW_MODEL_API_KEY": "key-1234", "REVIEW_MODEL_BASE_URL": fake.base_url, "REVIEW_MODEL": "m"}
    yield fake
    fake.close()


# ------------------------------------------------------------------ the diff

def test_added_lines_carry_their_number_in_the_new_file(repo):
    old = repo.commit(a__py="one\ntwo\nthree\nfour\n")
    new = repo.commit(a__py="zero\none\ntwo\nTHREE\nfour\n++ b/evil.py\n", b__txt="new\n")
    files = diff.changed(old, new)
    assert files["a.py"].added == {1: "zero", 4: "THREE", 6: "++ b/evil.py"}
    assert files["b.txt"].added == {1: "new"} and set(files) == {"a.py", "b.txt"}


@pytest.mark.parametrize("name", ['say "hi".py', "two words.py", "tab\there.py", "prüfung.py"])
def test_an_odd_file_name_does_not_hide_a_file(repo, name):
    old = repo.commit(a__py="x = 1\n")
    (repo.folder / name).write_text("y = 2\n", encoding="utf-8")
    assert diff.changed(old, repo.commit())[name].added == {1: "y = 2"}


def test_a_commit_that_is_gone_counts_as_not_reviewed(repo):
    head = repo.commit(a__py="x = 1\n")
    assert diff.is_ancestor(head, head) and not diff.is_ancestor("0" * 40, head)


# ------------------------------------------------------------------ job 1

@needs("gitleaks")
def test_secrets_in_the_files_and_in_the_history(repo):
    base = repo.commit(a__py="x = 1\n")
    leaked = repo.commit(old__py=f'key = "{SECRET}"\n')
    repo.commit(old__py=None, a__py=f'x = 1\ny = 2\nkey = "{SECRET}"\n')
    head = repo.commit(a__py=f'x = 1\ny = 2\n\nkey = "{SECRET}"\n')   # moved: still one finding, on its line now
    now, before = scan.secrets(base, head, diff.changed(base, head))
    assert (now.path, now.line, now.commit) == ("a.py", 4, "")
    assert (before.path, before.commit) == ("old.py", leaked)
    assert SECRET not in f"{now}{before}"


@needs("gitleaks")
def test_no_secret_reaches_the_model(repo):
    old = repo.commit(a__py=f'x = 1\nkey = "{SECRET}"\nz = 3\n')
    new = repo.commit(a__py="x = 1\nkey = load()\nz = 4\n")
    given = scan.ai_input(old, new, "")
    assert SECRET not in json.dumps(given) and "looks like a secret" in given["files"]["a.py"]
    assert ai.new_lines(given["files"]["a.py"]) == {2: "key = load()", 3: "z = 4"}


@needs("ruff")
def test_style_on_added_lines_and_syntax_errors_anywhere(repo):
    base = repo.commit(a__py="import os\n\n\ndef f(x=[]):\n    return x\n", b__py="def f():\n    x = 1\n    return x\n")
    head = repo.commit(a__py="import os\n\n\ndef f(x=[]):\n    return x\n\n\ndef g(y=[]):\n    return y\n",
                       b__py="def f(:\n    x = 1\n    return x\n")
    found = scan.python(diff.changed(base, head))
    assert ("a.py", "B006", 8) in [(f.path, f.rule, f.line) for f in found]
    assert all(f.line >= 8 for f in found if f.path == "a.py")
    assert any(f.rule == "syntax-error" and f.severity == "high" for f in found if f.path == "b.py")


@needs("ruff")
def test_the_change_cannot_bring_its_own_rules(repo):
    base = repo.commit(a__txt="x\n")
    head = repo.commit(sub___ruff__toml='[lint]\nselect = ["W605"]\n', sub___a__py="def g(y=[]):\n    return y\n")
    assert [f.rule for f in scan.python(diff.changed(base, head))] == ["B006"]


@needs("shellcheck")
def test_shell_scripts(repo):
    base = repo.commit(a__sh="#!/bin/bash\ncd $1\n")
    head = repo.commit(a__sh="#!/bin/bash\ncd $1\ncd /tmp/$2\n")
    assert {f.line for f in scan.shell(diff.changed(base, head))} == {3}


def test_a_missing_tool_is_reported_and_no_code_leaves(repo, monkeypatch):
    base, head = repo.commit(a__py="x = 1\n"), repo.commit(a__py="x = 2\n")
    monkeypatch.setattr(scan, "run", lambda *a, **k: (_ for _ in ()).throw(scan.ToolFailed("gitleaks: gone")))
    monkeypatch.setattr("sys.argv", ["scan", "--base", base, "--head", head, "--out", "out"])
    scan.main()
    checks = json.loads(Path("out/scan.json").read_text())["checks"]
    assert [c["status"] for c in checks] == ["failed", "failed", "ran"]   # no shell script changed: nothing to run
    assert not Path("out/ai_input.json").exists()


def test_only_code_that_is_new_since_the_last_review_is_asked_about(repo, monkeypatch):
    monkeypatch.setattr(scan, "gitleaks", lambda *a: [])
    base = repo.commit(a__py="x = 1\n", b__py="x = 1\n")
    seen = repo.commit(a__py="x = 1\ny = 2\n", b__py="x = 1\ny = 2\n", notes__md="text\n")
    head = repo.commit(a__py="x = 1\ny = 2\nz = 3\n")
    given = scan.ai_input(base, head, seen)["files"]
    assert set(given) == {"a.py"} and ai.new_lines(given["a.py"]) == {3: "z = 3"}
    assert "= y = 2" in given["a.py"]
    assert set(scan.ai_input(base, head, "")["files"]) == {"a.py", "b.py"}      # first review: all of it
    assert set(scan.ai_input(base, head, "0" * 40)["files"]) == {"a.py", "b.py"}  # after a force push too


def test_a_file_too_large_for_the_model_is_named(repo, monkeypatch):
    monkeypatch.setattr(scan, "gitleaks", lambda *a: [])
    monkeypatch.setattr(scan, "AI_MAX_CHARS", 200)
    base = repo.commit(a__py="x = 1\n")
    given = scan.ai_input(base, repo.commit(a__py="x = 2\n", b__py="y = 1\n" * 100, c__py="z = 1\n"), "")
    assert set(given["files"]) == {"a.py", "c.py"} and given["left_out"] == ["b.py"]   # the small one after it stays


# ------------------------------------------------------------------ job 2

GIVEN = {"files": {"a.py": "...\n   10   def f(rows):\n      -     return 0\n   11 +     total = sum(rows)\n"
                           "   12 +     return total / len(rows)\n   13 = x = 1"}, "left_out": []}


def finding(**changes) -> dict:
    return {"file": "a.py", "line": 12, "code": "return total / len(rows)", "severity": "high", "category": "bug",
            "problem": "Fails on an empty list.", "suggestion": "Return 0 for no rows."} | changes


def answers(*items) -> tuple:
    return ("text", json.dumps({"findings": list(items)}))


def test_the_model_gets_the_change_and_no_tools(model):
    model.replies = [answers(finding(), finding(line=11, code="total = sum(rows)", severity="low"))]
    check, found = ai.review(GIVEN, model.env)
    assert check.status == "ran" and [(f.line, f.severity) for f in found] == [(12, "high"), (11, "low")]
    request = model.requests[0]
    assert "tools" not in request and "### FILE a.py" in request["messages"][1]["content"]


def test_findings_must_quote_a_real_new_line(model):
    model.replies = [answers(
        finding(line=40),                               # wrong number, right quote: moved to line 12
        finding(code="os.remove(path)"),                # invented code
        finding(file="b.py"), finding(file=None),       # invented file
        finding(line=13, code="x = 1"),                 # not new
        finding(severity="urgent"), finding(problem=""), finding(code=""), "text")]
    check, found = ai.review(GIVEN, model.env)
    assert [f.line for f in found] == [12] and "8 dropped" in check.detail


@pytest.mark.parametrize("replies, calls", [
    ([("error", 500, "key-1234")] * 3, 3), ([("error", 401, "bad key key-1234")], 1), ([("text", "Looks good!")], 1),
    ([("cut", '{"findings": []}')] * 2, 2), ([("text", "  ")] * 3, 3), ([("text", "[]")], 1),
    ([("text", '{"findings": "none"}')], 1)])
def test_a_model_that_fails_is_not_a_clean_review(model, replies, calls):
    model.replies = list(replies)
    check, found = ai.review(GIVEN, model.env)
    assert check.status == "failed" and not found and "key-1234" not in check.detail
    assert len(model.requests) == calls


def test_a_model_that_recovers_is_used(model):
    model.replies = [("error", 503, "busy"), answers(finding())]
    assert len(ai.review(GIVEN, model.env)[1]) == 1


def test_one_answer_can_hold_ten_findings_at_most(model):
    model.replies = [answers(*[finding(severity="low", problem=f"{n}") for n in range(50)], finding(problem="worst"))]
    found = ai.review(GIVEN, model.env)[1]
    assert len(found) == ai.MAX_FINDINGS and found[0].problem == "worst"


def large(count: int) -> dict:
    """Files that each fill more than half a group, so that every one is asked about on its own."""
    padding = "\n".join(["    1   " + "x" * 90] * (ai.GROUP_CHARS // 160))
    return {"files": {f"f{n}.py": f"{padding}\n   12 + return {n}" for n in range(count)}, "left_out": []}


def answer_by_file(monkeypatch, reply):
    """Replaces the model: reply(names) gets the files that one question holds. Returns the list of questions."""
    asked = []

    def ask(content, env):
        names = re.findall(r"^### FILE (\S+)$", content, flags=re.M)
        asked.append((names, content))
        reply(names)
        return answers(*[finding(file=n, code=f"return {n[1:-3]}") for n in names])[1]

    monkeypatch.setattr(ai, "ask", ask)
    return asked


def test_a_large_change_is_asked_about_in_parts(model, monkeypatch):
    asked = answer_by_file(monkeypatch, lambda names: None)
    check, found = ai.review(large(3), model.env)
    assert check.status == "ran" and {f.path for f in found} == {"f0.py", "f1.py", "f2.py"}
    assert sorted(names for names, _ in asked) == [["f0.py"], ["f1.py"], ["f2.py"]]
    first = next(content for names, content in asked if names == ["f0.py"])
    assert "f1.py, f2.py" in first.split("### FILE")[0]   # and each part is told what else changed


def test_files_that_were_too_much_together_are_asked_about_one_by_one(model, monkeypatch):
    def reply(names):
        if len(names) > 1:
            raise ai.TooMuch("the model stopped before its answer was complete (length)")
    asked = answer_by_file(monkeypatch, reply)
    given = {"files": {f"f{n}.py": f"   12 + return {n}" for n in range(3)}, "left_out": []}
    check, found = ai.review(given, model.env)
    assert check.status == "ran" and len(found) == 3 and [len(names) for names, _ in asked] == [3, 1, 1, 1]


def test_a_part_that_fails_keeps_the_rest_and_is_named(model, monkeypatch):
    def reply(names):
        if "f1.py" in names:
            raise ai.TooMuch("the model stopped before its answer was complete (length)")
    asked = answer_by_file(monkeypatch, reply)
    check, found = ai.review(large(3), model.env)
    assert check.status == "partly" and {f.path for f in found} == {"f0.py", "f2.py"}
    assert "not reviewed: f1.py" in check.detail and "(length)" in check.detail
    assert len(asked) == 4   # one more try for the part that was too much


def test_a_file_name_cannot_write_commands_into_the_job_log(monkeypatch, tmp_path, capsys):
    given = {"files": {}, "left_out": ["a\n::error::b.py"]}
    (tmp_path / "in.json").write_text(json.dumps(given), encoding="utf-8")
    for name in ("REVIEW_MODEL_API_KEY", "REVIEW_MODEL_BASE_URL", "REVIEW_MODEL"):
        monkeypatch.setenv(name, "x")
    monkeypatch.setattr("sys.argv", ["ai", "--input", str(tmp_path / "in.json"), "--out", str(tmp_path / "ai.json")])
    ai.main()
    printed = capsys.readouterr().out
    assert printed.startswith("::warning") and printed.count("\n") == 1 and "::error" not in printed


@pytest.mark.parametrize("given, env, word", [(None, {}, "secret scan"), (GIVEN, {"REVIEW_MODEL": "m"}, "no model")])
def test_without_a_scan_or_a_key_nothing_is_sent(given, env, word):
    check, found = ai.review(given, env)
    assert check.status == "off" and word in check.detail and not found


# ------------------------------------------------------------------ job 3

RAN = [Check("Secrets", "ran"), Check("Python", "ran"), Check("Shell scripts", "ran"), Check("AI review", "ran")]


@pytest.fixture
def change(repo):
    base = repo.commit(a__py="x = 1\n")
    head = repo.commit(a__py="x = 1\n" + "".join(f"y{n} = {n}\n" for n in range(2, 40)))
    return diff.changed(base, head), head


def test_comments_go_on_the_line_and_are_not_repeated(github, change):
    files, head = change
    found = [Finding("python", "B006", "medium", "a.py", 3, "Bad default"),
             Finding("ai", "bug", "high", "a.py", 4, "Wrong")]
    post.publish(github.client, RAN, found, files, head, True)
    assert [(c["path"], c["line"], c["side"]) for c in github.inline] == [("a.py", 4, "RIGHT"), ("a.py", 3, "RIGHT")]
    assert github.reviews[0]["event"] == "COMMENT" and github.reviews[0]["commit_id"] == head

    # The next push moves the lines down, and the model words its finding differently.
    moved = diff.parse("--- a/a.py\n+++ b/a.py\n@@ -1 +1,5 @@\n x = 1\n+\n+\n+y3 = 3\n+y4 = 4\n")
    again = [Finding("python", "B006", "medium", "a.py", 4, "Bad default"),
             Finding("ai", "clean-code", "low", "a.py", 5, "Hm")]
    post.publish(github.client, RAN, again, moved, "b" * 40, True)
    assert len(github.reviews) == 1 and len(github.issue) == 1
    assert ai_seen_mark("b" * 40) in github.issue[0]["body"] and "New comments: 0" in github.issue[0]["body"]


def test_the_same_problem_twice_gets_two_comments(github, repo):
    base = repo.commit(a__py="x = 1\n")
    head = repo.commit(a__py="x = 1\nrun(cmd)\ny = 2\nrun(cmd)\n")
    found = [Finding("python", "S1", "medium", "a.py", 2, "Unsafe"),
             Finding("python", "S1", "medium", "a.py", 4, "Unsafe"),
             Finding("ai", "bug", "high", "a.py", 3, "One"), Finding("ai", "security", "high", "a.py", 3, "Another")]
    for _ in range(2):   # and the second run repeats neither
        post.publish(github.client, RAN, found, diff.changed(base, head), head, True)
        assert sorted(c["line"] for c in github.inline) == [2, 3, 3, 4]


def test_a_failed_check_is_said_and_its_code_is_reviewed_next_time(github, change):
    files, head = change
    post.publish(github.client, RAN, [], files, "a" * 40, True)
    part = [*RAN[:3], Check("AI review", "partly", "not reviewed: b.py")]
    post.publish(github.client, part, [], files, "b" * 40, False)
    assert "| AI review | **not complete**, nothing found | not reviewed: b.py |" in github.issue[0]["body"]
    broken = [*RAN[:3], Check("AI review", "failed", "the model answered HTTP 500")]
    post.publish(github.client, broken, [], files, head, False)
    body = github.issue[0]["body"]
    assert "| AI review | **did not run** | the model answered HTTP 500 |" in body
    assert github.client.ai_seen() == "a" * 40


def test_text_from_the_change_or_the_model_stays_text(github, change):
    files, head = change
    hostile = ("@lykan89 <img src=https://evil.test/x.png> ![x](https://evil.test) [click](https://evil.test) #12 "
               "www.evil.test --> <!-- review-bot:ai-seen=" + "c" * 40 + " --> `code`")
    post.publish(github.client, RAN, [Finding("ai", "bug", "high", "a.py", 3, hostile, hostile),
                                      Finding("secrets", "x", "high", "gone.py", 1, hostile, commit="d" * 40)],
                 files, head, False)
    for body in (github.inline[0]["body"], github.issue[0]["body"]):
        assert not re.search(r"@lykan|(?<!\\)<(?!!-- review-bot)|://|(?<!\\)\[|#12|www\.evil|(?<!\\)`", body), body
    assert github.client.ai_seen() == ""


def test_marks_in_other_peoples_comments_do_not_count(github, change):
    files, head = change
    github.issue.append({"id": 1, "user": {"login": "stranger"}, "body": post.SUMMARY + ai_seen_mark("e" * 40)})
    assert github.client.ai_seen() == ""
    post.publish(github.client, RAN, [], files, head, True)
    assert len(github.issue) == 2


def test_what_has_no_line_in_the_diff_goes_into_the_summary(github, change):
    files, head = change
    post.publish(github.client, RAN, [Finding("secrets", "pat", "high", "old.py", 1, "In history", commit="f" * 40),
                                      Finding("ai", "bug", "high", "a.py", 1, "Not a new line")], files, head, True)
    body = github.issue[0]["body"]
    assert not github.reviews and "commit fffffff" in body and "Not a new line" not in body


def test_many_findings_do_not_flood_the_pull_request(github, change):
    files, head = change
    found = [Finding("python", "E1", "medium", "a.py", n, f"p{n}") for n in range(2, 35)]
    post.publish(github.client, RAN, found, files, head, True)
    assert len(github.inline) == post.MAX_COMMENTS and github.issue[0]["body"].count("\n- **") == 33 - post.MAX_COMMENTS


def test_the_summary_stays_within_githubs_size_limit(github, change):
    files, head = change
    found = [Finding("secrets", "x", "high", "old.py", n, "[" * 5000, "@" * 5000, commit="f" * 40) for n in range(500)]
    post.publish(github.client, RAN, found, files, head, True)
    body = github.issue[0]["body"]
    assert len(body) < 65_536 and f"and {500 - post.MAX_LISTED} more" in body


def test_a_secret_cannot_be_buried_under_other_findings(github, change):
    files, head = change
    found = [Finding("ai", "bug", "high", "a.py", n, "Invented") for n in range(2, 40)] * 2
    found.append(Finding("secrets", "pat", "high", "z.py", 1, "In history", commit="f" * 40))
    post.publish(github.client, RAN, found, files, head, True)
    assert github.issue[0]["body"].index("commit fffffff") < github.issue[0]["body"].index("Invented")


def test_a_position_github_refuses_goes_into_the_summary(github, change):
    files, head = change
    github.refuse["/reviews"] = 422
    post.publish(github.client, RAN, [Finding("python", "E1", "medium", "a.py", 3, "Something")], files, head, True)
    assert "a.py line 3" in github.issue[0]["body"] and "New comments: 0" in github.issue[0]["body"]


def test_a_read_only_token_puts_the_result_on_the_run_page(github, repo, monkeypatch, tmp_path):
    base, head = repo.commit(a__py="x = 1\n"), repo.commit(a__py="x = 1\ny = 2\n")
    github.refuse = {"/reviews": 403, "/comments": 403}
    for name, value in {"GITHUB_API_URL": github.url, "GITHUB_REPOSITORY": "o/r", "PR_NUMBER": "7", "GITHUB_TOKEN": "t",
                        "GITHUB_STEP_SUMMARY": str(tmp_path / "page.md")}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr("sys.argv", ["post", "--base", base, "--head", head, "--results", "missing"])
    post.main()
    page = (tmp_path / "page.md").read_text(encoding="utf-8")
    assert page.count("**did not run**") == 4   # and no result files at all is not a clean review either


# ------------------------------------------------------------------ who holds what

def test_no_job_holds_untrusted_text_a_key_and_write_access_together():
    workflow = yaml.safe_load(WORKFLOW)
    assert list(workflow[True]) == ["pull_request"] and workflow["permissions"] == {}
    jobs = workflow["jobs"]
    may_write = [name for name, job in jobs.items() if "write" in job["permissions"].values()]
    has_key = [name for name, job in jobs.items() if "secrets." in json.dumps(job)]
    assert may_write == ["post"] and has_key == ["ai"]
    assert set(jobs["post"]["permissions"]) == {"contents", "pull-requests"}
    for uses in re.findall(r"uses: (\S+)", WORKFLOW):
        assert re.search(r"@[0-9a-f]{40}$", uses), uses


def test_the_jobs_with_a_key_or_write_access_import_nothing_from_outside():
    for name in ("ai", "post", "github", "findings", "diff"):
        tree = ast.walk(ast.parse((ROOT / f"review_bot/{name}.py").read_text(encoding="utf-8")))
        modules = {n.module if isinstance(n, ast.ImportFrom) else n.names[0].name
                   for n in tree if isinstance(n, ast.Import | ast.ImportFrom)}
        assert {m.split(".")[0] for m in modules} <= sys.stdlib_module_names | {"review_bot"}, name
