"""The checks before a commit (.pre-commit-config.yaml, hooks/), against real git repositories (docs/adr/0028). Needs
none of the app's services. Tests that need ruff or shellcheck on the PATH skip without."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from hooks import diff, lint

ROOT = Path(__file__).resolve().parents[1]
HOOKS = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")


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

    def commit(self, **files: str) -> None:
        self.stage(**files)
        self.git("commit", "-q", "-m", "x")

    def stage(self, **files: str) -> None:
        """Names use __ for a dot."""
        for name, text in files.items():
            (self.folder / name.replace("__", ".")).write_text(text, encoding="utf-8", newline="\n")
        self.git("add", "-A")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return Repo(tmp_path)


def test_added_lines_carry_their_number_in_the_new_file(repo):
    repo.commit(a__py="one\ntwo\nthree\nfour\n")
    repo.stage(a__py="zero\none\ntwo\nTHREE\nfour\n++ b/evil.py\n", b__txt="new\n")
    assert diff.staged() == {"a.py": {1: "zero", 4: "THREE", 6: "++ b/evil.py"}, "b.txt": {1: "new"}}


@pytest.mark.parametrize("name", ['say "hi".py', "two words.py", "tab\there.py", "prüfung.py"])
def test_an_odd_file_name_does_not_hide_a_file(repo, name):
    repo.commit(a__py="x = 1\n")
    (repo.folder / name).write_text("y = 2\n", encoding="utf-8")
    repo.stage()
    assert diff.staged() == {name: {1: "y = 2"}}


@needs("ruff")
def test_the_hook_stops_new_style_problems_and_any_syntax_error(repo, capsys):
    repo.commit(a__py="def f(x=[]):\n    return x\n", b__py="def f():\n    x = 1\n    return x\n")
    repo.stage(a__py="def f(x=[]):\n    return x\n\n\ndef g(y=[]):\n    return y\n", b__py="def f(:\n    x = 1\n")
    assert lint.main(["a.py", "b.py"]) == 1
    printed = capsys.readouterr().out
    assert "a.py:5: B006" in printed and "a.py:1:" not in printed   # line 1 was there before
    assert "b.py:1: invalid-syntax" in printed


@needs("shellcheck")
def test_the_hook_checks_shell_scripts(repo, capsys):
    repo.commit(a__sh="#!/bin/bash\ncd $1\n")
    repo.stage(a__sh="#!/bin/bash\ncd $1\ncd /tmp/$2\n")
    assert lint.main(["a.sh"]) == 1
    assert re.findall(r"^a\.sh:(\d+)", capsys.readouterr().out, flags=re.M) == ["3"]


@needs("ruff", "shellcheck")
def test_the_hook_lets_a_clean_commit_through(repo):
    repo.commit(a__py="def f(x=[]):\n    return x\n")
    repo.stage(a__py="def f(x=[]):\n    return x\n\n\nY = 1\n", b__sh="#!/bin/bash\necho hi\n")
    assert lint.main(["a.py", "b.sh"]) == 0


def test_a_tool_that_breaks_stops_the_commit(repo, monkeypatch):
    repo.stage(a__py="x = 1\n")
    failed = subprocess.CompletedProcess([], 2, stdout="", stderr="bad settings")
    monkeypatch.setattr(lint.subprocess, "run", lambda *a, **k: failed)
    monkeypatch.setattr(lint.diff, "staged", dict)
    with pytest.raises(SystemExit, match="bad settings"):
        lint.main(["a.py"])


def test_the_hook_and_ci_run_the_same_gitleaks():
    hook = next(r for r in yaml.safe_load(HOOKS)["repos"] if "gitleaks" in r["repo"])
    assert re.fullmatch(r"[0-9a-f]{40}", hook["rev"])
    version = re.search(rf"{hook['rev']}\s+# frozen: (v[\d.]+)", HOOKS)[1]
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert f"zricethezav/gitleaks:{version}@" in ci
