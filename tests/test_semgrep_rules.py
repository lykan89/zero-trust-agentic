"""Every rule in semgrep/ has test code with a line it must find and a line it must leave alone. Semgrep's own test run
(.github/workflows/ci.yml) checks those lines, but it passes over a rule that has none. Needs no services."""
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
RULES = sorted((ROOT / "semgrep").glob("*.yaml"))


def test_there_are_rules():
    assert RULES


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_a_rule_has_both_kinds_of_test_lines(path):
    rules = yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]
    assert [r["id"] for r in rules] == [path.stem]      # one rule per file, under the file's name
    assert rules[0]["severity"] == "ERROR"
    code = (ROOT / "tests/semgrep" / f"{path.stem}.py").read_text(encoding="utf-8")
    assert f"# ruleid: {path.stem}\n" in code
    assert f"# ok: {path.stem}\n" in code
