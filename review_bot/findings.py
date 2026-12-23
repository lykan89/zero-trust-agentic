"""One problem found in a pull request, in the same shape whichever tool found it, and the files between the jobs."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITIES = ("high", "medium", "low")


@dataclass
class Finding:
    source: str      # "secrets", "python", "shell" or "ai"
    rule: str
    severity: str
    path: str
    line: int
    problem: str
    suggestion: str = ""
    commit: str = ""  # only for a secret that is in the branch's history and no longer in its files

    def fingerprint(self, line_text: str, nth: int = 0) -> str:
        """The same for as long as the problem and its line stay the same, wherever the line moves. A model words
        and names the same problem differently each time, so for "ai" the line alone counts. `nth` tells apart findings
        of one run that are the same otherwise: two equal lines, or two AI comments on one line."""
        rule = "" if self.source == "ai" else self.rule
        parts = [self.source, rule, self.path, self.commit, " ".join(line_text.split()), *([str(nth)] if nth else [])]
        return hashlib.sha256("\0".join(parts).encode()).hexdigest()[:16]


@dataclass
class Check:
    """How one check went. A check that did not run must never look like a clean one."""
    name: str
    status: str  # "ran", "partly", "failed" or "off"
    detail: str = ""


def save(path: Path, checks: list[Check], findings: list[Finding], **extra) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"checks": [asdict(c) for c in checks], "findings": [asdict(f) for f in findings], **extra}
    path.write_text(json.dumps(data, indent=1), encoding="utf-8")


def load(path: Path) -> tuple[list[Check], list[Finding], dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    checks = [Check(**c) for c in data.pop("checks")]
    return checks, [Finding(**f) for f in data.pop("findings")], data
