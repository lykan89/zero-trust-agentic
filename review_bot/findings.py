"""What the AI review found, and the file that carries it from job 2 to job 3."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITIES = ("high", "medium", "low")
CATEGORIES = ("bug", "security", "clean-code")


@dataclass
class Finding:
    category: str
    severity: str
    path: str
    line: int
    problem: str
    suggestion: str = ""

    def fingerprint(self, line_text: str, nth: int = 0) -> str:
        """The same for as long as the line stays the same, wherever it moves. A model words and names one problem
        differently each time, so only the line counts. `nth` tells apart the findings of one run that share it."""
        parts = [self.path, " ".join(line_text.split()), str(nth)]
        return hashlib.sha256("\0".join(parts).encode()).hexdigest()[:16]


@dataclass
class Review:
    """How the review went, with its findings. One that did not run must never look like a clean one."""
    status: str  # "ran", "partly", "failed" or "off"
    detail: str = ""
    findings: list[Finding] = field(default_factory=list)


def save(path: Path, review: Review) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(review), indent=1), encoding="utf-8")


def load(path: Path) -> Review:
    data = json.loads(path.read_text(encoding="utf-8"))
    return Review(data["status"], data["detail"], [Finding(**f) for f in data["findings"]])
