"""What a change holds, read from git: which lines it adds, and the text around them."""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field

_HUNK = re.compile(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass
class Line:
    kind: str           # "+" added, "-" removed, " " unchanged
    number: int | None  # line number in the new version; None for a removed line
    text: str


@dataclass
class FileDiff:
    path: str
    hunks: list[list[Line]] = field(default_factory=list)

    @property
    def added(self) -> dict[int, str]:
        return {line.number: line.text for hunk in self.hunks for line in hunk if line.kind == "+"}


def git(*args: str) -> str:
    result = subprocess.run(["git", "-c", "core.quotePath=false", *args], capture_output=True, check=True)
    return result.stdout.decode("utf-8", errors="replace")


def merge_base(base: str, head: str) -> str:
    return git("merge-base", base, head).strip()


def is_ancestor(commit: str, head: str) -> bool:
    """False also when the commit no longer exists, as after a force push."""
    return subprocess.run(["git", "merge-base", "--is-ancestor", commit, head],
                          capture_output=True, check=False).returncode == 0


def changed(old: str, new: str, context: int = 0) -> dict[str, FileDiff]:
    """The text files that differ between two commits. Deleted and binary files are left out."""
    return _diff(f"--unified={context}", old, new)


def staged() -> dict[str, FileDiff]:
    """The same for what is staged for the next commit."""
    return _diff("--unified=0", "--cached")


def _diff(*what: str) -> dict[str, FileDiff]:
    return parse(git("diff", "--no-color", "--no-ext-diff", "--find-renames", "--diff-filter=d",
                     "--src-prefix=a/", "--dst-prefix=b/", *what))


def _name(written: str) -> str:
    """git ends a name that holds a space with a tab, and puts one with quotes or control characters in C quotes."""
    written = written.removesuffix("\t")
    if written.startswith('"'):
        written = written[1:-1].encode().decode("unicode_escape").encode("latin-1").decode("utf-8", errors="replace")
    return written[2:]


def parse(text: str) -> dict[str, FileDiff]:
    files: dict[str, FileDiff] = {}
    current: FileDiff | None = None
    number, in_hunk = 0, False
    for raw in text.split("\n"):
        if raw.startswith("diff --git "):
            current, in_hunk = None, False
        elif not in_hunk and raw.startswith(("+++ b/", '+++ "b/')):
            path = _name(raw[4:])
            current = files.setdefault(path, FileDiff(path))
        elif current and (match := _HUNK.match(raw)):
            number, in_hunk = int(match[1]), True
            current.hunks.append([])
        elif in_hunk and raw[:1] in ("+", "-", " "):
            removed = raw[0] == "-"
            current.hunks[-1].append(Line(raw[0], None if removed else number, raw[1:].rstrip("\r")))
            number += not removed
    return files
