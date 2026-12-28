"""Which lines the next commit adds, read from git."""
from __future__ import annotations

import re
import subprocess

_HUNK = re.compile(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def staged() -> dict[str, dict[int, str]]:
    """The added lines of every staged text file, by their number in the new version. Deleted files are left out."""
    result = subprocess.run(["git", "-c", "core.quotePath=false", "diff", "--cached", "--unified=0", "--no-color",
                             "--no-ext-diff", "--find-renames", "--diff-filter=d", "--src-prefix=a/",
                             "--dst-prefix=b/"], capture_output=True, check=True)
    return parse(result.stdout.decode("utf-8", errors="replace"))


def _name(written: str) -> str:
    """git ends a name that holds a space with a tab, and puts one with quotes or control characters in C quotes."""
    written = written.removesuffix("\t")
    if written.startswith('"'):
        written = written[1:-1].encode().decode("unicode_escape").encode("latin-1").decode("utf-8", errors="replace")
    return written[2:]


def parse(text: str) -> dict[str, dict[int, str]]:
    files: dict[str, dict[int, str]] = {}
    current: dict[int, str] | None = None
    number, in_hunk = 0, False
    for raw in text.split("\n"):
        if raw.startswith("diff --git "):
            current, in_hunk = None, False
        elif not in_hunk and raw.startswith(("+++ b/", '+++ "b/')):
            current = files.setdefault(_name(raw[4:]), {})
        elif current is not None and (match := _HUNK.match(raw)):
            number, in_hunk = int(match[1]), True
        elif in_hunk and raw[:1] == "+":
            current[number] = raw[1:].rstrip("\r")
            number += 1
    return files
