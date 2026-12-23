"""Pre-commit hook: Ruff and ShellCheck on the lines this commit adds (.pre-commit-config.yaml).

    python -m hooks.lint <staged files>

Problems on older lines are left alone, so that a small change to an old file stays small. Only a syntax error counts
anywhere in a changed Python file."""
from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

from review_bot import diff


def run(*command: str) -> list | dict:
    """The tool's JSON report. Exit code 1 means it found something; anything above, that it did not run."""
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", check=False)
    if result.returncode > 1:
        raise SystemExit(f"{command[0]} could not check the files:\n{result.stderr}")
    return json.loads(result.stdout)


def python(paths: list[str], added: dict[str, dict[int, str]]) -> Iterator[str]:
    for hit in run("ruff", "check", "--no-cache", "--output-format", "json", "--", *paths):
        path = Path(hit["filename"]).resolve().relative_to(Path.cwd().resolve()).as_posix()
        line, rule = hit["location"]["row"], hit["code"]
        if rule in (None, "invalid-syntax") or line in added.get(path, {}):
            yield f"{path}:{line}: {rule or 'invalid-syntax'} {hit['message']}"


def shell(paths: list[str], added: dict[str, dict[int, str]]) -> Iterator[str]:
    for hit in run("shellcheck", "--format", "json1", "--severity", "warning", "--", *paths)["comments"]:
        if hit["line"] in added.get(hit["file"], {}):
            yield f"{hit['file']}:{hit['line']}: SC{hit['code']} {hit['message']}"


def main(paths: list[str]) -> int:
    added = {path: file.added for path, file in diff.staged().items()}
    found = []
    for check, ending in ((python, ".py"), (shell, ".sh")):
        if chosen := [path for path in paths if path.endswith(ending)]:
            found += check(chosen, added)
    print("\n".join(found))
    return 1 if found else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")   # a Windows console's own encoding can't print every message
    sys.exit(main(sys.argv[1:]))
