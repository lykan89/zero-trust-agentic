"""Job 1: collect the code the AI may read. Holds no secret and may only read the repository.

    python -m review_bot.prepare --base <sha> --head <sha> --out <file>

Runs on a checkout of main and only reads the change, as text (docs/adr/0047). Writes the changed code, with every line
that looks like a secret taken out. If that can't be done the job fails, and no code goes to the model."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from review_bot import diff
from review_bot.github import GitHub

GITLEAKS_RULES = Path(__file__).resolve().parents[1] / ".gitleaks.toml"
SUFFIXES = {".py", ".sh", ".tf", ".rego", ".sql", ".yml", ".yaml", ".tpl", ".toml", ".html", ".css", ".js"}
NAMES = {"Dockerfile"}
CONTEXT = 20          # unchanged lines shown around each change
MAX_CHARS = 120_000   # about 30,000 tokens


def code_files(files: dict[str, diff.FileDiff]) -> list[str]:
    return [path for path in files if Path(path).suffix in SUFFIXES or Path(path).name in NAMES]


def changed_code(base: str, head: str, last_seen: str) -> dict:
    """The changed code, one block per file. "+" marks a line to review, "=" one added earlier and reviewed then."""
    files = diff.changed(base, head, context=CONTEXT)
    since = diff.changed(last_seen, head) if last_seen and diff.is_ancestor(last_seen, head) else None
    blocks, left_out, size = {}, [], 0
    for path in code_files(files):
        fresh = files[path].added if since is None else {
            n: t for n, t in files[path].added.items() if path in since and n in since[path].added}
        if not any(text.strip() for text in fresh.values()):
            continue
        rows = []
        for hunk in files[path].hunks:
            rows.append("...")
            for line in hunk:
                kind = "=" if line.kind == "+" and line.number not in fresh else line.kind
                rows.append(f"{line.number or '':>5} {kind} {line.text}")
        length = sum(len(row) + 1 for row in rows)
        if size + length > MAX_CHARS:
            left_out.append(path)
        else:
            size += length
            blocks[path] = without_secrets(rows)
    return {"files": blocks, "left_out": left_out}


def without_secrets(rows: list[str]) -> str:
    """Removed and unchanged lines are sent too, so the finished text is scanned, not just the added lines."""
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "block.txt").write_text("\n".join(rows), encoding="utf-8")
        for first, last in secret_lines(folder):
            for i in range(first - 1, min(last, len(rows))):
                rows[i] = f"{rows[i][:7]} [line taken out: it looks like a secret]"
    return "\n".join(rows)


def secret_lines(folder: str) -> list[tuple[int, int]]:
    """First and last line of everything in the folder's one file that gitleaks takes for a secret."""
    with tempfile.TemporaryDirectory() as out:
        report = Path(out) / "report.json"
        subprocess.run(["gitleaks", "dir", folder, "--config", str(GITLEAKS_RULES), "--redact", "--no-banner",
                        "--log-level", "error", "--exit-code", "0", "--report-format", "json",
                        "--report-path", str(report)], timeout=300, check=True)
        return [(hit["StartLine"], hit["EndLine"]) for hit in json.loads(report.read_text(encoding="utf-8")) or []]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    try:
        last_seen = GitHub(os.environ["GITHUB_API_URL"], os.environ["GITHUB_REPOSITORY"],
                           int(os.environ["PR_NUMBER"]), os.environ["GITHUB_TOKEN"]).ai_seen()
    except (OSError, KeyError, ValueError):
        last_seen = ""  # then the whole change is reviewed again; comments already made are not repeated
    code = changed_code(diff.merge_base(args.base, args.head), args.head, last_seen)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(code), encoding="utf-8")


if __name__ == "__main__":
    main()
