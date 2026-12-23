"""Job 1: the fixed-rule tools. Holds no secret and may only read the repository.

    python -m review_bot.scan --base <sha> --head <sha> --out <dir>

Runs on a checkout of the pull request's head. Writes scan.json (findings, how each check went) and, when the secret
scan ran, ai_input.json: the changed code for job 2, with every line that looks like a secret taken out."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

from review_bot import diff
from review_bot.findings import Check, Finding, save
from review_bot.github import GitHub

REPO = Path(__file__).resolve().parents[1]
ROTATE = ("This repository is public, so treat the value as known to others: replace it where it was issued, then take "
          "it out of the code. Deleting the line alone does not help, because the git history keeps it.")

AI_SUFFIXES = {".py", ".sh", ".tf", ".rego", ".sql", ".yml", ".yaml", ".tpl", ".toml", ".html", ".css", ".js"}
AI_NAMES = {"Dockerfile"}
AI_CONTEXT = 20          # unchanged lines shown around each change
AI_MAX_CHARS = 120_000   # about 30,000 tokens


class ToolFailed(Exception):
    pass


def run(command: list[str], ok: tuple[int, ...] = (0,)) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", timeout=300, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ToolFailed(f"{command[0]}: {type(error).__name__}") from error
    if result.returncode not in ok:
        raise ToolFailed(f"{command[0]} stopped with exit code {result.returncode}")
    return result.stdout


# ------------------------------------------------------------------ secrets (gitleaks)

def gitleaks(*args: str) -> list[dict]:
    """Findings without their values: --redact keeps the secret itself out of the report."""
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "report.json"
        run(["gitleaks", *args, "--config", str(REPO / ".gitleaks.toml"), "--redact", "--no-banner", "--log-level",
             "error", "--exit-code", "0", "--report-format", "json", "--report-path", str(report)])
        return json.loads(report.read_text(encoding="utf-8")) or []


def origin(head: str, path: str, line: int) -> tuple[str, str, int]:
    """The commit, file and line where this line of the new version was first written."""
    out = diff.git("blame", "--porcelain", "-L", f"{line},{line}", head, "--", path).split("\n")
    commit, original_line = out[0].split()[:2]
    name = next(row[len("filename "):] for row in out if row.startswith("filename "))
    return commit, name, int(original_line)


def secrets(base: str, head: str, files: dict[str, diff.FileDiff]) -> list[Finding]:
    found, seen = [], set()
    for hit in gitleaks("dir", "."):
        path, line = hit["File"], hit["StartLine"]
        if line in files.get(path, diff.FileDiff(path)).added:
            seen.add((*origin(head, path, line), hit["RuleID"]))
            found.append(Finding("secrets", hit["RuleID"], "high", path, line,
                                 f"This looks like a secret ({hit['RuleID']}).", ROTATE))
    for hit in gitleaks("git", ".", f"--log-opts={base}..{head}"):
        if (hit["Commit"], hit["File"], hit["StartLine"], hit["RuleID"]) not in seen:
            found.append(Finding("secrets", hit["RuleID"], "high", hit["File"], hit["StartLine"],
                                 f"An earlier commit of this branch holds what looks like a secret ({hit['RuleID']}).",
                                 ROTATE, commit=hit["Commit"]))
    return found


# ------------------------------------------------------------------ syntax and style

def python(files: dict[str, diff.FileDiff]) -> list[Finding]:
    """Ruff with the rules in ruff.toml. A syntax error counts anywhere in a changed file, the rest on added lines."""
    paths = [path for path in files if path.endswith(".py")]
    if not paths:
        return []
    found = []
    report = run(["ruff", "check", "--no-cache", "--config", str(REPO / "ruff.toml"), "--output-format", "json", "--",
                  *paths], ok=(0, 1))
    for hit in json.loads(report):
        path = Path(hit["filename"]).resolve().relative_to(Path.cwd().resolve()).as_posix()
        line, rule = hit["location"]["row"], hit["code"]
        syntax = rule in (None, "invalid-syntax")
        if syntax or line in files[path].added:
            fix = (hit.get("fix") or {}).get("message") or ""
            found.append(Finding("python", "syntax-error" if syntax else rule, "high" if syntax else "medium", path,
                                 line, hit["message"], fix))
    return found


def shell(files: dict[str, diff.FileDiff]) -> list[Finding]:
    paths = [path for path in files if path.endswith(".sh")]
    if not paths:
        return []
    report = json.loads(run(["shellcheck", "--format", "json1", "--severity", "warning", "--", *paths], ok=(0, 1)))
    return [Finding("shell", f"SC{hit['code']}", "high" if hit["level"] == "error" else "medium", hit["file"],
                    hit["line"], hit["message"])
            for hit in report["comments"] if hit["line"] in files[hit["file"]].added]


# ------------------------------------------------------------------ what the AI may read

def ai_files(files: dict[str, diff.FileDiff]) -> list[str]:
    return [path for path in files if Path(path).suffix in AI_SUFFIXES or Path(path).name in AI_NAMES]


def ai_input(base: str, head: str, last_seen: str) -> dict:
    """The changed code, one block per file. "+" marks a line to review, "=" one added earlier and reviewed then."""
    files = diff.changed(base, head, context=AI_CONTEXT)
    since = diff.changed(last_seen, head) if last_seen and diff.is_ancestor(last_seen, head) else None
    blocks, left_out, size = {}, [], 0
    for path in ai_files(files):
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
        if size + length > AI_MAX_CHARS:
            left_out.append(path)
        else:
            size += length
            blocks[path] = without_secrets(rows)
    return {"files": blocks, "left_out": left_out}


def without_secrets(rows: list[str]) -> str:
    """Removed and unchanged lines are sent too, so the finished text is scanned, not just the added lines."""
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "block.txt").write_text("\n".join(rows), encoding="utf-8")
        for hit in gitleaks("dir", folder):
            for i in range(hit["StartLine"] - 1, min(hit["EndLine"], len(rows))):
                rows[i] = f"{rows[i][:7]} [line taken out: it looks like a secret]"
    return "\n".join(rows)


# ------------------------------------------------------------------ the job

def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    base = diff.merge_base(args.base, args.head)
    files = diff.changed(base, args.head)
    checks, findings = [], []
    for name, check in (("Secrets", lambda: secrets(base, args.head, files)),
                        ("Python", lambda: python(files)),
                        ("Shell scripts", lambda: shell(files))):
        try:
            findings += check()
            checks.append(Check(name, "ran"))
        except (ToolFailed, ValueError, KeyError, subprocess.CalledProcessError) as error:
            reason = str(error) if isinstance(error, ToolFailed) else type(error).__name__
            checks.append(Check(name, "failed", reason))
            print(f"::warning title=Review bot::{name} did not run: {reason}")
    save(args.out / "scan.json", checks, findings)

    if checks[0].status != "ran":
        return  # without a secret scan, no code leaves for the model
    try:
        last_seen = GitHub(os.environ["GITHUB_API_URL"], os.environ["GITHUB_REPOSITORY"],
                           int(os.environ["PR_NUMBER"]), os.environ["GITHUB_TOKEN"]).ai_seen()
    except (OSError, KeyError, ValueError):
        last_seen = ""  # then the whole change is reviewed again; comments already made are not repeated
    (args.out / "ai_input.json").write_text(json.dumps(ai_input(base, args.head, last_seen)), encoding="utf-8")


if __name__ == "__main__":
    main()
