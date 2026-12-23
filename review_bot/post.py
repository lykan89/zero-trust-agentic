"""Job 3: write the comments. The only job that may write to the pull request; it never sees the model's key.

    python -m review_bot.post --base <sha> --head <sha> --results <dir>

Findings arrive from the other jobs as data. Every one is checked against the diff again here, and text from a model or
from the change is made harmless before it is posted."""
from __future__ import annotations

import argparse
import os
import re
import urllib.error
from collections import Counter
from pathlib import Path

from review_bot import diff
from review_bot.findings import SEVERITIES, Check, Finding, load
from review_bot.github import SUMMARY, GitHub, ai_seen_mark, finding_mark

MAX_COMMENTS = 20
MAX_LISTED = 20   # in the summary; GitHub refuses a comment over 65,536 characters
LABELS = {"secrets": "Secret", "python": "Python", "shell": "Shell", "ai": "AI review"}
SOURCES = {"Secrets": "secrets", "Python": "python", "Shell scripts": "shell", "AI review": "ai"}


def plain(text: str, limit: int = 600) -> str:
    """Text that shows as it is written: no HTML, links, images, mentions or issue references."""
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[:limit].rstrip() + "..."
    text = re.sub(r"([\\`*_{}\[\]()<>#!|~&])", r"\\\1", text)
    return re.sub(r"@|#|://|www\.|GH-", lambda m: m[0][0] + "\u200b" + m[0][1:], text)  # a zero-width space


def comment(finding: Finding, fingerprint: str) -> str:
    parts = [f"**{LABELS[finding.source]}, {finding.severity}** ({plain(finding.rule, 60)})", plain(finding.problem)]
    if finding.suggestion:
        parts.append(f"Suggestion: {plain(finding.suggestion)}")
    return "\n\n".join([*parts, finding_mark(fingerprint)])


def where(finding: Finding) -> str:
    place = f"{plain(finding.path, 200)} line {finding.line}"
    return f"{place}, commit {finding.commit[:7]}" if finding.commit else place


def summary(checks: list[Check], findings: list[Finding], unplaced: list[Finding], new: int, head: str,
            seen: str) -> str:
    rows = []
    for check in checks:
        count = sum(f.source == SOURCES[check.name] for f in findings)
        found = f"{count} found" if count else "nothing found"
        result = {"ran": found, "partly": f"**not complete**, {found}"}.get(check.status, "**did not run**")
        rows.append(f"| {check.name} | {result} | {plain(check.detail, 300)} |")
    parts = [SUMMARY, "## Automated review", f"Commit {head[:7]}. New comments: {new}.",
             "\n".join(["| Check | Result | Note |", "| --- | --- | --- |", *rows])]
    if unplaced:
        listed = [f"- **{LABELS[f.source]}, {f.severity}** {where(f)}: "
                  f"{plain(f.problem, 300)} {plain(f.suggestion, 300)}".rstrip()
                  for f in unplaced[:MAX_LISTED]]
        if len(unplaced) > MAX_LISTED:
            listed.append(f"- and {len(unplaced) - MAX_LISTED} more")
        parts.append("Without a comment on a line:\n\n" + "\n".join(listed))
    parts.append("Only lines this pull request adds are checked, and the AI review covers only code that is new since "
                 "its last run. AI comments can be wrong. Nothing here changes code or blocks the merge.")
    if seen:
        parts.append(ai_seen_mark(seen))
    return "\n\n".join(parts)


def publish(github: GitHub, checks: list[Check], findings: list[Finding], files: dict[str, diff.FileDiff],
            head: str, ai_complete: bool) -> str:
    """Posts what is new and returns the summary."""
    # Secrets first: a change that makes the AI invent findings must not push them past the limits below.
    findings = sorted(findings, key=lambda f: (f.source != "secrets", SEVERITIES.index(f.severity), f.path, f.line))
    done, seen = github.commented(), Counter()
    comments, placed, unplaced = [], [], []
    for finding in findings:
        text = files[finding.path].added.get(finding.line) if finding.path in files and not finding.commit else None
        if text is None:
            if finding.source != "ai":  # an AI finding that points nowhere is a mistake
                unplaced.append(finding)
            continue
        same = finding.fingerprint(text)
        fingerprint = finding.fingerprint(text, seen[same])
        seen[same] += 1
        if fingerprint in done:
            continue
        if len(comments) == MAX_COMMENTS:
            unplaced.append(finding)
            continue
        placed.append(finding)
        comments.append({"path": finding.path, "line": finding.line, "side": "RIGHT",
                         "body": comment(finding, fingerprint)})
    if comments:
        try:
            github.review(head, f"{len(comments)} new, see the comments on the lines.", comments)
        except urllib.error.HTTPError as error:
            if error.code != 422:
                raise
            unplaced, comments = placed + unplaced, []  # GitHub refused a position: say it in the summary instead
    body = summary(checks, findings, unplaced, len(comments), head, head if ai_complete else github.ai_seen())
    github.write_summary(body)
    return body


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--results", type=Path, required=True)
    args = parser.parse_args()

    checks, findings, extra = [], [], {}
    for name, labels in (("scan.json", ("Secrets", "Python", "Shell scripts")), ("ai.json", ("AI review",))):
        try:
            more_checks, more_findings, extra = load(args.results / name)
            checks, findings = checks + more_checks, findings + more_findings
        except (OSError, ValueError, KeyError, TypeError):
            extra = {}
            checks += [Check(label, "failed", "the job stopped before it had a result") for label in labels]
    files = diff.changed(diff.merge_base(args.base, args.head), args.head)
    github = GitHub(os.environ["GITHUB_API_URL"], os.environ["GITHUB_REPOSITORY"], int(os.environ["PR_NUMBER"]),
                    os.environ["GITHUB_TOKEN"])
    try:
        body = publish(github, checks, findings, files, args.head, bool(extra.get("complete")))
    except urllib.error.HTTPError as error:
        if error.code != 403:
            raise
        # A fork or Dependabot gets a read-only token: the result goes on the run's own page instead.
        body = summary(checks, findings, findings, 0, args.head, "")
        print("::notice title=Review bot::This pull request may not be commented on; see this run's summary page.")
    if page := os.environ.get("GITHUB_STEP_SUMMARY"):
        Path(page).write_text(body, encoding="utf-8")


if __name__ == "__main__":
    main()
