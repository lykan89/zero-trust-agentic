"""Job 3: write the comments. The only job that may write to the pull request; it never sees the model's key.

    python -m review_bot.post --base <sha> --head <sha> --review <file from job 2>

Findings arrive from job 2 as data. Every one is checked against the diff again here, and text from a model or
from the change is made harmless before it is posted."""
from __future__ import annotations

import argparse
import os
import re
import urllib.error
from collections import Counter
from pathlib import Path

from review_bot import diff
from review_bot.findings import SEVERITIES, Finding, Review, load
from review_bot.github import SUMMARY, GitHub, ai_seen_mark, finding_mark

MAX_COMMENTS = 20
MAX_LISTED = 20   # in the summary; GitHub refuses a comment over 65,536 characters


def plain(text: str, limit: int = 600) -> str:
    """Text that shows as it is written: no HTML, links, images, mentions or issue references."""
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[:limit].rstrip() + "..."
    text = re.sub(r"([\\`*_{}\[\]()<>#!|~&])", r"\\\1", text)
    return re.sub(r"@|#|://|www\.|GH-", lambda m: m[0][0] + "\u200b" + m[0][1:], text)  # a zero-width space


def comment(finding: Finding, fingerprint: str) -> str:
    parts = [f"**AI review, {finding.severity}** ({plain(finding.category, 40)})", plain(finding.problem)]
    if finding.suggestion:
        parts.append(f"Suggestion: {plain(finding.suggestion)}")
    return "\n\n".join([*parts, finding_mark(fingerprint)])


def summary(review: Review, unplaced: list[Finding], new: int, head: str, seen: str) -> str:
    found = f"{len(review.findings)} found, {new} new" if review.findings else "nothing found"
    result = {"ran": found, "partly": f"**not complete**, {found}"}.get(review.status, "**did not run**")
    parts = [SUMMARY, "## AI review", f"Commit {head[:7]}: {result}"]
    if review.detail:
        parts.append(f"Note: {plain(review.detail)}")
    if unplaced:
        listed = [f"- **{f.severity}** {plain(f.path, 200)} line {f.line}: "
                  f"{plain(f.problem, 300)} {plain(f.suggestion, 300)}".rstrip()
                  for f in unplaced[:MAX_LISTED]]
        if len(unplaced) > MAX_LISTED:
            listed.append(f"- and {len(unplaced) - MAX_LISTED} more")
        parts.append("Without a comment on a line:\n\n" + "\n".join(listed))
    parts.append("Covers the code that is new since the last review. The AI can be wrong. Nothing here changes code or "
                 "blocks the merge.")
    if seen:
        parts.append(ai_seen_mark(seen))
    return "\n\n".join(parts)


def publish(github: GitHub, review: Review, files: dict[str, diff.FileDiff], head: str) -> str:
    """Posts what is new and returns the summary."""
    done, seen = github.commented(), Counter()
    comments, placed, unplaced = [], [], []
    for finding in sorted(review.findings, key=lambda f: (SEVERITIES.index(f.severity), f.path, f.line)):
        text = files[finding.path].added.get(finding.line) if finding.path in files else None
        if text is None:
            continue  # it points at no new line: a mistake
        place = (finding.path, finding.line)
        fingerprint = finding.fingerprint(text, seen[place])
        seen[place] += 1
        if done.get(fingerprint, set()) & {finding.line, None}:   # another line with the same text gets its own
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
    # A file that was not reviewed must come back on the next push, so only a complete review counts as seen.
    covered = head if review.status == "ran" else github.ai_seen()
    body = summary(review, unplaced, len(comments), head, covered)
    github.write_summary(body)
    return body


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--review", type=Path, required=True)
    args = parser.parse_args()

    try:
        review = load(args.review)
    except (OSError, ValueError, KeyError, TypeError):
        review = Review("failed", "a job before this one stopped, see the run's log")
    files = diff.changed(diff.merge_base(args.base, args.head), args.head)
    github = GitHub(os.environ["GITHUB_API_URL"], os.environ["GITHUB_REPOSITORY"], int(os.environ["PR_NUMBER"]),
                    os.environ["GITHUB_TOKEN"])
    try:
        body = publish(github, review, files, args.head)
    except urllib.error.HTTPError as error:
        if error.code != 403:
            raise
        # A fork or Dependabot gets a read-only token: the result goes on the run's own page instead.
        body = summary(review, review.findings, 0, args.head, "")
        print("::notice title=Review bot::This pull request may not be commented on; see this run's summary page.")
    if page := os.environ.get("GITHUB_STEP_SUMMARY"):
        Path(page).write_text(body, encoding="utf-8")


if __name__ == "__main__":
    main()
