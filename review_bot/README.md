# The pull request review bot

Has an AI model review each pull request and comments on code that a reviewer would question. You read the comments and
make the changes yourself: the bot never edits code, approves, or blocks a merge. Secrets, syntax and style are checked
earlier, by the pre-commit hook (README, "Before each commit").
Why it is built this way: [ADR 0028](../docs/adr/0028-pull-request-review-bot.md).

## What happens on each push

| Job | Does | Holds |
| --- | --- | --- |
| prepare (`prepare.py`) | collects the changed code; lines that look like a secret are taken out, so they never reach the model | read access |
| ai (`ai.py`) | asks the model to review the new code; findings that don't quote a real new line are dropped | the model's API key |
| post (`post.py`) | checks every finding against the diff, then writes the comments | permission to comment |

You get one summary comment, updated on every push, and one comment per finding on its line. The same finding is not
repeated, also after you resolve it; a new line with the same text gets its own (B-142). A review that could
not run says so in the summary.

## Set up the model

Until this is done the summary says "no model is set up". In the repository, open Settings > Secrets and variables > Actions.

| Tab | Name | Value |
| --- | --- | --- |
| Secrets | `REVIEW_MODEL_API_KEY` | an API key made for this alone, with a small spending limit |
| Variables | `REVIEW_MODEL_BASE_URL` | any OpenAI-compatible API, for example `https://api.deepseek.com`|
| Variables | `REVIEW_MODEL` | for example `deepseek-flash` |
| Variables | `REVIEW_MODEL_EXTRA_BODY` | optional JSON with provider-specific fields, for example `{"reasoning_effort": "low"}` for faster and less thorough reviews |

A pull request from a fork gets no key and may not be commented on: its result is on the run's summary page.

## Change what it reports

Edit `guide.md`: it tells the AI what to look for and is sent with every review.

Tests: `pytest --noconftest tests/test_review_bot.py` (no Docker needed; some tests need gitleaks, Ruff or
ShellCheck on the PATH and skip without).
