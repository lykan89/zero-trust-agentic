# The pull request review bot

Comments on a pull request when it finds a leaked secret, a syntax or style problem, or code that a reviewer would
question. You read the comments and make the changes yourself: the bot never edits code, approves, or blocks a merge.
Why it is built this way: [ADR 0028](../docs/adr/0028-pull-request-review-bot.md).

## What happens on each push

| Job | Does | Holds |
| --- | --- | --- |
| scan (`scan.py`) | gitleaks, Ruff and ShellCheck on the lines the pull request adds; prepares the code for the AI, with secrets taken out | read access |
| ai (`ai.py`) | asks a model to review the new code; findings that don't quote a real new line are dropped | the model's API key |
| post (`post.py`) | checks every finding against the diff, then writes the comments | permission to comment |

You get one summary comment, updated on every push, and one comment per finding on its line. The same finding is not
repeated, also after you resolve it. A check that could not run says so in the summary.

## Switch the AI part on

Until this is done the summary says "no model is set up"; the other checks work without it. In the repository, open
Settings > Secrets and variables > Actions.

| Tab | Name | Value |
| --- | --- | --- |
| Secrets | `REVIEW_MODEL_API_KEY` | an API key made for this alone, with a small spending limit |
| Variables | `REVIEW_MODEL_BASE_URL` | any OpenAI-compatible API, for example `https://api.deepseek.com`|
| Variables | `REVIEW_MODEL` | for example `deepseek-flash` |
| Variables | `REVIEW_MODEL_EXTRA_BODY` | optional JSON with provider-specific fields, for example `{"reasoning_effort": "low"}` for faster and less thorough reviews |

A pull request from a fork gets no key and may not be commented on: its result is on the run's summary page.

## Change what it reports

- Style rules: `ruff.toml`. Run them yourself with `ruff check`.
- What the AI looks for: `guide.md`.
- One reviewed false alarm: `# noqa: <rule>` for Ruff, `# shellcheck disable=<rule>` for ShellCheck, `.gitleaks.toml` for a
  value that is not a secret.

Tests: `pytest --noconftest tests/test_review_bot.py` (no Docker needed; the scans need the three tools on the PATH).
