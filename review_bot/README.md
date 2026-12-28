# The pull request review bot

Has an AI model review each pull request and comments on code that a reviewer would question. You read the comments and
make the changes yourself: the bot never edits code, approves, or blocks a merge. Secrets, syntax and style are checked
earlier, by the pre-commit hook (README, "Before each commit").
Why it is built this way: [ADR 0028](../docs/adr/0028-pull-request-review-bot.md) and
[ADR 0047](../docs/adr/0047-the-review-bot-runs-from-main.md).

## What happens on each push

| Job | Does | Holds |
| --- | --- | --- |
| prepare (`key_place.py`, `prepare.py`) | looks whether only main can read the model's key; collects the changed code; lines that look like a secret are taken out, so they never reach the model | read access |
| ai (`ai.py`) | asks the model to review the new code; findings that don't quote a real new line are dropped | the model's API key |
| post (`post.py`) | checks every finding against the diff, then writes the comments | permission to comment |

All three run the bot as it is on main and read the pull request as text. A change to the bot, its workflow or `guide.md`
counts from the merge on.

You get one summary comment, updated on every push, and one comment per finding on its line. The same finding is not
repeated, also after you resolve it; a new line with the same text gets its own (B-142). A review that could
not run says so in the summary.

## Set up the model

Until this is done the summary says "did not run" and what is missing.

1. Make an API key for this alone, with a small spending limit at the provider.
2. In the repository, **Settings**, **Environments**, **New environment**, name `pr-review`. Under **Deployment branches and
   tags** choose **Selected branches and tags** and add the branch `main`, nothing else. Then no other branch can read the key.
3. In that environment, **Add environment secret**: `REVIEW_MODEL_API_KEY`, the new key.
4. **Settings**, **Secrets and variables**, **Actions**, tab **Variables**:

| Name | Value |
| --- | --- |
| `REVIEW_MODEL_BASE_URL` | any OpenAI-compatible API, for example `https://api.deepseek.com`|
| `REVIEW_MODEL` | for example `deepseek-flash` |
| `REVIEW_MODEL_EXTRA_BODY` | optional JSON with provider-specific fields, for example `{"reasoning_effort": "low"}` for faster and less thorough reviews |

**If the key was set up before 2026-12-26**, it is a secret of the repository, and every branch could read it. Delete
`REVIEW_MODEL_API_KEY` on the same page, tab **Secrets**, and delete the old key at the provider. The bot reviews nothing
until that secret is gone.

To approve each review yourself as well, switch on **Required reviewers** in the environment.

A pull request from a fork is not reviewed: it would spend the key's money.

## Change what it reports

Edit `guide.md`: it tells the AI what to look for and is sent with every review.

Tests: `pytest --noconftest tests/test_review_bot.py` (no Docker needed; some tests need gitleaks, Ruff or
ShellCheck on the PATH and skip without).
