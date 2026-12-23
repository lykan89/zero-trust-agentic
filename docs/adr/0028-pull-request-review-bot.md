# ADR 0028: A review bot that comments on pull requests, in three jobs that never share their rights

Status: accepted (2026-12-23)

## Context

CI finds leaked secrets, vulnerable packages and failing tests, but only as a red check with a log. Nothing looks at
syntax and style, and nothing asks whether the code is clear. The owner asked for a bot that comments on these and
leaves every change to them.

A review bot reads text that strangers can write (the repository is public) and, with an AI in it, may obey that text.
In 2026 a hostile pull request text made an AI review action read its own API key and send it out. What decides the
damage is what the job that reads the text can reach.

## Decision

- **Three jobs** (.github/workflows/pr-review.yml). `scan` runs gitleaks, Ruff and ShellCheck and may only read. `ai` holds
  the model's key, gives the model no tools and may not write to GitHub. `post` may comment, never sees the key, and
  checks every finding against the diff again.
- **Trigger `pull_request`, never `pull_request_target`.** A fork gets no key and a read-only token.
- **Added lines only.** Older findings are not this pull request's business: on pull request 13 Ruff's default rules
  found 18 problems in the changed files and 2 on added lines.
- **The model must quote the line.** A quote that is not among the new lines drops the finding; one that is decides
  the line number.
- **Secrets are never repeated.** gitleaks redacts them, the comment names file, line and kind, and lines that look like
  a secret are taken out before code goes to the model. When the secret scan did not run, no code is sent.
- **Comments only.** The bot does not approve, block or change anything. ci.yml still fails on a secret.
- **A check that did not run is reported as such**, never as clean.

## Why

Also considered: linters alone (free, but no view on names, structure or logic), and a hosted review product (nothing to
build, but another company's app gets access to the repository). A single job would be shorter, and would put hostile
text, the key and write access in one place.

## Consequences

- Each push with new code sends up to about 30,000 tokens of code to the model. Files beyond that are named in the
  summary as not reviewed.
- A large change is asked about in parts of up to 30,000 characters, at the same time. Asked about at once, 76,000
  characters (pull request 15) made the model think until it hit its provider's limit of 64,000 tokens, and no answer
  came. The price: a problem that only shows across two parts can be missed. Each part is told which other files change.
- When only some parts get an answer, their comments are posted and the summary names the files not reviewed.
- The changed code goes to the model's provider. This repository is public, so nothing private leaves.

What stays open:

- Text in a change can talk the model out of a finding. The AI review is a second pair of eyes, not a control.
- With `pull_request`, the workflow, the bot and its settings (`.gitleaks.toml`, `ruff.toml`, `guide.md`) come from the
  pull request itself, so someone who may push a branch here can change them, hide a finding or reach the key. Reading
  them from `main` would not close this, because the workflow file could be changed as well. That is why the key should
  be one of its own, with a spending limit, and why a change to these files deserves a look.
- A function that becomes too complex is reported on its `def` line, so only when that line is new.

## Where

review_bot/, ruff.toml, .github/workflows/pr-review.yml. Tests: tests/test_review_bot.py.
