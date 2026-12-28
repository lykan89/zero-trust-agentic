# ADR 0028: Fixed-rule checks before the commit, an AI review on the pull request

Status: accepted (2026-12-23). First the bot ran the fixed-rule tools too; later that day they moved to a pre-commit hook.
Since 2026-12-28 the review bot runs from a repository of its own ([ADR 0047](0047-the-review-bot-has-its-own-repository.md)).

## Context

CI finds leaked secrets, vulnerable packages and failing tests, but only as a red check with a log. Nothing looks at
syntax and style, and nothing asks whether the code is clear. The owner asked for both, and to make every change
themselves. The first version did it all on the pull request. By then a secret is already public, and a style problem
costs another push.

A review bot reads text that strangers can write (the repository is public) and, with an AI in it, may obey that text.
In 2026 a hostile pull request text made an AI review action read its own API key and send it out. What decides the
damage is what the job that reads the text can reach.

## Decision

- **Secrets, syntax and style before the commit** (.pre-commit-config.yaml). gitleaks reads what is staged; Ruff and
  ShellCheck report only the lines the commit adds (hooks/lint.py). A finding stops the commit. Nothing is changed for you.
- **The AI review on the pull request, in three jobs that never share their rights** (.github/workflows/pr-review.yml).
  `prepare` collects the changed code and may only read. `ai` holds the model's key, gives the model no tools and may
  not write to GitHub. `post` may comment, never sees the key, and checks every finding against the diff again.
- **Trigger `pull_request`, never `pull_request_target`.** A fork gets no key and a read-only token.
- **Added lines only,** in the hook and in the review. The older code has 268 findings under our Ruff rules; a small
  change to an old file must not mean cleaning it up.
- **The model must quote the line.** A quote that is not among the new lines drops the finding; one that is decides
  the line number.
- **No secret goes to the model.** Lines that look like one are taken out first. When that fails, no code is sent.
- **Comments only.** The bot does not approve, block or change anything. ci.yml still fails on a secret.
- **A review that did not run is reported as such**, never as clean.

## Why

Also considered: linters alone (free, but no view on names, structure or logic), and a hosted review product (nothing to
build, but another company's app gets access to the repository). A hook that checks whole files is simpler, but would
stop almost every commit to an old file. A single job would be shorter, and would put hostile text, the key and write
access in one place.

## Consequences

- The hook works only where it is installed, and `git commit --no-verify` skips it. For secrets CI is the second line,
  over the whole history. For syntax and style there is none.
- The first setup downloads the tools and builds gitleaks, which takes minutes. Later commits take seconds.
- Each push with new code sends up to about 30,000 tokens of code to the model. Files beyond that are named in the
  summary as not reviewed.
- A large change is asked about in parts of up to 30,000 characters, at the same time. Asked about at once, 76,000
  characters (pull request 15) made the model think until it hit its provider's limit of 64,000 tokens, and no answer
  came. The price: a problem that only shows across two parts can be missed. Each part is told which other files change.
- When only some parts get an answer, their comments are posted and the summary names the files not reviewed.
- The changed code goes to the model's provider. This repository is public, so nothing private leaves.

What stays open:

- Text in a change can talk the model out of a finding. The AI review is a second pair of eyes, not a control.
- Closed by ADR 0047: with `pull_request`, the workflow, the bot and its settings (`.gitleaks.toml`, `guide.md`) come from the
  pull request itself, so someone who may push a branch here can change them, hide a finding or reach the key. Reading
  them from `main` would not close this, because the workflow file could be changed as well. That is why the key should
  be one of its own, with a spending limit, and why a change to these files deserves a look.
- Ruff reports a function that becomes too complex on its `def` line, so the hook sees it only when that line is new.

## Where

.pre-commit-config.yaml, hooks/, ruff.toml. Tests: tests/test_hooks.py. The review bot: lykan89/vanguard.
