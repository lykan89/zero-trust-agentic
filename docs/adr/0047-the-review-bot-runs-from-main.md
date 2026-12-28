# ADR 0047: The review bot runs from main, and only main can read its key

Status: accepted (2026-12-26). In force once the key has moved (review_bot/README.md, "Set up the model"). Replaces the
trigger that ADR 0028 chose; the rest of that decision stays.

## Context

The bot's workflow started on `pull_request`. GitHub then takes the workflow, the bot and its rules from the pull request
itself. ADR 0028 accepted that, because only people who may push to this repository get the key. The outside audit named
it again (finding 4). Two things follow from it:

- The model's key was a secret of the repository. A branch with a changed workflow, or a changed `review_bot/ai.py`, could
  send it anywhere, before anybody looked (B-208).
- A change could switch off its own review: with a line in `.gitattributes` that makes git show no text, another
  `guide.md`, or another rule file for the search for secrets (B-209).

Running the bot's code from main does not close this alone. The same pull request can change the workflow.

## Decision

- **The key lies in the environment `pr-review`, which only the branch main may use.** GitHub hands out an environment's
  secret by the branch a workflow runs on. For `pull_request` that is `refs/pull/<number>/merge` since December 2025, so a
  workflow that a branch brings along gets nothing, whatever is written in it.
- **The workflow starts on `pull_request_target`,** which takes it from main and counts as main.
- **No job runs anything from the pull request.** Each one checks out main and reads the change with `git diff`, as text. A
  test runs the whole workflow for a pull request that rewrites the bot.
- **A fork starts nothing.** This trigger would give it the key's budget, and GitHub asks nobody before such a run.
- **The bot looks where its key lies before it uses it.** If the repository still has it as a secret, or the environment
  allows more than main, there is no review, and the summary names the setting. GitHub makes an environment that a workflow
  names and nobody has set up, and lets every branch use it, so a forgotten step would otherwise go unnoticed.

## Why

- **An approval for each run** was the audit's idea and ours at first. It asks for a click on every push, and the click
  only helps if you read the workflow and the bot's code before each one. A rule that main alone gets the key needs no
  attention. Who wants both adds "Required reviewers" to the environment; the workflow works with it.
- **Two workflows** (`pull_request` collects, `workflow_run` reviews) give the same safety with a file from an untrusted run
  between them. Reading the change with git needs no such file.
- `pull_request_target` has a bad name because workflows check out the pull request and run it with their secrets.
  `actions/checkout` refuses that for forks since version 7, and a test here refuses it for all.

## Consequences

- A change to the bot, its workflow or `guide.md` counts from the merge on. The pull request that makes it is reviewed by
  the old bot. The one that brings this decision isn't reviewed at all: neither side has a workflow that starts.
- Whoever may merge into main can still get at the key: first merge a changed workflow, then let it run. That needs a
  pull request with green checks and stays in main's history. In a repository with one person nobody else has to agree.
- Text in a change can still talk the model out of a finding (ADR 0028).
- Pull requests from Dependabot get a review now. They had no key before.
- As long as the repository still has the old secret, GitHub also gives it to the machine of the first job. That job only
  asks whether it is empty, and runs code from main only.

## Where

.github/workflows/pr-review.yml, review_bot/key_place.py. Tests: tests/test_review_bot.py, "who holds what" and "where the
key lies". Not tried on GitHub yet. Sources: GitHub's changelog of 2025-11-07 (which branch counts) and 2026-06-18
(checkout), and its documentation on environments without deployments.
