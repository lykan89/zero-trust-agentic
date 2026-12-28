# ADR 0047: The review bot has a repository of its own

Status: accepted (2026-12-28). Replaces where and how the bot of ADR 0028 runs. The checks before a commit stay here.

## Context

The bot's workflow started on `pull_request`. GitHub then takes the workflow, the bot and its rules from the pull request
itself, and the model's key was a secret of this repository. Whoever could push a branch could send the key away (finding
4 of the outside audit, B-208) or switch off the review of their own change (B-209).

The first answer, of 2026-12-26, was to run everything from main with `pull_request_target`. Since 2026-12-02 GitHub blocks
that trigger in public repositories unless a policy allows it (B-269). It was never merged.

## Decision

- **The bot, its rules and its keys live in [lykan89/vanguard](https://github.com/lykan89/vanguard).** This repository
  holds no workflow, no code and no key of it, so a change here can reach none of them.
- **A GitHub App connects the two.** It may read and write pull requests, nothing else. GitHub tells a small relay (a
  Cloudflare Worker) about a new or changed pull request. The relay checks GitHub's signature and starts the review in the
  bot's repository.
- **The three jobs of ADR 0028 stay apart.** One reads the change and holds no key, one asks the model, one writes the
  comments. The change is read as text; nothing in it runs.
- **Pull requests from forks are not reviewed.** Strangers could spend the model's budget.

## Why

- **A shared workflow that each repository calls** keeps the code in one place, but not the key: every repository has to
  hand it over. The trigger is still the caller's, with the same choice as before.
- **A timer instead of the relay** needs no service outside GitHub. GitHub starts frequent timers late and leaves many out.
- **A ready-made review product** is less work, but another company's app gets access to the repositories, and our rules
  and our choice of model are gone.

## Consequences

- The App's key works for every repository that is connected. The bot's repository is now the place to guard: only its main
  branch gets the keys, and only the job that comments sees the App's.
- The relay holds a token that can start and stop reviews. It can't change the bot or read its keys.
- The App may not read code. The bot reads it with the token GitHub gives every run, so only public repositories work.
- The relay's token ends on 2027-06-26 and then needs a new one.
- When the relay or its token fails, no comment appears. Nothing here depends on one: the bot never blocked a merge.
- Text in a change can still talk the model out of a finding (ADR 0028).
- The hook before each commit used the bot's code to read a diff. It has a smaller reader of its own now (hooks/diff.py).

## Where

https://github.com/lykan89/vanguard, with the bot's tests. Sources: GitHub's changelog of 2026-12-02 (the blocked trigger)
and its documentation on reusing workflows.
