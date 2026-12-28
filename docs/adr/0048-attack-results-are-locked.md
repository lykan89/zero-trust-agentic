# ADR 0048: What the red team finds is locked, and only the counts are public

Status: accepted (2026-12-26). Results are kept again once the owner has made a key (redteam/README.md, "Read the results").

## Context

The red team runs every night on GitHub (`.github/workflows/red-team.yml`). This repository is public, so anybody with a
GitHub account can read a run's log and summary and download its files. All three held every attack and every answer in
full. An attack that worked would have stood there, ready to copy, before it was fixed (B-210). The working notes asked for
a separate repository or environment for attack runs, away from the logs of the real app.

## Decision

- **The workflow shows counts and nothing else.** `redteam/run.py` sees that it runs on GitHub and prints no tool output and
  no attack. The summary on the run's page is `counts.md`: how many attacks, how many got through, how many without a verdict.
- **The rest is one locked file.** `redteam/sealed.py` packs the results and encrypts them for the certificate
  `redteam/results-key.crt`. The private key lies in `.keys/` on the owner's machine and never on GitHub. The format is CMS
  (RSA, AES-256), so `openssl cms -decrypt` opens it too.
- **No key, no results.** Without the certificate the run keeps the counts only and says how to make a key.
- **The attacks only start against an app on the same machine.** The nightly run already has an app, a database and an
  identity server of its own, which live as long as the job. `run.py` now refuses any other address, so an attack can't
  land in the logs, the alarms and the audit record of the app on AWS.

## Why

- **A second, private repository** would hide the same things. It needs a token that can write there, a copy of the app that
  stays in step, and its machine time isn't free. The attacks themselves are written in this repository anyway; what has to
  stay private is which one works.
- **Showing the results only when nothing got through** would tell everybody which night is worth a look, and the graders are
  wrong in both directions.
- **A password for a zip file** would have to be a secret on GitHub. With a certificate the run can lock and not open.

## Consequences

- A failed night is still visible as failed, with its counts. Only the owner sees which attack it was.
- Reading a result takes one more command. A lost private key loses the results of the last 14 days, and a new one is made
  in a minute.
- When a tool breaks, its error text is in the locked file and no longer in the log.
- Runs from before this change stay as they are until GitHub deletes them (files after 14 days).
- The lock hides the content. It doesn't prove who made the file; that is GitHub's part.
- Results on the PC stay readable in `redteam/results/` (git-ignored), as before.

## Where

redteam/sealed.py, redteam/run.py, .github/workflows/red-team.yml. Tests: tests/test_redteam_sealed.py. Not tried on GitHub
yet. Who may read what: GitHub's documentation, "Downloading workflow artifacts" and "Using workflow run logs".
