# 1,000 green tests, and the cloud still said no

By lykan, 2026-12-23, updated 2026-12-30

The first real start on AWS, on 22 December 2026, needed three attempts, although about 1,000 tests had passed and the
plan was clean. The second session, on 23 December 2026, came up in one run. In between lie a dozen faults that none of
those tests had found. Five of them are worth telling, because each follows a pattern that will come back.

The system is an AI support assistant built around zero trust: a Kubernetes cluster with one node, about 27 pods, a rule
for every network connection, short-lived logins from Vault, signed images, and a sandbox on AWS Lambda for code the
model writes. Terraform builds it for a few hours and removes it again.

## The rule was right about a thing that didn't exist yet

On the first start 14 of 15 pods never got a network address. The network plugin had asked AWS for a second network
card, and AWS had refused. The permission said: only cards in this session's network. A card that is being created has
no network yet, so the condition could never be true.

The fix moved the condition to the subnet and the security groups, which exist before the card does.

**Pattern:** a condition on a create call is checked against what exists at that moment. Read such a rule as "before",
not as "after".

## The sandbox that Lambda refused to lock

The sandbox switched off debugging and took charge of leftover processes before it ran foreign code. That worked in
every container test. Lambda refuses both system calls, so every run failed.

The fix finds leftovers in another way, and the function's own keys are now denied everything. At first they could still
write its log. On 29 December 2026 a copy of them, tried from another computer, could do that and nothing else, so since
that day the sandbox writes no log, and copied keys open nothing. The more useful change is in the tests: they now run
in a container that refuses the same two calls.

**Pattern:** a test environment that is more generous than production hides exactly the faults that matter.

## The limit that could never be reached

Each answer has a budget: tokens, seconds and money. On AWS every answer cost $0.0000. The cloud settings held no price
for the model, so the money limit was on, visible, and unable to stop anything.

**Pattern:** a control that reports "0" looks the same as a control that has nothing to report. Look at the first real
number of every limit.

## The plan that printed the passwords

Changing a running session made Terraform show the old release's values, with the session's passwords, tokens and
signing key in clear text. Nobody had asked for them. The secrets had been handed over as ordinary values, and the plan
prints ordinary values.

They now go in through the provider's own path for secrets, which the plan leaves out. The printed ones died with the
session: every session makes new ones.

**Pattern:** secrets that live for four hours turn a leak into a footnote.

## The setup that ran twice

After one harmless change nobody could sign in. Vault's setup job runs on every update and replaced the application's
token. Vault then dropped the database login that belonged to the old token, and the application kept trying it.

Two fixes, one for each side: the setup leaves a token alone when it is already right, and the application replaces a
login that the database refuses.

**Pattern:** anything that runs on every update has to do nothing the second time.

## Three habits that paid off

- **A script that only reads.** When a start failed, Terraform waited 20 minutes and said "timed out". A small script
  now saves the state, events and logs of every pod without the secrets. It showed the cause of two of the five faults
  above.
- **Every fault gets a number, a cause, a fix and a proof.** The log held more than 300 of them on 30 December 2026. The
  proof is a test wherever one is possible, so the second session could not repeat the first.
- **A timer that ends the session.** If nobody shuts the session down, AWS deletes the expensive parts after 4.5 hours.
  Mistakes stay cheap, so it is easy to try again.

## What the tests were still good for

None of the faults was a hole in the access rules. The first person who signed in on AWS saw what their role may see,
the poisoned article got nothing out, and the approval step asked before it sent an email. The tests had covered what
the project decides. The cloud added what other people decide. On 29 December 2026 a [walk through the whole app on
AWS](../aws-checkout.md), most of it by a script, went from a stolen password to a deleted Vault pod. All 15 scenarios
passed. On 30 December 2026 a [test by hand with Burp Suite](../burp-suite-test.md), on a PC, tried 16 ways to reach
other people's data, actions and approvals, and none worked.

The five stories are B-60, B-58, B-65, B-66 and B-69 in the [issue log](../issue-log.md).
