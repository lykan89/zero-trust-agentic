# ADR 0050: On AWS the code sandbox writes no log

Status: accepted (2026-12-29), and on AWS since the same day. `infra/scripts/sandbox_keys.py` then had all eight calls
refused. It runs a program in the sandbox first, so the sandbox also works without a log.

## Context

Lambda gives every function the AWS keys of its role, and a program in our sandbox can read them (B-58). It has no network
to use them, but it can print them. IAM therefore denied every call that comes from the function, with one exception:
writing the sandbox's own log.

The outside audit asked whether that rule still holds when somebody copies the keys and uses them from another computer
(findings 5 and 6). On 2026-12-29 we did exactly that on AWS, with `infra/scripts/sandbox_keys.py`. Seven of eight calls were
refused, the network interfaces among them. The rule goes by `lambda:SourceFunctionArn`, which AWS ties to the keys and not to
the place they are used from. The eighth call worked: writing into the sandbox's log.

That is little, but not nothing. Until the keys expire, somebody could write false lines into the log, or so many that
they cost money.

## Decision

- **The role may do nothing, the log included.** Lambda writes a function's log with the function's own keys. So there is
  no rule that lets Lambda write it and stops a program that has the same keys.
- **Two rules, not one.** The first denies everything that carries the function's mark. The second denies all log calls of
  this role, whether they carry it or not.
- **The log group stays.** The check tries to write into it, so a refusal comes from the rule and not from a missing group.

## Consequences

- Copied keys open nothing. They still say which account and role they belong to: AWS answers that question to every key.
- Lambda's lines about a run (start, end, duration, a crash of the function) are gone. Our audit log still has every
  sandbox call, and AWS still counts calls, errors and durations.
- To look for a fault inside the function, somebody has to change this rule for a while.
- The network interface is not affected: Lambda's own calls for it don't carry the mark, and they were outside the first
  rule before.

## Where

`infra/persistent/sandbox.tf`, `infra/scripts/sandbox_keys.py`, `tests/attacks/test_architecture_review.py`,
`tests/test_sandbox_keys_script.py`.
