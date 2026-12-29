# ADR 0046: AWS signs our releases, after a person has approved it

Status: accepted (2026-12-26). In use from the first signature in AWS on; until then the key on the PC signs as before.

## Context

One key signs what the agent is told and what it runs: prompts, tool definitions, Agent Cards, model files (ADR 0013).

- The key was a file on the PC. Any program there could read it, and whoever copied it could sign for ever, unseen.
- A key in AWS KMS was waiting (infra/persistent/kms.tf), but nothing could use it. KMS signs at most 4,096 bytes. Our
  manifest has 3,717, and 4,380 with the larger search model (B-203).
- The AWS role for it could be taken by every job on main, without anybody's approval, and every administrator's login
  could sign as well (B-204).
- The app believed the public key that lies next to the manifest. Whoever could replace both files made their own release
  (B-205, known since ADR 0013).
- In the cluster only our own image had to be signed. Any other image ran if its address had a digest, and with
  `kubectl debug` any image at all (B-206).

## Decision

- **The key can't be copied.** It is made in AWS KMS and stays there. The key's own policy lets one GitHub role sign, in one
  way. Administrators look after the key but can't sign with it.
- **A person approves each signature.** The workflow `sign-release` runs by hand, on main, for one commit. It shows what
  changes against the manifest on main and then waits in the environment `release`. AWS gives the role only to that
  workflow, from main, in that environment.
- **The job that may sign runs no code of ours.** One job runs the commit's code and has no rights. One checks the result
  with main's code. The third gets a few hundred bytes and calls AWS, with no checkout and no Python package. The last
  one checks every signature and lets the commit check the whole release.
- **What is signed for a manifest is its digest**, in a line of its own that nothing else signed with this key can look like.
  So the manifest may grow. A signature of the old kind still opens.
- **The app is told which key it has to be.** Terraform asks KMS for the public key and gives it to every pod
  (`RELEASE_TRUSTED_KEY`). CI does the same with a repository variable. Another key next to the manifest is refused.
- **The workflow commits nothing.** It hands out the signed files, and whoever changed the prompt commits them with the change.
- **Only the images that the app's chart names may run in its namespace**, each with its digest, and our own only with the
  release workflow's signature. This holds for every container of a pod, the ones `kubectl debug` adds too.

## Why

- Signing from the PC with an AWS login would be one command. But then every administrator's login could sign, nobody would
  be asked, and all that is left is a line in AWS's log. The workflow shows what changes, asks, and keeps the run.
- Signing by itself on every push to main would sign whatever got there. The signature would say nothing that Git
  doesn't say already.
- Cosign without a key, as for the image, needs Sigstore's servers and certificates for each check. The app checks its
  manifest before every run, also on a PC without a network. An Ed25519 public key is enough for that.
- KMS has a second kind of Ed25519 signature for long files (Ed25519ph). The Python library we use can't check it, and a
  signature over the digest needs nothing new.

## Consequences

- After an intended change to a prompt or a tool the way is longer: push, start the workflow, approve, download, commit
  (infra/README.md, "The release key"). It takes minutes and needs GitHub and AWS, but no running session.
- The PC can't sign any more once the key in KMS is in use. The old private key is then worth nothing and can be deleted.
- Who may approve in the environment `release` decides. In a repository with one person that is the same person who starts
  the run. Whoever has their GitHub login, for example a program on the PC that uses `gh`, can approve too. They still
  can't copy the key, and each run stays visible on GitHub.
- Two jobs run the code of the commit that gets signed. They have no rights, but it is main's workflow that runs it: start it
  only for a commit you have looked at.
- An administrator can change the key's policy and then sign. AWS writes both down in CloudTrail (90 days). No alarm looks
  at it yet.
- An older release with a valid signature still opens. In the cluster the image's digest decides which one runs.
- On the PC nothing sets `RELEASE_TRUSTED_KEY` unless you do, so there the key file next to the manifest is still believed.
- A debugging tool from the internet can't be added to a pod any more. `kubectl debug` works with the app's own image.
- Tried here: the whole workflow, with the real AWS command line against a stand-in for KMS. The image list on a real
  Kubernetes. The signature rule with Kyverno's own engine and a throwaway key.
- On GitHub and AWS since 2026-12-29: the workflow signed, and a session ran with that release
  ([aws-checkout.md](../aws-checkout.md)).

## Where

services/release_signing.py, services/integrity.py, .github/workflows/sign-release.yml, infra/persistent/kms.tf and
github_oidc.tf, infra/session/app.tf and kyverno.tf, deploy/policies/, tests/attacks/test_release_key.py
