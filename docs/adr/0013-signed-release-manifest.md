# ADR 0013: One signed manifest pins prompts, tool definitions, model files and agent cards

Status: accepted (2026-12-17, Iteration 6). Who signs, and which key is believed: ADR 0046 (2026-12-26)

## Context

F11: an edited system prompt or tool description was obeyed. F13: a swapped tokenizer file changed every search
silently. A tool server could change its tools/list after approval (rug pull).

## Decision

- `manifests/release.json` holds SHA-256 digests of: prompt templates, each tool as the model sees it,
  each MCP server's tools/list entry, the embedding model's files (with source revision), and (iteration 8)
  each Agent Card. It is signed with an Ed25519 release key (`manifests/release.json.sig`); the public key is
  `manifests/release-signing.pub`, the private key `.keys/release-signing.pem` (git-ignored);
  in AWS KMS since 2026-12-29 (ADR 0046).
- Enforcement: a changed prompt stops the run (status `integrity`, audit `integrity.prompt_mismatch`); a
  changed tool definition is withheld from the model and refused if called (`tool_integrity`); the gateway
  re-reads tools/list every 60 s and refuses a changed tool (`tool_manifest`); a model file that fails its
  checksum is never loaded; the first run downloads exactly the pinned revision.
- `python -m services.integrity verify|sign|keygen`. `INTEGRITY_MODE=warn` for development only.

## Why

One artefact to review per release, verified at run time, not only in CI.

## Consequences

Trust anchor: whoever can replace the public key file and the manifest together wins. In the cloud the
private key moves to a KMS, CI signs, and the image (with the public key) is signed with cosign: listed for
the deployment phase. Library upgrades that change generated JSON schemas need a re-sign.

## Where

services/integrity.py, services/gateway/manifests.py, tests/attacks/test_iteration6_integrity.py, tests/attacks/test_iteration0_faults.py (F13)
