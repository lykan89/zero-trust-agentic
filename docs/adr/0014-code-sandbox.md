# ADR 0014: run_python runs in a throw-away, locked-down container

Status: accepted (2026-12-17, Iteration 7)

## Context

ASI05: model-written code is untrusted. Run in the API's process it would read `.env`, the JWT key, Vault
tokens and the network.

## Decision

- A code-runner MCP server starts one container per call: `--network none`, read-only root, 16 MB noexec
  tmpfs, `--cap-drop ALL`, `no-new-privileges`, user nobody, 64 pids, 256 MB without swap, half a CPU,
  64 files, no env, no mounts, `python -I`, 10 s wall clock, 16 KB output. Image pinned by digest
  (python:3.13-slim@sha256:608ead88...). `SANDBOX_RUNTIME=runsc` adds gVisor.
- OPA: developer, team lead, manager; 10,000 characters; 3 per run; after untrusted text the person approves
  the program first (`python_after_untrusted`). Output is labelled untrusted.
- The 16 KB are counted inside the container and again on our side, which stops the container (2026-12-25, B-139). The
  error output has the same limit (B-141).
- The tool token names the one program it is for, and the code runner refuses any other (2026-12-24, B-125).
- No Docker: the tool says so; there is no host fallback.

## Why

Containers are what the project already runs; the limits are the ones gVisor/Agent Sandbox setups use.

## Consequences

The code-runner needs the Docker socket, which is root-equivalent on the host: acceptable locally (Docker
Desktop runs containers in a VM), replaced in the cloud by the Kubernetes Agent Sandbox (gVisor) or AWS Lambda.

## Where

services/sandbox.py, services/mcp_servers/code_runner.py, tests/attacks/test_iteration7_sandbox.py
