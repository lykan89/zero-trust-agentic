# ADR 0051: An AI bill of materials, made from the signed manifest

Status: accepted (2026-12-30)

## Context

The release workflow makes a list of all packages in the image (an SBOM) and signs it. What makes this an AI system isn't in
that list: the models, the prompts, the tools and the agents. The signed manifest pins them (ADR 0013), but in a format of
our own that no other tool reads.

## Decision

- **`manifests/ai-bom.cdx.json`, in CycloneDX 1.7.** The format has a type for models and one for data, so models, prompts
  and tool definitions are components with their SHA-256. Agents, tool servers and the chat model are services. A list of
  dependencies says who uses what.
- **It is made from the manifest and never by hand.** Signing a release writes it, and `python -m services.ai_bom` makes it
  again without a key. The same manifest always gives the same file.
- **It has no signature of its own.** It names the manifest's SHA-256 and the key that signed it. Whoever doubts the list
  makes it again and compares; a test does that on every pull request. The app never reads it.
- **The chat model is in the list, marked as unknown.** It runs at a provider and can't be pinned. A list without it would
  look complete and wouldn't be.
- **The packages stay in the other list.** One list for both would have to be made while the image is built, and could no
  longer be read in the repository.

## Consequences

- The licences and tasks of the models are in services/ai_bom.py, because the manifest doesn't have them. A new model needs a
  line there, and a test says so.
- The addresses of the agents are those the manifest pins, today the ones on a developer's computer.
- CycloneDX has no type for a prompt or an MCP server yet. If a later version brings one, this file changes.

## Where

`services/ai_bom.py`, `services/release_signing.py`, `tests/test_ai_bom.py`.
