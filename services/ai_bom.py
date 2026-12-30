"""The AI bill of materials: which models, prompts, tools and agents a release is made of, as CycloneDX 1.7 (ADR 0051).

It is made from the signed manifest (services/integrity.py) and holds nothing that the manifest or this file doesn't
say, so whoever has the manifest can make it again and compare. That is also why it has no signature of its own:

    python -m services.ai_bom       # checks the manifest's signature, then writes manifests/ai-bom.cdx.json

Signing a release writes it too (services/release_signing.py). Run the command by hand after a change of this file.
The Python packages and the image's system packages are in another list, which the release workflow makes with Trivy.

The chat model is the one part that nothing can pin: it runs at a provider, and the deployment picks it. The list says
so instead of leaving it out.
"""
from __future__ import annotations

import json
import sys
import uuid
from typing import Any

from services import config, integrity
from services.log_privacy import safe_error

FILE = "ai-bom.cdx.json"
CHAT_MODEL = "service:chat-model"
MAIN_AGENT, RESEARCHER = "support-assistant", "web-researcher"

# What the signed manifest doesn't say about a model: {name: (its task as Hugging Face calls it, its licence)}.
MODEL_FACTS = {
    "BAAI/bge-small-en-v1.5": ("feature-extraction", "MIT"),
    "BAAI/bge-base-en-v1.5": ("feature-extraction", "MIT"),
    "Xenova/ms-marco-MiniLM-L-6-v2": ("text-classification", "Apache-2.0"),
    "Horizon-Labs/prompt-injection-guard-base": ("text-classification", "Apache-2.0"),
}


def _default(setting: str) -> str:
    """A setting's value in services/config.py, whatever this machine's .env says: the list is the same everywhere."""
    return config.Settings.model_fields[setting].default


def _model_use(name: str) -> str:
    if name == _default("KB_RERANK_MODEL"):
        return "Sorts the search results again (KB_RERANK, off by default)."
    if name == _default("INJECTION_MODEL_NAME"):
        return "Looks for planted instructions in uploads (INJECTION_MODEL, off by default)."
    return "Turns articles and questions into numbers for the search."


def _sha256(digest: str) -> list[dict[str, str]]:
    return [{"alg": "SHA-256", "content": digest}]


def _properties(**values: str) -> list[dict[str, str]]:
    return [{"name": f"zta:{name}", "value": value} for name, value in sorted(values.items())]


def _model(name: str, pin: dict[str, Any]) -> dict[str, Any]:
    source, revision = pin["source"], pin["revision"]
    ref = f"model:{name}"
    entry: dict[str, Any] = {
        "type": "machine-learning-model", "bom-ref": ref, "name": name, "version": revision,
        "description": _model_use(name),
        "purl": f"pkg:huggingface/{source}@{revision.lower()}",
        "externalReferences": [{"type": "distribution", "url": f"https://huggingface.co/{source}/tree/{revision}"}],
        "components": [{"type": "file", "bom-ref": f"{ref}#{file}", "name": file, "hashes": _sha256(digest)}
                       for file, digest in sorted(pin["files"].items())],
    }
    if name in MODEL_FACTS:
        task, licence = MODEL_FACTS[name]
        entry["licenses"] = [{"license": {"id": licence}}]
        entry["modelCard"] = {"modelParameters": {"task": task}}
    return entry


def _pinned_text(ref: str, name: str, digest: str, description: str, **more: str) -> dict[str, Any]:
    """A prompt or a tool's definition: words that steer the model, known by their SHA-256."""
    return {"type": "data", "bom-ref": ref, "name": name, "description": description, "hashes": _sha256(digest),
            "data": [{"type": "definition"}], **({"properties": _properties(**more)} if more else {})}


def _prompt(name: str, digest: str) -> dict[str, Any]:
    where = integrity.PROMPTS.get(name)
    source = {"source": f"{where[0].replace('.', '/')}.py, {where[1]}"} if where else {}
    return _pinned_text(f"prompt:{name}", name, digest, "Prompt template", **source)


def _components(m: dict[str, Any]) -> list[dict[str, Any]]:
    found = [_model(name, pin) for name, pin in m["models"].items()]
    found += [_prompt(name, digest) for name, digest in m["prompts"].items()]
    found += [_pinned_text(f"tool:{name}", name, digest, "Tool as the model sees it: name, description and arguments")
              for name, digest in m["agent_tools"].items()]
    found += [_pinned_text(f"mcp:{server}/{name}", f"{server}/{name}", digest,
                           "Tool as its MCP server lists it (tools/list)")
              for server, tools in m["mcp_tools"].items() for name, digest in tools.items()]
    return sorted(found, key=lambda c: c["bom-ref"])


def _services(m: dict[str, Any]) -> list[dict[str, Any]]:
    found = [{"bom-ref": f"agent:{name}", "name": name, "description": "Agent, speaks A2A 1.0",
              "endpoints": [pin["url"]], "authenticated": True,
              "properties": _properties(**{"agent-card-sha256": pin["card_sha256"]})}
             for name, pin in m["agents"].items()]
    found += [{"bom-ref": f"service:mcp/{server}", "name": f"mcp/{server}", "authenticated": True,
               "description": "MCP tool server, reached only through the tool gateway"} for server in m["mcp_tools"]]
    found.append({"bom-ref": CHAT_MODEL, "name": "chat-model", "authenticated": True, "x-trust-boundary": True,
                  "description": "The chat model: hosted by a provider and picked by the deployment (OPENAI_BASE_URL, "
                                 "OPENAI_MODEL). Not pinned, because nobody outside can check a hosted model's files."})
    return sorted(found, key=lambda s: s["bom-ref"])


def _dependencies(m: dict[str, Any], refs: set[str]) -> list[dict[str, Any]]:
    """Who uses what. A name that this release doesn't have is left out."""
    search = {f"model:{n}" for n in m["models"] if n != _default("INJECTION_MODEL_NAME")}
    uses: dict[str, set[str]] = {
        "app": {f"agent:{name}" for name in m["agents"]} | {f"model:{_default('INJECTION_MODEL_NAME')}"},
        f"agent:{MAIN_AGENT}": {CHAT_MODEL, *(f"tool:{name}" for name in m["agent_tools"]),
                                *(f"prompt:{name}" for name in m["prompts"] if not name.startswith("a2a."))},
        f"agent:{RESEARCHER}": {CHAT_MODEL, "service:mcp/web",
                                *(f"prompt:{name}" for name in m["prompts"] if name.startswith("a2a."))},
        "tool:research": {f"agent:{RESEARCHER}"},
    }
    for server, tools in m["mcp_tools"].items():
        uses[f"service:mcp/{server}"] = {f"mcp:{server}/{name}" for name in tools}
        for name in tools:
            uses.setdefault(f"tool:{name}", set()).add(f"service:mcp/{server}")
    uses.setdefault("service:mcp/kb-search", set()).update(search)
    return [{"ref": ref, "dependsOn": sorted(uses.get(ref, set()) & refs)} for ref in sorted(refs)]


def build(m: dict[str, Any], signature: dict[str, Any]) -> dict[str, Any]:
    """The list for a manifest and its signature file. The same two always give the same list."""
    digest = integrity.sha256(integrity.as_file(m))
    components, services = _components(m), _services(m)
    refs = {"app", *(c["bom-ref"] for c in components), *(s["bom-ref"] for s in services)}
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'zta-release-manifest ' + digest)}",
        "metadata": {
            "timestamp": signature["signed_at"],
            "component": {"type": "application", "bom-ref": "app", "name": "zero-trust-agentic",
                          "version": digest[:12],
                          "description": "Made from manifests/release.json. Its version is the start of that file's "
                                         "SHA-256."},
            "properties": _properties(**{"manifest-sha256": digest, "release-key": signature["key_id"]}),
        },
        "components": components,
        "services": services,
        "dependencies": _dependencies(m, refs),
        "compositions": [
            {"aggregate": "complete", "assemblies": sorted(f"model:{name}" for name in m["models"])},
            {"aggregate": "unknown", "assemblies": [CHAT_MODEL]},
        ],
    }


def as_file(bom: dict[str, Any]) -> bytes:
    return (json.dumps(bom, indent=2, ensure_ascii=False) + "\n").encode()


def main() -> int:
    try:
        manifest = integrity.manifest()
    except integrity.IntegrityError as exc:
        print(f"No list: {safe_error(exc)}", file=sys.stderr)
        return 1
    signature = json.loads(integrity.SIGNATURE.read_text(encoding="utf-8"))
    path = integrity.MANIFEST_DIR / FILE
    path.write_bytes(as_file(build(manifest, signature)))
    print(f"wrote {path.relative_to(config.REPO_ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
