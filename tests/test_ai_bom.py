"""The AI bill of materials (ADR 0051): manifests/ai-bom.cdx.json says what the signed manifest says, in CycloneDX."""
import json

import pytest

from services import ai_bom, integrity

FILE = integrity.MANIFEST_DIR / ai_bom.FILE
MANIFEST = json.loads(integrity.MANIFEST.read_text(encoding="utf-8"))
SIGNATURE = json.loads(integrity.SIGNATURE.read_text(encoding="utf-8"))


def _made(manifest: dict) -> dict:
    return ai_bom.build(manifest, SIGNATURE)


def _hashes(bom: dict) -> set[str]:
    components = [c for top in bom["components"] for c in (top, *top.get("components", []))]
    return {h["content"] for c in components for h in c.get("hashes", [])}


def test_the_file_is_the_one_this_manifest_gives():
    assert FILE.read_bytes() == ai_bom.as_file(_made(MANIFEST)), "run: python -m services.ai_bom"


def test_everything_the_manifest_pins_is_in_it():
    pins = {*MANIFEST["prompts"].values(), *MANIFEST["agent_tools"].values(),
            *(d for tools in MANIFEST["mcp_tools"].values() for d in tools.values()),
            *(d for model in MANIFEST["models"].values() for d in model["files"].values())}
    bom = _made(MANIFEST)
    assert _hashes(bom) == pins
    assert {c["name"]: c["version"] for c in bom["components"] if c["type"] == "machine-learning-model"} == \
        {name: model["revision"] for name, model in MANIFEST["models"].items()}
    cards = {p["value"] for s in bom["services"] for p in s.get("properties", [])}
    assert cards == {agent["card_sha256"] for agent in MANIFEST["agents"].values()}


def test_a_changed_prompt_or_model_gives_another_list():
    changed = json.loads(json.dumps(MANIFEST))
    changed["prompts"]["react.system"] = "0" * 64
    del changed["models"]["Xenova/ms-marco-MiniLM-L-6-v2"]
    old, new = _made(MANIFEST), _made(changed)
    assert "0" * 64 in _hashes(new) and old["serialNumber"] != new["serialNumber"]
    refs = {"app", *(c["bom-ref"] for c in new["components"]), *(s["bom-ref"] for s in new["services"])}
    assert refs == {d["ref"] for d in new["dependencies"]}
    assert {ref for d in new["dependencies"] for ref in d["dependsOn"]} <= refs


def test_who_uses_what():
    uses = {d["ref"]: d["dependsOn"] for d in _made(MANIFEST)["dependencies"]}
    assert "tool:send_email" in uses["agent:support-assistant"] and uses["tool:send_email"] == ["service:mcp/email"]
    assert uses["agent:web-researcher"] == ["prompt:a2a.researcher", ai_bom.CHAT_MODEL, "service:mcp/web"]
    nobody = {ref for ref in uses if ref != "app"} - {r for used in uses.values() for r in used}
    assert not nobody, "nothing in the release uses these"


def test_every_model_has_its_licence():
    assert MANIFEST["models"].keys() <= ai_bom.MODEL_FACTS.keys(), "add the new model to MODEL_FACTS"


def test_the_chat_model_is_not_passed_over():
    bom = _made(MANIFEST)
    assert {"aggregate": "unknown", "assemblies": [ai_bom.CHAT_MODEL]} in bom["compositions"]


def test_the_command_refuses_a_manifest_that_was_changed(monkeypatch, tmp_path, capsys):
    changed = tmp_path / "release.json"
    changed.write_bytes(integrity.MANIFEST.read_bytes().replace(b"kb_search", b"kb_searcg", 1))
    monkeypatch.setattr(integrity, "MANIFEST", changed)
    monkeypatch.setattr(integrity, "MANIFEST_DIR", tmp_path)
    assert ai_bom.main() == 1 and "changed after signing" in capsys.readouterr().err
    assert not (tmp_path / ai_bom.FILE).exists()


def test_the_official_schema_accepts_it():
    pytest.importorskip("cyclonedx", reason="the checker is not installed: redteam/requirements-fuzz.txt")
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    check = JsonStrictValidator(SchemaVersion.V1_7).validate_str
    assert check(FILE.read_text(encoding="utf-8")) is None
    broken = _made(MANIFEST)
    broken["components"][0]["type"] = "prompt"
    assert check(json.dumps(broken)) is not None
