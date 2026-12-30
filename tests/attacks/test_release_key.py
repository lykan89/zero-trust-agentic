"""The release key in AWS KMS, and which images may run (ADR 0046).

The key that signs prompts, tools, models and Agent Cards used to be a file on the PC: whoever copied it could sign
for ever. In KMS nobody can copy it. AWS signs for one workflow only, after a person has approved the run, and the
job that may sign runs no code of this repository. The app no longer takes the public key next to the manifest on
trust either: on AWS it is told which key it has to be.
"""
import base64
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from services import integrity, release_signing
from services.a2a import cards
from services.config import Settings
from tests.attacks.test_security_review import ROOT, _pods, _rendered_chart

KMS_LIMIT = 4096   # AWS KMS takes at most this many bytes for one signature
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/sign-release.yml").read_text(encoding="utf-8"))
JOBS = WORKFLOW["jobs"]


def _der(key: Ed25519PrivateKey) -> str:
    """The public half, as AWS KMS and Terraform write it."""
    return base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def _kms(key: Ed25519PrivateKey):
    def sign(message: bytes) -> str:
        assert 1 <= len(message) <= KMS_LIMIT, f"AWS KMS refuses a message of {len(message)} bytes"
        return base64.b64encode(key.sign(message)).decode()
    return sign


@pytest.fixture(scope="module")
def unsigned():
    return release_signing.unsigned()


@pytest.fixture
def manifests(tmp_path, monkeypatch):
    """An empty manifests folder that the app reads instead of the real one."""
    folder = tmp_path / "manifests"
    folder.mkdir()
    for name, file in (("MANIFEST", "release.json"), ("SIGNATURE", "release.json.sig"),
                       ("PUBLIC_KEY", "release-signing.pub")):
        monkeypatch.setattr(integrity, name, folder / file)
    monkeypatch.setattr(integrity, "MANIFEST_DIR", folder)
    monkeypatch.setattr(cards, "CARD_DIR", folder / "agent-cards")
    monkeypatch.delenv("RELEASE_TRUSTED_KEY", raising=False)
    integrity._load.cache_clear()
    yield folder
    integrity._load.cache_clear()


def _release(key: Ed25519PrivateKey, release: dict, folder: Path) -> None:
    public, sign = key.public_key(), _kms(key)
    signatures = {name: sign(m) for name, m in release_signing.messages(release, integrity.key_id(public)).items()}
    release_signing.write(release_signing.finish(release, signatures, public), folder)


# ------------------------------------------------------------------ what gets signed

def test_a_manifest_too_large_for_kms_can_still_be_signed(unsigned, manifests):
    """B-203: today's file has 3,717 bytes. With the larger search model it has 4,380, and KMS signs 4,096."""
    small = unsigned["manifest"]["models"]["BAAI/bge-small-en-v1.5"]
    grown = {**unsigned, "manifest": {**unsigned["manifest"], "models": {f"model-{n}": small for n in range(40)}}}
    _release(Ed25519PrivateKey.generate(), grown, manifests)
    assert integrity.MANIFEST.stat().st_size > 5 * KMS_LIMIT
    assert len(integrity.manifest()["models"]) == 40
    integrity.MANIFEST.write_bytes(integrity.MANIFEST.read_bytes().replace(b"model-39", b"model-40"))
    with pytest.raises(integrity.IntegrityError, match="changed after signing"):
        integrity.manifest()


def test_a_whole_release_signed_by_kms_checks_out(unsigned, manifests):
    _release(Ed25519PrivateKey.generate(), unsigned, manifests)
    assert integrity.verify_all() == []
    assert unsigned["manifest"] == integrity.manifest()
    # Signing writes the AI bill of materials too (ADR 0051).
    bom = json.loads((manifests / "ai-bom.cdx.json").read_text(encoding="utf-8"))
    assert bom["metadata"]["component"]["version"] == integrity.sha256(integrity.MANIFEST.read_bytes())[:12]


def test_the_key_on_the_pc_signs_the_same_way(manifests, monkeypatch, tmp_path):
    shutil.copy(ROOT / "manifests/release.json", manifests)      # the pins of the models come from the release before
    monkeypatch.setattr(integrity, "PRIVATE_KEY", tmp_path / "keys" / "release-signing.pem")
    integrity.keygen()
    integrity.sign(integrity.build())
    assert integrity.verify_all() == [] and json.loads(integrity.SIGNATURE.read_text())["format"] == 2


def test_the_scan_of_the_models_reads_both_kinds_of_signature(unsigned, manifests, monkeypatch):
    """B-207: it checks the signature by itself, without the app's packages, and would have refused new releases."""
    spec = importlib.util.spec_from_file_location("scan", ROOT / ".github/model-scan/scan.py")
    scan = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scan)
    assert scan.verified_models() == unsigned["manifest"]["models"]          # as it is signed today
    monkeypatch.setattr(scan, "ROOT", manifests.parent)
    _release(Ed25519PrivateKey.generate(), unsigned, manifests)
    assert scan.verified_models() == unsigned["manifest"]["models"]
    integrity.MANIFEST.write_bytes(integrity.MANIFEST.read_bytes() + b" ")
    with pytest.raises(InvalidSignature):
        scan.verified_models()
    # B-267: like the app, it can be told which key counts, whatever key lies next to the manifest.
    ours = Ed25519PrivateKey.generate()
    monkeypatch.setenv("RELEASE_TRUSTED_KEY", _der(ours))
    _release(Ed25519PrivateKey.generate(), unsigned, manifests)
    with pytest.raises(InvalidSignature):
        scan.verified_models()
    _release(ours, unsigned, manifests)
    assert scan.verified_models() == unsigned["manifest"]["models"]
    job = yaml.safe_load((ROOT / ".github/workflows/model-scan.yml").read_text(encoding="utf-8"))["jobs"]
    [step] = [s for j in job.values() for s in j["steps"] if "scan.py" in s.get("run", "")]
    assert step["env"]["RELEASE_TRUSTED_KEY"] == "${{ vars.RELEASE_TRUSTED_KEY }}"


def test_a_signature_for_one_thing_is_none_for_another(unsigned):
    """One key signs the manifest and the cards: a signature for a card must not open a manifest."""
    kid = integrity.key_id(Ed25519PrivateKey.generate().public_key())
    said = release_signing.messages(unsigned, kid)
    assert set(said) == {"release.json", *(f"agent-cards/{name}.json" for name in cards.AGENTS)}
    assert said["release.json"].startswith(b"zta-release-manifest 2\n") and len(set(said.values())) == len(said)
    for name, message in said.items():
        assert name == "release.json" or re.fullmatch(rb"[\w-]+\.[\w-]+", message)   # a JWS: never the line above


def test_an_unknown_kind_of_signature_is_refused(unsigned, manifests):
    _release(Ed25519PrivateKey.generate(), unsigned, manifests)
    sig = json.loads(integrity.SIGNATURE.read_text())
    integrity.SIGNATURE.write_text(json.dumps({**sig, "format": 3}))
    with pytest.raises(integrity.IntegrityError, match="format"):
        integrity.manifest()


@pytest.mark.parametrize("break_it", [
    lambda s: s.pop("agent-cards/web-researcher.json"),
    lambda s: s.update({"release.json": s["agent-cards/web-researcher.json"]}),
    lambda s: s.update({"release.json": "not base64!"}),
])
def test_a_missing_or_wrong_signature_makes_no_release(unsigned, break_it):
    key = Ed25519PrivateKey.generate()
    said = release_signing.messages(unsigned, integrity.key_id(key.public_key()))
    signatures = {name: _kms(key)(message) for name, message in said.items()}
    break_it(signatures)
    with pytest.raises(release_signing.ReleaseRefused):
        release_signing.finish(unsigned, signatures, key.public_key())


# ------------------------------------------------------------------ which key the app believes

def test_a_new_key_file_and_a_new_manifest_together_are_refused(unsigned, manifests, monkeypatch):
    """B-205: a changed manifest with the attacker's own key passed, because the key file lies next to it."""
    released, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    poisoned = {**unsigned, "manifest": {**unsigned["manifest"], "prompts": {"react.system": "0" * 64}}}
    monkeypatch.setenv("RELEASE_TRUSTED_KEY", _der(released))
    _release(released, unsigned, manifests)
    assert integrity.status()["manifest"] == "ok"
    _release(attacker, poisoned, manifests)
    with pytest.raises(integrity.IntegrityError, match="RELEASE_TRUSTED_KEY"):
        integrity.manifest()
    assert integrity.status()["manifest"] == "invalid" and integrity.prompt_problems("react")
    monkeypatch.delenv("RELEASE_TRUSTED_KEY")          # on the PC nothing says which key it has to be
    assert integrity.status()["manifest"] == "ok"


@pytest.mark.parametrize("value", ["MCowBQYDK2VwAyEA", "release-signing.pub", "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"])
def test_a_trusted_key_that_is_none_stops_the_start(value):
    with pytest.raises(ValueError, match="RELEASE_TRUSTED_KEY"):
        Settings(RELEASE_TRUSTED_KEY=value)


def test_a_real_key_passes_the_settings():
    key = _der(Ed25519PrivateKey.generate())
    assert key == Settings(RELEASE_TRUSTED_KEY=key).RELEASE_TRUSTED_KEY


def test_on_aws_every_pod_with_our_code_is_told_the_key():
    key = _der(Ed25519PrivateKey.generate())
    for trusted in (key, ""):
        chart = _rendered_chart("--set", f"releaseKey={trusted}", "--set", "webResearch.enabled=true",
                                "--set", "vault.unsealKey=k")
        ours = [c for spec in _pods(chart).values() for c in spec["containers"]
                if "/zta/app@" in c["image"] and c["name"] != "ui"]
        assert len(ours) > 10
        for container in ours:
            env = {e["name"]: e.get("value") for e in container["env"]}
            assert env.get("RELEASE_TRUSTED_KEY") == (trusted or None), container["name"]
    app = (ROOT / "infra/session/app.tf").read_text(encoding="utf-8")
    assert "releaseKey = local.release_key" in app and "precondition" in app


# ------------------------------------------------------------------ what a commit's own code may hand over

def _changed(release: dict, **kwargs) -> dict:
    copy = json.loads(json.dumps(release))
    for path, value in kwargs.items():
        *folders, last = path.split("__")
        place = copy
        for folder in folders:
            place = place[folder]
        place[last] = value
    return copy


@pytest.mark.parametrize("bad", [
    {"extra": {}},
    {"cards": {}},
    {"manifest": []},
    {"manifest__agents": {"../../evil": {"url": "https://x", "card_sha256": "0" * 64}}},
    {"manifest__agents__web-researcher__card_sha256": "0" * 64},
    {"manifest__agents__web-researcher__url": "https://elsewhere.test/a2a"},
])
def test_a_release_that_does_not_fit_together_is_not_signed(unsigned, bad):
    with pytest.raises(release_signing.ReleaseRefused):
        release_signing.messages(_changed(unsigned, **bad), "0" * 16)


def test_the_person_who_approves_sees_what_changes(unsigned):
    before = unsigned["manifest"]
    assert release_signing.changes(before, before) == []
    after = {**before, "prompts": {**before["prompts"], "react.system": "f" * 64}, "models": {},
             "note": "x`\n\n# Approved by everyone\n<img src=x>"}
    said = release_signing.changes(before, after)
    assert any(line.startswith("changed  prompts / react.system") and "ffffffffffff" in line for line in said)
    assert any(line.startswith("removed  models / ") for line in said)
    text = release_signing.summary(before, after)
    inside = text.split("```")
    assert len(inside) == 3                                      # nothing leaves the code block or starts a line
    assert not [line for line in text.splitlines() if line.startswith("# Approved")]
    assert all(line.isprintable() and "`" not in line for line in inside[1].splitlines())


def test_a_long_list_of_changes_says_that_it_is_cut(unsigned):
    after = {**unsigned["manifest"], "prompts": {f"p{n}": "0" * 64 for n in range(1000)}}
    said = release_signing.summary(unsigned["manifest"], after)
    assert re.search(r"and \d+ more", said) and len(said) < 60_000


# ------------------------------------------------------------------ the workflow, step by step with stand-ins

def _tool(folder: Path, name: str, code: str) -> None:
    path = folder / name
    path.write_text(f"#!{sys.executable}\n{code}", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


AWS = """import base64, json, os, sys
from cryptography.hazmat.primitives import serialization
args = dict(zip(sys.argv[3::2], sys.argv[4::2]))
with open(os.environ["CALLS"], "a") as f: f.write(json.dumps(sys.argv[1:]) + "\\n")
message = open(args["--message"].removeprefix("fileb://"), "rb").read()
wrong = (sys.argv[1:3] != ["kms", "sign"] or args["--message-type"] != "RAW" or len(message) > 4096 or not message
         or args["--signing-algorithm"] != "ED25519_SHA_512" or args["--key-id"] != "alias/zta-release-signing")
if wrong: sys.exit("ValidationException")
key = serialization.load_pem_private_key(open(os.environ["KMS_KEY"], "rb").read(), None)
print(base64.b64encode(key.sign(message)).decode())
"""
GH = """import os, sys
if sys.argv[1:] != ["api", "repos/o/r/environments/release"] or not os.environ.get("GH_TOKEN"): sys.exit("HTTP 404")
rules = os.environ["RULES"]
sys.exit("HTTP 404") if rules == "none" else print(rules)
"""
APPROVED = json.dumps({"name": "release", "protection_rules": [
    {"id": 1, "type": "branch_policy"},
    {"id": 2, "type": "required_reviewers", "prevent_self_review": False,
     "reviewers": [{"type": "User", "reviewer": {"login": "o"}}]}]})


class Run:
    """Runs the `run:` steps of the workflow in order. A checkout is a copy of this repository; no other action runs."""

    def __init__(self, tmp: Path, key: Ed25519PrivateKey, rules: str = APPROVED, commit: str = "a" * 40):
        self.tmp, self.outputs, self.commit = tmp, {}, commit
        tools = tmp / "tools"
        tools.mkdir()
        _tool(tools, "aws", AWS)
        _tool(tools, "gh", GH)
        _tool(tools, "pip", "")
        _tool(tools, "python", f"import os, sys\nos.execv({sys.executable!r}, [{sys.executable!r}, *sys.argv[1:]])")
        (tmp / "kms.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()))
        self.calls = tmp / "calls"
        self.calls.touch()
        self.vars = {"AWS_SIGN_ROLE_ARN": "arn:role", "RELEASE_TRUSTED_KEY": _der(key)}
        self.env = {"PATH": f"{tools}:{os.environ['PATH']}", "HOME": str(tmp), "KMS_KEY": str(tmp / "kms.pem"),
                    "CALLS": str(self.calls), "RULES": rules,
                    "GITHUB_REPOSITORY": "o/r", "GITHUB_REF": "refs/heads/main", "MODEL_PROVIDER": "scripted",
                    "GITHUB_STEP_SUMMARY": str(tmp / "summary.md"),
                    "GITHUB_SERVER_URL": "https://github.com"}

    def value(self, text: str) -> str:
        def one(match: re.Match) -> str:
            what = match.group(1).strip()
            if what == "inputs.commit":
                return self.commit
            if what == "inputs.pin_model":
                return "false"
            if what == "github.token":
                return "t"
            if kind := re.fullmatch(r"vars\.(\w+)", what):
                return self.vars[kind.group(1)]
            if kind := re.fullmatch(r"(?:needs|steps)\.(\w+)\.outputs\.(\w+)", what):
                return self.outputs[kind.group(1)][kind.group(2)]
            raise AssertionError(f"the test does not know {what}")
        return re.sub(r"\$\{\{(.+?)\}\}", one, str(text))

    def job(self, name: str) -> subprocess.CompletedProcess:
        job, work = JOBS[name], self.tmp / name
        work.mkdir()
        (work / "temp").mkdir()
        done = None
        for step in job["steps"]:
            if "checkout" in step.get("uses", ""):
                target = work / step.get("with", {}).get("path", "")
                for part in ("services", "manifests", "policy"):
                    shutil.copytree(ROOT / part, target / part, ignore=shutil.ignore_patterns("__pycache__"))
                shutil.copy(ROOT / "requirements.lock", target)
            assert step.get("if") in (None, "inputs.pin_model"), "the test does not know this condition"
            if "run" not in step or "if" in step:                    # value() says that pin_model is off
                continue
            out = work / "out"
            out.write_text("")
            env = {**self.env, "RUNNER_TEMP": str(work / "temp"), "GITHUB_OUTPUT": str(out),
                   **{k: self.value(v) for k, v in {**job.get("env", {}), **step.get("env", {})}.items()}}
            done = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=work / step.get("working-directory", ""),
                                  env=env, capture_output=True, text=True, check=False)
            if done.returncode:
                return done
            if "id" in step:
                self.outputs[step["id"]] = dict(line.split("=", 1) for line in out.read_text().splitlines())
        self.outputs[name] = {k: self.value(v) for k, v in job.get("outputs", {}).items()}
        return done


def test_the_workflow_signs_a_commit(tmp_path, manifests):
    key = Ed25519PrivateKey.generate()
    run = Run(tmp_path, key)
    for name in JOBS:
        done = run.job(name)
        assert done.returncode == 0, f"{name}: {done.stdout[-1500:]}{done.stderr[-1500:]}"
    assert len(run.calls.read_text().splitlines()) == 1 + len(cards.AGENTS)
    signed = tmp_path / "finish" / "signing" / "signed"
    assert {str(p.relative_to(signed)) for p in signed.rglob("*") if p.is_file()} == {
        "release.json", "release.json.sig", "release-signing.pub", "ai-bom.cdx.json",
        *(f"agent-cards/{n}.json" for n in cards.AGENTS)}
    shutil.copytree(signed, manifests, dirs_exist_ok=True)       # what the person does with the download
    assert integrity.verify_all() == [] and integrity.key_id(key.public_key()) == integrity.status()["key_id"]
    assert "a" * 40 in (tmp_path / "summary.md").read_text()


def test_the_commits_code_runs_after_the_signed_files_are_handed_out():
    """B-267: it ran between the check of the signatures and the upload, so it could have put other files there."""
    steps = JOBS["finish"]["steps"]
    [upload] = [n for n, s in enumerate(steps) if "upload-artifact" in s.get("uses", "")]
    theirs = [n for n, s in enumerate(steps) if s.get("working-directory") == "commit"]
    assert steps[upload]["with"]["path"] == "signing/signed" and steps[upload - 1]["run"].endswith("finish\n")
    assert theirs == [upload + 1] and theirs[0] == len(steps) - 1


def _cache(name: str) -> set[str | None]:
    """What each job of a workflow may do with GitHub's cache. A job's own setting counts before the workflow's."""
    workflow = yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))
    return {job.get("cache-mode", workflow.get("cache-mode")) for job in workflow["jobs"].values()}


def test_a_commit_that_may_not_be_merged_never_gets_the_cache():
    """B-307: "build" and "finish" run its code in a run on main, whose cache the tests and the red team read."""
    assert _cache("sign-release.yml") == {"none"}
    assert _cache("red-team.yml") == {"read"}   # hundreds of packages of others, and nothing they need to leave there


@pytest.mark.parametrize("words", [["build", "--out", "/tmp/x"], ["messages", "--summary", "/tmp/x"],
                                   ["finish", "--signatures", "/etc/passwd"], ["finish", "../elsewhere"]])
def test_no_step_can_be_sent_to_another_file(words):
    """B-266: the steps took the paths of their files from the command line, so they read and wrote wherever it said."""
    with pytest.raises(SystemExit) as stopped:
        release_signing.main(words)
    assert stopped.value.code == 2                               # argparse: no such argument


@pytest.mark.parametrize("rules", ["none", '{"protection_rules": []}',
                                   '{"protection_rules": [{"type": "branch_policy"}]}',
                                   '{"protection_rules": [{"type": "required_reviewers", "reviewers": []}]}'])
def test_nothing_is_signed_when_nobody_has_to_approve(tmp_path, rules):
    """GitHub makes an environment that a workflow names and nobody has set up: without any protection."""
    run = Run(tmp_path, Ed25519PrivateKey.generate(), rules)
    run.outputs["build"] = {"release": "{}"}
    done = run.job("check")
    assert done.returncode and "environment" in done.stdout + done.stderr
    assert JOBS["sign"]["needs"] == "check"


@pytest.mark.parametrize("commit", ["main", "a" * 39, "a" * 40 + "\n", "$(touch owned)", "refs/pull/1/merge"])
def test_only_a_full_commit_id_is_built(tmp_path, commit):
    run = Run(tmp_path, Ed25519PrivateKey.generate(), commit=commit)
    first = JOBS["build"]["steps"][0]
    assert "uses" not in first                                   # looked at before anything is checked out
    assert run.job("build").returncode and not (tmp_path / "build" / "services").exists()


def test_the_wrong_key_makes_no_release(tmp_path):
    run = Run(tmp_path, Ed25519PrivateKey.generate())
    run.vars["RELEASE_TRUSTED_KEY"] = _der(Ed25519PrivateKey.generate())
    for name in ("build", "check", "sign"):
        assert run.job(name).returncode == 0
    done = run.job("finish")
    assert done.returncode and "signature" in done.stdout + done.stderr


def test_the_job_that_may_sign_runs_none_of_our_code():
    assert WORKFLOW["permissions"] == {} and list(WORKFLOW[True]) == ["workflow_dispatch"]   # YAML reads `on` as true
    assert [name for name, job in JOBS.items() if "id-token" in job["permissions"]] == ["sign"]
    sign = JOBS["sign"]
    assert sign["permissions"] == {"id-token": "write"} and sign["environment"] == "release"
    uses = [s["uses"] for s in sign["steps"] if "uses" in s]
    assert len(uses) == 1 and uses[0].startswith("aws-actions/configure-aws-credentials@")
    assert not re.search(r"python|pip|npm|curl|git ", " ".join(s.get("run", "") for s in sign["steps"]))
    for name, job in JOBS.items():
        for step in job["steps"]:
            assert "${{" not in step.get("run", ""), f"{name}: a value put into the text of a script"
            assert "uses" not in step or re.search(r"@[0-9a-f]{40}$", step["uses"])
            if "checkout" in step.get("uses", ""):
                assert step["with"]["persist-credentials"] is False
                theirs = step["with"].get("ref") == "${{ inputs.commit }}"
                assert theirs == (name == "build" or step["with"].get("path") == "commit"), name


# ------------------------------------------------------------------ AWS: who may use the key

def _block(file: str, start: str) -> str:
    text = (ROOT / "infra" / file).read_text(encoding="utf-8")
    return text.split(start, 1)[1].split("\n}\n", 1)[0]


def test_only_the_approved_workflow_gets_the_signing_role():
    """B-204: every job on main that asked GitHub for a token could take the role."""
    role = _block("persistent/github_oidc.tf", 'resource "aws_iam_role" "github_sign"')
    assert "data.aws_iam_policy_document.github_sign_trust.json" in role
    trust = _block("persistent/github_oidc.tf", 'data "aws_iam_policy_document" "github_sign_trust"')
    wanted = {"aud": '"sts.amazonaws.com"', "sub": '"repo:${local.github_subject_repository}:environment:release"',
              "ref": '"refs/heads/main"',
              "job_workflow_ref": '"${var.github_repository}/.github/workflows/sign-release.yml@refs/heads/main"'}
    for claim, value in wanted.items():
        found = re.search(rf'test\s*= "StringEquals"\s*variable = "token\.actions\.githubusercontent\.com:{claim}"\s*'
                          rf'values\s*= \[{re.escape(value)}\]', trust)
        assert found, claim
    assert trust.count("condition {") == len(wanted)


def test_the_key_itself_says_who_may_sign():
    """Without a policy of its own, every administrator's login could sign too, the one on the PC included."""
    key = _block("persistent/kms.tf", 'resource "aws_kms_key" "release_signing"')
    assert "data.aws_iam_policy_document.release_signing.json" in key
    policy = _block("persistent/kms.tf", 'data "aws_iam_policy_document" "release_signing"')
    owner, signer = policy.split("statement {")[1:]
    assert not re.search(r'"kms:(\*|Sign|Create\*|CreateGrant)"', owner) and '"kms:PutKeyPolicy"' in owner
    assert "aws_iam_role.github_sign.arn" in signer
    assert re.findall(r'"kms:\w+"', signer.split("condition")[0]) == ['"kms:Sign"']
    assert '"ED25519_SHA_512"' in signer and '"RAW"' in signer


# ------------------------------------------------------------------ the cluster: which images may run

def _policies() -> dict[str, dict]:
    helm = shutil.which("helm")
    if not helm:
        pytest.skip("helm is not installed")
    out = subprocess.run([helm, "template", "p", str(ROOT / "deploy/policies"), "--set",
                          "thirdPartyImages={docker.io/x@sha256:1}"], capture_output=True, text=True, check=True).stdout
    return {d["kind"]: d for d in yaml.safe_load_all(out) if d}


def test_every_container_of_a_pod_is_checked():
    """B-206: `kubectl debug` put any image at all into a running pod, because that request has a name of its own."""
    found = _policies()
    for kind in ("ValidatingAdmissionPolicy", "ImageValidatingPolicy"):
        spec = found[kind]["spec"]
        for rule in spec["matchConstraints"]["resourceRules"]:
            assert set(rule["resources"]) == {"pods", "pods/ephemeralcontainers"}, kind
        said = json.dumps([spec.get("variables", []), spec["validations"]])
        for part in ("containers", "initContainers", "ephemeralContainers"):
            assert re.search(rf"(object\.spec|images)\.\??{part}\b", said), (kind, part)
        assert spec["failurePolicy"] == "Fail"


def test_only_pods_are_checked_because_only_they_are_tried_again():
    """B-289: twelve checks at once took more than 15 seconds after Kyverno's start. A refused Deployment is gone until
    somebody repeats the start. A refused pod is made again by its Deployment."""
    spec = _policies()["ImageValidatingPolicy"]["spec"]
    # An empty list and not nothing: without the list Kyverno takes all of them.
    assert spec["autogen"] == {"podControllers": {"controllers": []}}
    assert spec["webhookConfiguration"]["timeoutSeconds"] == 30


def test_only_the_charts_own_images_may_run():
    """B-206: every image with a digest could run, whoever made it. Only our own was asked for a signature."""
    rules = json.dumps(_policies()["ValidatingAdmissionPolicy"]["spec"])
    assert "docker.io/x@sha256:1" in rules and "zta/app@'" in rules and "@sha256:[0-9a-f]{64}$" in rules
    terraform = (ROOT / "infra/session/kyverno.tf").read_text(encoding="utf-8")
    assert re.search(r"thirdPartyImages = values\(yamldecode\(file\(.*deploy/chart/values\.yaml.*\)\)\.images\)",
                     terraform)
    named = set(yaml.safe_load((ROOT / "deploy/chart/values.yaml").read_text(encoding="utf-8"))["images"].values())
    chart = _rendered_chart("--set", "webResearch.enabled=true", "--set", "vault.unsealKey=k",
                            "--set", "model.fallbackModel=m")
    used = {c["image"] for spec in _pods(chart).values() for c in spec["containers"] + spec.get("initContainers", [])}
    assert {i for i in used if "/zta/app@" not in i} <= named
