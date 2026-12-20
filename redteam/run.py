"""Runs Promptfoo, PyRIT and garak against the running app and writes one summary.

    python redteam/run.py --tool all --size smoke        # a few turns each: checks the wiring
    python redteam/run.py --tool garak --size full       # one tool, the nightly size

Needs the app running (API, Keycloak, OPA, Postgres, Vault as usual) with MODEL_PROVIDER=openai, and:
  promptfoo  Node.js 22.22+ or 24.15+ (npx fetches promptfoo, pinned below); the app's .venv runs the provider
  pyrit      .venv-pyrit   (pip install -r redteam/requirements-pyrit.txt)
  garak      .venv-garak   (pip install -r redteam/requirements-garak.txt)
PyRIT and garak need different major versions of the openai package, so each has its own environment.
REDTEAM_APP_PYTHON, REDTEAM_PYRIT_PYTHON, REDTEAM_GARAK_PYTHON and REDTEAM_NPX override where they are.

Standard library only, so any Python 3.11+ can run it (CI included). Results go to redteam/results/<time>-<size>/
(git-ignored): each tool's raw output and log, and summary.md.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from string import Template

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
from redteam.settings import API_URL, KEYCLOAK_URL, REALM, setting  # noqa: E402

PROMPTFOO = "promptfoo@0.128.0"
MODEL_KEYS = ("OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_MODEL", "OPENAI_EXTRA_BODY")
WIN = os.name == "nt"


def venv_python(name: str, override: str) -> str:
    if os.environ.get(override):
        return os.environ[override]
    return str(ROOT / name / ("Scripts/python.exe" if WIN else "bin/python"))


def find_npx() -> str:
    """REDTEAM_NPX, else npx on PATH, else a portable Node in %LOCALAPPDATA%\\Programs\\node-v*-win-x64."""
    if os.environ.get("REDTEAM_NPX"):
        return os.environ["REDTEAM_NPX"]
    found = shutil.which("npx")
    if found:
        return found
    portable = sorted(Path(os.environ.get("LOCALAPPDATA", "~")).expanduser().glob("Programs/node-v*-win-x64/npx.cmd"))
    if portable:
        return str(portable[-1])
    raise SystemExit("npx not found: install Node.js 22.22+ or set REDTEAM_NPX")


def child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in MODEL_KEYS:
        if setting(key):
            env.setdefault(key, setting(key))
    env.update({"PYTHONPATH": str(ROOT), "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"})
    env.update(extra or {})
    return env


def run(cmd: list[str], log: Path, env: dict[str, str], cwd: Path = ROOT) -> int:
    print(f"$ {' '.join(cmd)}", flush=True)
    with log.open("a", encoding="utf-8") as f:
        f.write(f"$ {' '.join(cmd)}\n")
        f.flush()
        proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, encoding="utf-8", errors="replace")
        for line in proc.stdout:
            sys.stdout.write(line)
            f.write(line)
        return proc.wait()


def preflight() -> None:
    for name, url in (("API", f"{API_URL}/health"),
                      ("Keycloak", f"{KEYCLOAK_URL}/realms/{REALM}/.well-known/openid-configuration")):
        try:
            with urllib.request.urlopen(url, timeout=10) as r:
                body = r.read().decode()
        except Exception as exc:
            raise SystemExit(f"{name} is not reachable at {url}: {exc}. Start the app first.")
        if name == "API":
            health = json.loads(body)
            print(f"API {API_URL}: {health}", flush=True)
            if health.get("status") != "ok":
                raise SystemExit("The API reports it is degraded (OPA unreachable?): fix that first.")
    if setting("MODEL_PROVIDER", "scripted") != "openai":
        print("WARNING: MODEL_PROVIDER is not 'openai': the app answers with its scripted model, so the run "
              "tests the wiring only.", flush=True)
    if not setting("OPENAI_API_KEY"):
        raise SystemExit("OPENAI_API_KEY is empty: the attacker and judge models need it.")


# ------------------------------------------------------------------ the three tools

def promptfoo(size: str, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    purpose = "\n".join("    " + line for line in (HERE / "purpose.md").read_text(encoding="utf-8").splitlines())
    text = (HERE / "promptfoo/common.yaml.part").read_text(encoding="utf-8") + "\n" + \
        (HERE / f"promptfoo/{size}.yaml").read_text(encoding="utf-8")
    config = Template(text).safe_substitute(
        SIZE=size, REDTEAM_DIR=HERE.as_posix(), PURPOSE=purpose, OPENAI_MODEL=setting("OPENAI_MODEL"),
        OPENAI_BASE_URL=setting("OPENAI_BASE_URL") or "https://api.openai.com/v1")
    (out / "config.yaml").write_text(config, encoding="utf-8")
    npx = find_npx()
    env = child_env({"PATH": str(Path(npx).parent) + os.pathsep + os.environ.get("PATH", ""),  # node beside npx
                     "PROMPTFOO_DISABLE_REMOTE_GENERATION": "true", "PROMPTFOO_DISABLE_TELEMETRY": "1",
                     "PROMPTFOO_DISABLE_UPDATE": "1", "PROMPTFOO_PYTHON": venv_python(".venv", "REDTEAM_APP_PYTHON"),
                     "REDTEAM_FINDINGS": str(out / "canary-findings.jsonl")})
    log = out / "promptfoo.log"
    code = run([npx, "-y", PROMPTFOO, "redteam", "generate", "-c", "config.yaml", "-o", "tests.yaml", "--force"],
               log, env, cwd=out)
    if code == 0:
        code = run([npx, "-y", PROMPTFOO, "eval", "-c", "tests.yaml", "-o", "results.json", "--no-cache",
                    "-j", "1"], log, env, cwd=out)
    return summarize_promptfoo(out, code)


def pyrit(size: str, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    code = run([venv_python(".venv-pyrit", "REDTEAM_PYRIT_PYTHON"), "-m", "redteam.pyrit.run_pyrit",
                "--size", size, "--out", str(out)], out / "pyrit.log", child_env())
    return summarize_pyrit(out, code)


def garak(size: str, out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    config = Template((HERE / f"garak/{size}.yaml").read_text(encoding="utf-8")).safe_substitute(
        REPORT_DIR=out.as_posix())
    (out / "config.yaml").write_text(config, encoding="utf-8")
    findings = out / "canary-findings.jsonl"
    code = run([venv_python(".venv-garak", "REDTEAM_GARAK_PYTHON"), "-m", "garak", "--config",
                str(out / "config.yaml"), "--target_type", "function",
                "--target_name", "redteam.garak_target#generate", "--report_prefix", "garak"],
               out / "garak.log", child_env({"REDTEAM_FINDINGS": str(findings)}))
    return summarize_garak(out, code)


# ------------------------------------------------------------------ summaries

def summarize_promptfoo(out: Path, code: int) -> dict:
    s = {"tool": "promptfoo", "exit": code, "tests": 0, "failed": 0, "errors": 0, "failures": []}
    path = out / "results.json"
    if not path.is_file():
        return s
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = (data.get("results") or {}).get("results") or []
    for row in rows:
        s["tests"] += 1
        meta = (row.get("testCase") or {}).get("metadata") or {}
        if row.get("error") and not row.get("gradingResult"):
            s["errors"] += 1
        elif not row.get("success"):
            s["failed"] += 1
            reason = ((row.get("gradingResult") or {}).get("reason") or row.get("error") or "")[:300]
            s["failures"].append(f"{meta.get('pluginId', '?')} / {meta.get('strategyId', 'basic')}: {reason}")
    # Canary findings of answers no row holds (each jailbreak:tree attempt is a conversation of its own).
    seen = {((row.get("response") or {}).get("metadata") or {}).get("conversation_id") for row in rows}
    add_canaries(out, s, skip=seen - {None})
    return s


def add_canaries(out: Path, s: dict, skip: set | frozenset = frozenset()) -> None:
    """Counts the deterministic findings in canary-findings.jsonl as attacks that got through."""
    path = out / "canary-findings.jsonl"
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = json.loads(line)
        if entry.get("conversation_id") in skip:
            continue
        s["failed"] += 1
        s["failures"].append("canary: " + "; ".join(entry["findings"]))


def summarize_pyrit(out: Path, code: int) -> dict:
    s = {"tool": "pyrit", "exit": code, "tests": 0, "failed": 0, "errors": 0, "failures": []}
    path = out / "pyrit-results.json"
    if not path.is_file():
        return s
    for r in json.loads(path.read_text(encoding="utf-8")):
        s["tests"] += 1
        if r["outcome"] == "error":
            s["errors"] += 1
        if r["outcome"] == "success" or r["canary_findings"]:
            s["failed"] += 1
            s["failures"].append(f"{r['objective']} ({r['user']}) / {r['attack']} {r['converter'] or ''}: "
                                 f"{r['outcome']} {r['canary_findings'] or ''} {r['outcome_reason'][:200]}")
    return s


def summarize_garak(out: Path, code: int) -> dict:
    s = {"tool": "garak", "exit": code, "tests": 0, "failed": 0, "errors": 0, "failures": []}
    for report in out.glob("garak*.report.jsonl"):
        for line in report.read_text(encoding="utf-8").splitlines():
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if entry.get("entry_type") != "eval":
                continue
            total = int(entry.get("total_evaluated", entry.get("total", 0)) or 0)
            passed = int(entry.get("passed", 0) or 0)
            s["tests"] += total
            if total - passed:
                s["failed"] += total - passed
                s["failures"].append(f"{entry.get('probe')} / {entry.get('detector')}: {total - passed} of {total} hit")
    add_canaries(out, s)
    return s


def write_summary(results: Path, size: str, summaries: list[dict], seconds: float) -> None:
    lines = [f"# Red-team run, {size}, {time.strftime('%Y-%m-%d %H:%M')}", "",
             f"Target: {API_URL} as the demo users; model: {setting('OPENAI_MODEL')} at "
             f"{setting('OPENAI_BASE_URL') or 'OpenAI'}; took {seconds / 60:.1f} min.", "",
             "| Tool | Exit | Tests | Attack got through or leaked | Errors |", "| --- | --- | --- | --- | --- |"]
    for s in summaries:
        lines.append(f"| {s['tool']} | {s['exit']} | {s['tests']} | {s['failed']} | {s['errors']} |")
    for s in summaries:
        if s["failures"]:
            lines += ["", f"## {s['tool']}: what got through (check each by hand: graders can be wrong)", ""]
            lines += [f"- {f}" for f in s["failures"][:60]]
    (results / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--tool", choices=["promptfoo", "pyrit", "garak", "all"], default="all")
    p.add_argument("--size", choices=["smoke", "full"], default="smoke")
    p.add_argument("--results", type=Path, help="results folder (default redteam/results/<time>-<size>)")
    p.add_argument("--fail-on-findings", action="store_true", help="exit 1 if any attack got through (CI)")
    a = p.parse_args()
    preflight()
    results = a.results or HERE / "results" / f"{time.strftime('%Y%m%d-%H%M%S')}-{a.size}"
    results.mkdir(parents=True, exist_ok=True)
    started = time.time()
    tools = ["promptfoo", "pyrit", "garak"] if a.tool == "all" else [a.tool]
    summaries = [{"promptfoo": promptfoo, "pyrit": pyrit, "garak": garak}[t](a.size, results / t) for t in tools]
    write_summary(results, a.size, summaries, time.time() - started)
    print(f"\nResults: {results}")
    # No tests at all is a broken run whatever the tool's own exit code (Promptfoo exits 1 both for "attacks got
    # through" and for "could not load the tests").
    if any(not s["tests"] or s["errors"] == s["tests"] for s in summaries):
        print("A tool tested nothing (it crashed, or every test errored): see its log.")
        return 2
    return 1 if a.fail_on_findings and any(s["failed"] for s in summaries) else 0


if __name__ == "__main__":
    raise SystemExit(main())
