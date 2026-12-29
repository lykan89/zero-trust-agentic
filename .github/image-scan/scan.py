"""Looks for known holes in the images of others that we run: Postgres, Redis, OPA, Vault, Keycloak and the rest
(docs/code-scanning.md, part 4). Prints a table for the run's page. Fails when an image has a critical hole that a newer
version fixes, unless accepted.yaml names it with a reason. The high ones are only counted: they are mostly in the
images' own operating system, and only the maker of an image can publish a new one."""
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NAMED_IN = ("deploy/chart/values.yaml", "deploy/log-shipper/values.yaml")
PINNED = r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}"


def images() -> list[str]:
    return sorted({name for file in NAMED_IN
                   for name in re.findall(PINNED, (ROOT / file).read_text(encoding="utf-8"))})


def scan(image: str) -> dict:
    """Trivy's report about one image, read straight from its registry: the one for ARM, which our machines on AWS are
    (infra/session). The Trivy is the one that ci.yml uses."""
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    trivy = next(name for name in re.findall(PINNED, ci) if name.startswith("aquasec/trivy:"))
    done = subprocess.run(
        ["docker", "run", "--rm", "-v", "trivy-cache:/root/.cache/trivy", "-v", f"{HERE}:/scan:ro", trivy, "image",
         "--quiet", "--image-src", "remote", "--platform", "linux/arm64", "--scanners", "vuln",
         "--severity", "HIGH,CRITICAL", "--ignore-unfixed", "--ignorefile", "/scan/accepted.yaml",
         "--format", "json", image],
        capture_output=True, text=True, check=False)
    if done.returncode:
        raise SystemExit(f"{image}: Trivy did not work: {done.stderr[-2000:]}")
    return json.loads(done.stdout)


def main() -> int:
    names = images()
    if not names:
        raise SystemExit(f"No images found in {', '.join(NAMED_IN)}")
    print("| Image | Critical | High |\n| --- | --- | --- |")
    critical = []
    for image in names:
        results = scan(image).get("Results")
        if not results:
            raise SystemExit(f"{image}: Trivy gave no result")
        found = [v for result in results for v in result.get("Vulnerabilities") or ()]
        count = {level: len({v["VulnerabilityID"] for v in found if v["Severity"] == level})
                 for level in ("CRITICAL", "HIGH")}
        print(f"| {image.split('@')[0]} | {count['CRITICAL']} | {count['HIGH']} |")
        critical += [f"- {image.split('@')[0]}: {v['VulnerabilityID']} in {v['PkgName']} {v['InstalledVersion']}, "
                     f"fixed in {v['FixedVersion']}" for v in found if v["Severity"] == "CRITICAL"]
    if critical:
        print("\nCritical, with a fix. Take a newer image, or accept it with a reason in "
              ".github/image-scan/accepted.yaml:\n")
        print("\n".join(sorted(set(critical))))
    return 1 if critical else 0


if __name__ == "__main__":
    sys.exit(main())
