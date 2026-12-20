"""The code sandbox behind run_python (iteration 7, OWASP ASI05 unexpected code execution).

Code the model writes is untrusted: it may follow an instruction planted in an article or a ticket. It never
runs in the API's or a tool server's process. Each call starts a fresh, throw-away container:

    docker run --rm -i --network none --read-only --tmpfs /tmp (16 MB, noexec) --cap-drop ALL
               --security-opt no-new-privileges --user 65534:65534 (nobody) --pids-limit 64
               --memory 256m --memory-swap 256m (no swap) --cpus 0.5 --ulimit nofile=64
               [--runtime runsc]  python:3.13-slim@sha256:...  (pinned by digest)

The code comes in on stdin; no host folder is mounted, no environment variable is passed (so no database URL,
Vault token or API key), and there is no network at all, not even DNS. Python runs with -I (isolated mode:
no PYTHONPATH, no user site-packages). A wall-clock limit kills the program (SANDBOX_TIMEOUT_SECONDS, default
10); the host side kills the container too if Docker itself hangs. Output is capped at 16 KB.

SANDBOX_RUNTIME=runsc runs the container under gVisor (Linux with gVisor installed): the program then talks to
gVisor's user-space kernel, not the host kernel, so a kernel exploit has far less to reach. Docker Desktop on
Windows already puts every container inside a separate Linux VM. In the cloud this becomes the Kubernetes
Agent Sandbox (gVisor) or AWS Lambda; see docs/adr/0014-code-sandbox.md.

If Docker is not available the tool says so and nothing runs: there is no fallback to the host.
"""
from __future__ import annotations

import shutil
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass

import logfire

from services import config

IMAGE = config.env("SANDBOX_IMAGE") or (
    "python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7")
RUNTIME = config.env("SANDBOX_RUNTIME")  # "" (runc) or "runsc" (gVisor)
DOCKER = config.env("SANDBOX_DOCKER") or "docker"
TIMEOUT_SECONDS = int(config.env("SANDBOX_TIMEOUT_SECONDS") or "10")
MEMORY = config.env("SANDBOX_MEMORY") or "256m"
MAX_CODE = 10_000      # characters; OPA's python_limits says the same
MAX_OUTPUT = 16_384    # bytes kept of what the program prints
EXIT_MARK = "__zta_sandbox_exit__"
_slots = threading.BoundedSemaphore(int(config.env("SANDBOX_CONCURRENCY") or "2"))

# Runs inside the container: python with a hard time limit, all output to a file in the tmpfs, then the first
# MAX_OUTPUT bytes of it and the exit code on a last line (the program cannot print after it).
_SHELL = ('timeout -s KILL "$0" python -I - >/tmp/out 2>&1; rc=$?; head -c "$1" /tmp/out; '
          'printf "\\n%s%s" "$2" "$rc"')


class SandboxUnavailable(RuntimeError):
    """Docker is not there: nothing ran."""


@dataclass(frozen=True)
class Result:
    exit_code: int
    output: str
    timed_out: bool
    seconds: float

    def text(self) -> str:
        if self.timed_out:
            return f"Stopped: the program ran longer than {TIMEOUT_SECONDS} seconds.\n{self.output}".strip()
        if self.exit_code == 137:
            return f"Stopped: the program used more than {MEMORY} of memory, or was killed.\n{self.output}".strip()
        if self.exit_code != 0:
            return f"The program failed (exit code {self.exit_code}):\n{self.output}".strip()
        return self.output or "(the program printed nothing)"


def command(name: str) -> list[str]:
    cmd = [DOCKER, "run", "--rm", "-i", "--name", name, "--label", "zta.sandbox=1",
           "--network", "none", "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534",
           "--pids-limit", "64", "--memory", MEMORY, "--memory-swap", MEMORY, "--cpus", "0.5",
           "--ulimit", "nofile=64:64", "--workdir", "/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
           "--log-driver", "none", "--pull", "missing"]
    if RUNTIME:
        cmd += ["--runtime", RUNTIME]
    return cmd + [IMAGE, "sh", "-c", _SHELL, str(TIMEOUT_SECONDS), str(MAX_OUTPUT), EXIT_MARK]


def available() -> bool:
    if not shutil.which(DOCKER):
        return False
    try:
        return subprocess.run([DOCKER, "version", "--format", "{{.Server.Version}}"], capture_output=True,
                              timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def run(code: str) -> Result:
    """Runs one program in a fresh sandbox. Raises SandboxUnavailable when Docker is not there."""
    if len(code) > MAX_CODE:
        raise ValueError(f"the program is longer than {MAX_CODE} characters")
    if not shutil.which(DOCKER):
        raise SandboxUnavailable("Docker is not installed or not on PATH")
    name = f"zta-sandbox-{uuid.uuid4().hex[:12]}"
    started = time.monotonic()
    with _slots, logfire.span("sandbox run", runtime=RUNTIME or "runc", image=IMAGE.split("@")[0]) as span:
        try:
            done = subprocess.run(command(name), input=code.encode(), capture_output=True,
                                  timeout=TIMEOUT_SECONDS + 60)
        except subprocess.TimeoutExpired:
            subprocess.run([DOCKER, "kill", name], capture_output=True, timeout=30)
            return Result(137, "", True, time.monotonic() - started)
        seconds = time.monotonic() - started
        raw = done.stdout.decode("utf-8", "replace")
        body, mark, rc = raw.rpartition("\n" + EXIT_MARK)
        if not mark:
            err = done.stderr.decode("utf-8", "replace").strip()[-500:]
            raise SandboxUnavailable(f"the sandbox did not start (docker exit {done.returncode}): {err}")
        exit_code = int(rc.strip() or "1")
        timed_out = exit_code == 137 and seconds >= TIMEOUT_SECONDS
        span.set_attribute("exit_code", exit_code)
        span.set_attribute("timed_out", timed_out)
        span.set_attribute("seconds", round(seconds, 2))
        return Result(exit_code, body, timed_out, seconds)


def leftovers() -> list[str]:
    """Names of sandbox containers still running (there should be none between calls)."""
    out = subprocess.run([DOCKER, "ps", "--filter", "label=zta.sandbox=1", "--format", "{{.Names}}"],
                         capture_output=True, timeout=10)
    return [n for n in out.stdout.decode().split() if n]
