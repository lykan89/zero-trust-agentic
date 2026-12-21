"""The code sandbox as an AWS Lambda function (cloud; services/sandbox.py with SANDBOX_BACKEND=lambda).

Deployed by infra/session/sandbox.tf as a zip signed by AWS Signer; Lambda refuses any zip not signed by the
project's signing profile. The function itself has no permissions, runs in a subnet with no route out and a
security group with no outbound rule, so a program has no network, not even DNS, and no AWS credentials worth
anything (the execution role may only manage the function's network interface).

Each call runs the program as a separate `python -I -` process in a fresh, empty directory under /tmp that is
deleted afterwards (a warm Lambda environment is reused between calls), with no environment variables, a CPU and
file-size limit, and a wall-clock timeout. Only the first max_output bytes of what it printed come back.
Standard library only: this file must not import the app.
"""
from __future__ import annotations

import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile

MAX_CODE = 10_000
HARD_TIMEOUT = 60


def _limits(seconds: int):
    # The CPU limit is a backstop one second above the wall-clock timeout, so the timeout normally fires first.
    def apply() -> None:
        resource.setrlimit(resource.RLIMIT_CPU, (seconds + 1, seconds + 2))
        resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        os.setsid()
    return apply


def run(code: str, timeout: int = 10, max_output: int = 16_384) -> dict:
    if not isinstance(code, str) or len(code) > MAX_CODE:
        return {"exit_code": 2, "output": f"Refused: the program must be text of at most {MAX_CODE} characters.",
                "timed_out": False}
    timeout = max(1, min(int(timeout), HARD_TIMEOUT))
    workdir = tempfile.mkdtemp(prefix="run-", dir="/tmp")
    try:
        proc = subprocess.Popen([sys.executable, "-I", "-"], cwd=workdir, env={"PYTHONDONTWRITEBYTECODE": "1"},
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                preexec_fn=_limits(timeout))
        try:
            out, _ = proc.communicate(code.encode(), timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, 9)
            out, _ = proc.communicate()
            timed_out = True
        # Stopped by the CPU limit instead (a busy loop can hit it a moment before the wall clock): same outcome.
        if proc.returncode in (-signal.SIGXCPU, -signal.SIGKILL):
            timed_out = True
        exit_code = 137 if timed_out else (proc.returncode if proc.returncode >= 0 else 128 - proc.returncode)
        return {"exit_code": exit_code, "output": out[:max_output].decode("utf-8", "replace"),
                "timed_out": timed_out}
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def handler(event, context):   # noqa: ARG001 - Lambda's signature
    event = event or {}
    return run(event.get("code", ""), event.get("timeout", 10), event.get("max_output", 16_384))
