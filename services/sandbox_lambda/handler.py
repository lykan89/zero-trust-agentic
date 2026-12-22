"""The code sandbox as an AWS Lambda function (cloud; services/sandbox.py with SANDBOX_BACKEND=lambda).

Deployed by infra/persistent/sandbox.tf as a zip signed by AWS Signer; Lambda refuses any zip not signed by the
project's signing profile. The function itself has no permissions, runs in a subnet with no route out and a
security group with no outbound rule, so a program has no network, not even DNS. The execution role's keys open
nothing for a program that finds them: IAM denies whatever comes from inside the function (sandbox.tf).

Each call runs the program as a separate `python -I -` process in a fresh, empty directory under /tmp, with no
environment variables, a CPU and file-size limit, and a wall-clock timeout. Only the first max_output bytes of
what it printed come back.

Lambda reuses a warm environment for later calls. Two things keep one run away from the next:
- an environment only ever serves one person: the function is created with tenant isolation and services/sandbox.py
  sends one tenant id per person, or, in an account without that mode, every person has their own function;
- after each run every process the program left behind is killed (also one that moved to its own session) and
  /tmp is emptied. If a process survives that, the function exits: Lambda discards the environment and the
  caller gets an error.
The program runs as the same user as this function, so the function also closes its own /proc entries to it where the
kernel lets it. AWS Lambda refuses both prctl calls used here (B-58): there the /proc entries stay readable, and a
program's orphans go to process 1 instead of to us, so we look for them among all processes of our user.
Standard library only: this file must not import the app.
"""
from __future__ import annotations

import ctypes
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time

MAX_CODE = 10_000
HARD_TIMEOUT = 60
SCRATCH = "/tmp"
PR_SET_DUMPABLE, PR_SET_CHILD_SUBREAPER = 4, 36   # linux/prctl.h


def _prctl(option: int, value: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(option, ctypes.c_ulong(value), 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl failed")


def _processes() -> dict[int, dict[str, str]]:
    """Every process we can see, with the fields of its /proc/<pid>/status."""
    found = {}
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                with open(f"/proc/{name}/status", encoding="utf-8", errors="replace") as f:
                    found[int(name)] = {key: value.strip() for key, _, value in (line.partition(":") for line in f)}
            except OSError:
                continue   # ended while we looked
    return found


def descendants() -> set[int]:
    """Every process below this one, zombies included."""
    parents = {pid: int(status["PPid"]) for pid, status in _processes().items()}
    found: set[int] = set()
    level = {os.getpid()}
    while level:
        level = {pid for pid, parent in parents.items() if parent in level} - found
        found |= level
    return found


def running_as_us() -> set[int]:
    """Every process of our user, wherever it hangs in the tree. Zombies are left out: process 1 collects them."""
    return {pid for pid, status in _processes().items()
            if int(status["Uid"].split()[0]) == os.getuid() and status["State"][0] not in "ZX"}


def _look_for_leftovers():
    """How to find what a program leaves behind: its orphans become our children, or Lambda refuses that and every
    new process of our user counts (inside a Lambda environment nothing else starts any)."""
    try:
        _prctl(PR_SET_CHILD_SUBREAPER, 1)
        return descendants
    except PermissionError:
        if not os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
            raise   # never on a shared machine: it would kill other people's processes
        return running_as_us


def stop_leftovers(keep: set[int], seconds: float = 2.0, look=descendants) -> bool:
    """Kills every process `look` finds except `keep`. False if something is still there after `seconds`."""
    deadline = time.monotonic() + seconds
    while left := look() - keep:
        if time.monotonic() > deadline:
            return False
        for pid in left:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for pid in left:
            try:
                os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                pass   # not ours yet: it becomes ours once its parent is gone
        time.sleep(0.005)
    return True


def _empty_scratch() -> None:
    for entry in os.scandir(SCRATCH):
        if entry.is_dir(follow_symlinks=False):
            shutil.rmtree(entry.path, ignore_errors=True)
        else:
            os.unlink(entry.path)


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
    workdir = tempfile.mkdtemp(prefix="run-", dir=SCRATCH)
    look = _look_for_leftovers()
    keep = look()
    try:
        proc = subprocess.Popen([sys.executable, "-I", "-"], cwd=workdir, env={"PYTHONDONTWRITEBYTECODE": "1"},
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                preexec_fn=_limits(timeout))
        try:
            out, _ = proc.communicate(code.encode(), timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            # Everything below us, not only the program: a child in its own session would keep the pipe open.
            stop_leftovers(keep, look=look)
            out, _ = proc.communicate(timeout=1)
            timed_out = True
        # Stopped by the CPU limit instead (a busy loop can hit it a moment before the wall clock): same outcome.
        if proc.returncode in (-signal.SIGXCPU, -signal.SIGKILL):
            timed_out = True
        exit_code = 137 if timed_out else (proc.returncode if proc.returncode >= 0 else 128 - proc.returncode)
        return {"exit_code": exit_code, "output": out[:max_output].decode("utf-8", "replace"),
                "timed_out": timed_out}
    finally:
        clean = stop_leftovers(keep, look=look)
        if look is descendants:
            _prctl(PR_SET_CHILD_SUBREAPER, 0)
        shutil.rmtree(workdir, ignore_errors=True)
        if not clean:
            os._exit(1)


def handler(event, context):   # noqa: ARG001 - Lambda's signature
    event = event or {}
    in_lambda = bool(os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))   # the tests also call this, outside Lambda
    if in_lambda:
        try:
            _prctl(PR_SET_DUMPABLE, 0)
        except PermissionError:
            pass   # AWS Lambda: what protects the role's keys there is that IAM lets them do nothing
    try:
        return run(event.get("code", ""), event.get("timeout", 10), event.get("max_output", 16_384))
    finally:
        if in_lambda:   # there /tmp is the function's own
            _empty_scratch()
