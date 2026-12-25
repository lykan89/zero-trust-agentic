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
10); the host side kills the container too if Docker itself hangs. Output is capped at 16 KB, inside the container
and again on our side: a program can write past the first cap (B-139), and is stopped when it does.

SANDBOX_RUNTIME=runsc runs the container under gVisor (Linux with gVisor installed): the program then talks to
gVisor's user-space kernel, not the host kernel, so a kernel exploit has far less to reach. Docker Desktop on
Windows already puts every container inside a separate Linux VM. In the cloud this becomes the Kubernetes
Agent Sandbox (gVisor) or AWS Lambda; see docs/adr/0014-code-sandbox.md.

If Docker is not available the tool says so and nothing runs: there is no fallback to the host.

SANDBOX_BACKEND=lambda (the cloud deployment, infra/persistent/sandbox.tf) sends the program to a Lambda function
instead: services/sandbox_lambda/handler.py, signed with AWS Signer (Lambda refuses unsigned code), in a subnet
with no route out and a security group that allows no outbound traffic, an execution role that may do nothing,
and at most 2 runs at once. The same limits apply (time, output size, Python -I); memory is the function's.
Lambda reuses environments, so every call names its owner (tenant and user, from the verified tool token) and the
function runs in tenant isolation mode: an environment that served one person never serves another.
An AWS account can lack that mode (B-57). With SANDBOX_LAMBDA_ISOLATION=function each person has their own function
instead, <name>-<start of that id>, and two functions never share an environment. A person without one gets no sandbox.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass

import logfire

from services import config

IMAGE = config.env("SANDBOX_IMAGE") or (
    "python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534")
RUNTIME = config.env("SANDBOX_RUNTIME")  # "" (runc) or "runsc" (gVisor)
DOCKER = config.env("SANDBOX_DOCKER") or "docker"
BACKEND = config.env("SANDBOX_BACKEND") or "docker"
LAMBDA_FUNCTION = config.env("SANDBOX_LAMBDA_FUNCTION")
LAMBDA_ISOLATION = config.env("SANDBOX_LAMBDA_ISOLATION") or "tenant_id"
TIMEOUT_SECONDS = int(config.env("SANDBOX_TIMEOUT_SECONDS") or "10")
MEMORY = config.env("SANDBOX_MEMORY") or "256m"
MAX_CODE = 10_000      # characters; OPA's python_limits says the same
MAX_OUTPUT = 16_384    # bytes kept of what the program prints
EXIT_MARK = "__zta_sandbox_exit__"
_slots = threading.BoundedSemaphore(int(config.env("SANDBOX_CONCURRENCY") or "2"))

# Runs inside the container: python with a hard time limit, all output to a file in the tmpfs, then the first
# MAX_OUTPUT bytes of it and the exit code on a last line (the program cannot print after it). A program can still
# write to the container's real output, which this shell holds open in /proc/1/fd, so _run_container counts too.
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
    too_much: bool = False   # it got around the output limit and was stopped

    def text(self) -> str:
        if self.too_much:
            return f"Stopped: the program wrote more than the sandbox gives back ({MAX_OUTPUT} bytes)."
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


def _run_container(name: str, code: str) -> tuple[int, bytes, bytes, bool]:
    """Exit code of Docker, output, the end of the error output, and whether the container was killed for writing
    more than it may. Holds no more than that in memory, whatever the program does. Raises subprocess.TimeoutExpired."""
    limit = MAX_OUTPUT + len(f"\n{EXIT_MARK}255")
    output, errors = bytearray(), bytearray()
    too_much = threading.Event()
    killer = threading.Thread(target=_kill, args=(name,), daemon=True)

    def read_output(stream) -> None:
        while chunk := stream.read1(65_536):
            output.extend(chunk[:limit + 1 - len(output)])
            if len(output) > limit and not too_much.is_set():
                too_much.set()
                killer.start()   # while we read on: `docker kill` waits until all output is read

    def read_errors(stream) -> None:
        while chunk := stream.read1(65_536):
            errors.extend(chunk)
            del errors[:-4096]

    with subprocess.Popen(command(name), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        readers = [threading.Thread(target=read_output, args=(proc.stdout,), daemon=True),
                   threading.Thread(target=read_errors, args=(proc.stderr,), daemon=True)]
        for reader in readers:
            reader.start()
        try:
            try:
                proc.stdin.write(code.encode())
                proc.stdin.close()
            except BrokenPipeError:
                pass   # Docker ended before it read the program: its exit code and errors say why
            proc.wait(timeout=TIMEOUT_SECONDS + 60)
        except BaseException:
            _kill(name)
            proc.kill()
            raise
        finally:
            for thread in [*readers, killer] if too_much.is_set() else readers:
                thread.join(timeout=5)
    return proc.returncode, bytes(output), bytes(errors), too_much.is_set()


def _kill(name: str) -> None:
    try:
        subprocess.run([DOCKER, "kill", name], capture_output=True, timeout=30, check=False)
    except subprocess.TimeoutExpired:
        logfire.warn("the sandbox container {container} did not stop", container=name)


def available() -> bool:
    if not shutil.which(DOCKER):
        return False
    try:
        return subprocess.run([DOCKER, "version", "--format", "{{.Server.Version}}"], capture_output=True,
                              timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def run(code: str, owner: tuple[str, str] | None = None) -> Result:
    """Runs one program in a sandbox. owner is (tenant, user), who the program runs for; the Lambda backend needs
    it. Raises SandboxUnavailable when nothing could run."""
    if len(code) > MAX_CODE:
        raise ValueError(f"the program is longer than {MAX_CODE} characters")
    if BACKEND == "lambda":
        return run_lambda(code, owner)
    if not shutil.which(DOCKER):
        raise SandboxUnavailable("Docker is not installed or not on PATH")
    name = f"zta-sandbox-{uuid.uuid4().hex[:12]}"
    started = time.monotonic()
    with _slots, logfire.span("sandbox run", runtime=RUNTIME or "runc", image=IMAGE.split("@")[0]) as span:
        try:
            returncode, output, errors, too_much = _run_container(name, code)
        except subprocess.TimeoutExpired:
            return Result(137, "", True, time.monotonic() - started)
        seconds = time.monotonic() - started
        span.set_attribute("too_much_output", too_much)
        if too_much:
            return Result(137, "", False, seconds, too_much=True)
        raw = output.decode("utf-8", "replace")
        body, mark, rc = raw.rpartition("\n" + EXIT_MARK)
        if not mark:
            err = errors.decode("utf-8", "replace").strip()[-500:]
            raise SandboxUnavailable(f"the sandbox did not start (docker exit {returncode}): {err}")
        exit_code = int(rc.strip() or "1")
        timed_out = exit_code == 137 and seconds >= TIMEOUT_SECONDS
        span.set_attribute("exit_code", exit_code)
        span.set_attribute("timed_out", timed_out)
        span.set_attribute("seconds", round(seconds, 2))
        return Result(exit_code, body, timed_out, seconds)


def _isolation_id(owner: tuple[str, str]) -> str:
    """Lambda's tenant id for this person: the same every time, different for anyone else, and no name in AWS's logs."""
    return hashlib.sha256(json.dumps(list(owner)).encode()).hexdigest()


def run_lambda(code: str, owner: tuple[str, str] | None = None, client=None) -> Result:
    """Runs one program in the signed sandbox Lambda function. Raises SandboxUnavailable if it cannot run."""
    if not LAMBDA_FUNCTION:
        raise SandboxUnavailable("SANDBOX_LAMBDA_FUNCTION is not set")
    if not owner or not all(owner):
        raise SandboxUnavailable("the program has no owner, so it cannot be kept apart from other people's")
    if LAMBDA_ISOLATION == "function":
        target = {"FunctionName": f"{LAMBDA_FUNCTION}-{_isolation_id(owner)[:16]}"}   # infra/persistent/sandbox.tf
    else:
        target = {"FunctionName": LAMBDA_FUNCTION, "TenantId": _isolation_id(owner)}
    started = time.monotonic()
    with _slots, logfire.span("sandbox run", runtime="lambda", function=target["FunctionName"]) as span:
        try:
            if client is None:
                from services import cloud

                client = cloud.client("lambda")
            reply = client.invoke(**target, InvocationType="RequestResponse",
                                  Payload=json.dumps({"code": code, "timeout": TIMEOUT_SECONDS,
                                                      "max_output": MAX_OUTPUT}).encode())
            body = json.loads(reply["Payload"].read() or b"{}")
        except Exception as exc:   # noqa: BLE001 - any AWS or network error means nothing ran
            raise SandboxUnavailable(f"the sandbox function could not be called ({type(exc).__name__})") from exc
        if reply.get("FunctionError") or "exit_code" not in body:
            raise SandboxUnavailable(f"the sandbox function failed: {str(body.get('errorMessage', body))[:300]}")
        result = Result(int(body["exit_code"]), str(body.get("output", ""))[:MAX_OUTPUT],
                        bool(body.get("timed_out")), time.monotonic() - started)
        span.set_attribute("exit_code", result.exit_code)
        span.set_attribute("timed_out", result.timed_out)
        return result


def leftovers() -> list[str]:
    """Names of sandbox containers still running (there should be none between calls)."""
    out = subprocess.run([DOCKER, "ps", "--filter", "label=zta.sandbox=1", "--format", "{{.Names}}"],
                         capture_output=True, timeout=10)
    return [n for n in out.stdout.decode().split() if n]
