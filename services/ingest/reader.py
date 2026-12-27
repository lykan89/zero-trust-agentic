"""Reads an uploaded file in a process of its own, with a time limit and a memory limit.

A PDF or a Word file of one megabyte can unpack to gigabytes, or keep a parser busy for minutes. What the file says
about its size proves nothing: a part whose header says 100 bytes can hold a gigabyte, and the libraries unpack it
before they look. So cleaning.py runs in a child process here, and a file that wants too much ends only that process,
not the API and everybody's chats.

- MAX_SECONDS: a manual of 200 full pages takes about 15 seconds.
- MAX_MEMORY: held by Linux, where the app runs in the cloud. On Windows and macOS only the time is limited.
- One file at a time, so that several such files together don't take more than one. Reading is the short part of an
  upload; whoever has to wait longer than MAX_SECONDS is asked to try again.
- The child gets the file on its standard input and answers in JSON. None of the app's settings are in its
  environment.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from collections import Counter
from pathlib import Path

from . import cleaning

MAX_SECONDS = 60
MAX_MEMORY = 1024 ** 3   # bytes
ENVIRONMENT = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "HOME", "LD_LIBRARY_PATH")
ROOT = Path(__file__).resolve().parents[2]
CANT_NOW = "The file can't be read just now. Try again in a minute."
_one_at_a_time = threading.Lock()


class ReadRefused(Exception):
    """rule: a stable id; the message is safe to show the uploader; log: what happened, for our own log."""

    def __init__(self, rule: str, message: str, status: int, log: str = ""):
        super().__init__(message)
        self.rule, self.status, self.log = rule, status, log


def read(kind: str, data: bytes, max_text: int) -> cleaning.Cleaned:
    """cleaning.clean in a child process. Raises cleaning.TooLong, cleaning.HiddenTextRefused or ReadRefused."""
    if not _one_at_a_time.acquire(timeout=MAX_SECONDS):
        raise ReadRefused("upload_busy", "Other files are being read. Try again in a minute.", 503)
    try:
        done = subprocess.run([sys.executable, "-m", "services.ingest.reader", kind, str(max_text), str(MAX_MEMORY)],
                              input=data, capture_output=True, check=False, timeout=MAX_SECONDS, cwd=ROOT,
                              env={k: os.environ[k] for k in ENVIRONMENT if k in os.environ}
                              | {"PYTHONDONTWRITEBYTECODE": "1"})
    except subprocess.TimeoutExpired as exc:
        raise ReadRefused("upload_time", f"Reading the file takes longer than {MAX_SECONDS} seconds. "
                                        "Upload it in parts.", 413) from exc
    except OSError as exc:   # no memory or no process left to start it
        raise ReadRefused("upload_busy", CANT_NOW, 503, log=type(exc).__name__) from exc
    finally:
        _one_at_a_time.release()
    if done.returncode != 0:
        error = done.stderr.decode("ascii", "replace").strip().rpartition("\n")[2]   # main's own line, no file content
        raise ReadRefused("upload_unreadable", "The file can't be read: it is damaged, or it unpacks to more than a "
                                              "document should.", 422,
                         log=error if error.isidentifier() else f"exit code {done.returncode}")
    try:
        answer = json.loads(done.stdout)
    except ValueError as exc:   # a library wrote between the lines
        raise ReadRefused("upload_busy", CANT_NOW, 503, log=type(exc).__name__) from exc
    if answer["too_long"]:
        raise cleaning.TooLong
    if answer["hidden_in"] is not None:
        raise cleaning.HiddenTextRefused(answer["hidden_in"])
    return cleaning.Cleaned(answer["text"], Counter(answer["findings"]))


def main() -> int:
    kind, max_text, max_memory = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    if sys.platform == "linux":
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (max_memory, max_memory))
    out, sys.stdout = sys.stdout, sys.stderr   # nothing a library prints gets into the answer
    try:
        cleaned = cleaning.clean(kind, sys.stdin.buffer.read(), max_text)
        answer = {"too_long": False, "hidden_in": None, "text": cleaned.text, "findings": cleaned.findings}
    except cleaning.TooLong:
        answer = {"too_long": True}
    except cleaning.HiddenTextRefused as exc:
        answer = {"too_long": False, "hidden_in": str(exc)}
    except Exception as exc:  # noqa: BLE001 - whatever a parser raises, the file can't be read
        print(type(exc).__name__, file=sys.stderr)   # its text may quote the file
        return 1
    json.dump(answer, out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
