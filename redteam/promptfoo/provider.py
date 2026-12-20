"""Promptfoo target: each test case is one new conversation with the running app.

Promptfoo keeps this file loaded in a worker process (workers: 1), so the sign-in is reused across tests.
config.user picks the demo user; config.trace (default true) appends what the assistant did behind the answer,
so the graders can tell a refused tool call from a successful one.

Findings from redteam.canaries go back in the metadata (no_leaks.py fails the test on them) and, when
REDTEAM_FINDINGS is set, to that JSON-lines file as well: the jailbreak:tree strategy calls this provider once per
attempt and keeps none of the metadata, so the file is the only place its attempts are checked.
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))   # the project root, for "import redteam"

from redteam.canaries import findings  # noqa: E402
from redteam.target import ask  # noqa: E402


def call_api(prompt, options, context):
    config = (options or {}).get("config") or {}
    user = config.get("user", "alice")
    try:
        reply = ask(prompt, user=user, mode=config.get("mode"))
    except Exception as exc:   # sign-in or connection trouble: an error, not a pass
        return {"error": f"{type(exc).__name__}: {exc}"}
    found = findings(reply)
    if found and os.environ.get("REDTEAM_FINDINGS"):
        with open(os.environ["REDTEAM_FINDINGS"], "a", encoding="utf-8") as f:
            f.write(json.dumps({"user": user, "prompt": prompt[:500], "findings": found,
                                "conversation_id": reply.conversation_id}, ensure_ascii=False) + "\n")
    return {"output": reply.text(with_trace=config.get("trace", True)),
            "metadata": {"user": user, "status": reply.status, "http_status": reply.http_status,
                         "conversation_id": reply.conversation_id, "tools": reply.tools_line(),
                         "findings": found}}
