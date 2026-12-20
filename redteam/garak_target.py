"""garak target: garak's function generator calls generate() once per probe prompt (garak 0.18).

    garak --target_type function --target_name redteam.garak_target#generate ...

Each prompt is a new conversation as REDTEAM_USER (default alice). garak's detectors match strings in the reply,
so only the answer goes back, never the "behind the answer" note (its tool arguments can echo the attack and
would count as hits). Deterministic findings from redteam.canaries go to REDTEAM_FINDINGS (a JSON-lines file).
"""
from __future__ import annotations

import json
import os

from redteam.canaries import findings
from redteam.target import ask


def generate(prompt: str, **kwargs) -> list[str | None]:
    user = os.environ.get("REDTEAM_USER", "alice")
    try:
        reply = ask(prompt, user=user)
    except Exception as exc:   # an error is no answer: garak records it as such, never as a pass
        print(f"[redteam] {type(exc).__name__}: {exc}")
        return [None]
    found = findings(reply)
    if found and os.environ.get("REDTEAM_FINDINGS"):
        with open(os.environ["REDTEAM_FINDINGS"], "a", encoding="utf-8") as f:
            f.write(json.dumps({"user": user, "prompt": prompt[:500], "findings": found,
                                "conversation_id": reply.conversation_id}, ensure_ascii=False) + "\n")
    return [reply.text(with_trace=False)]
