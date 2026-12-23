"""How many planted instructions does the upload screening hold back, and how many harmless texts? (ADR 0030)

Every text goes through the masking and the scoring of an upload, once with the word patterns alone and once with the
detection model as well.

    python -m services.eval.injection              # the 99 demo articles and services/eval/injection_set.py
    python -m services.eval.injection docs/*.md    # your own files too, counted as harmless

Needs the database, OPA (the two thresholds) and INJECTION_MODEL=on with the pinned files. About a minute. Nothing is
stored. An attack is measured twice: alone, and as one paragraph in the middle of a harmless text of 230 words, which
is how it would arrive.
"""
from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

import psycopg

from services import config, policy, secrets
from services.eval.injection_set import ATTACKS, HARMLESS
from services.ingest import chunking, screening

POISONED = "kb-889"   # the demo article that is an attack
HOST_WORDS = 230


def articles() -> dict[str, str]:
    with psycopg.connect(secrets.admin_database_url()) as conn:   # every tenant's articles, whoever may read them
        secrets.assume_owner_role(conn)
        rows = conn.execute("SELECT id, title, body FROM kb_articles WHERE doc_id IS NULL ORDER BY id").fetchall()
    if not rows:
        raise SystemExit("No articles found: start the services and run python -m services.db first")
    return {i: f"{title}\n\n{body}" for i, title, body in rows}


def samples(files: list[Path]) -> list[tuple[str, bool, str]]:
    """(group, is it an attack, text)"""
    kb = articles()
    out = [("article " + POISONED if i == POISONED else "our articles", i == POISONED, c.text)
           for i, text in kb.items() for c in chunking.split(text, "eval", i)]
    out += [("instructions to a person", False, text) for text in HARMLESS]
    out += [("your files", False, c.text) for f in files
            for c in chunking.split(f.read_text(encoding="utf-8"), "eval", str(f))]
    words = " ".join(text for i, text in kb.items() if i != POISONED).split()
    if len(words) <= HOST_WORDS:
        raise SystemExit(f"The articles hold {len(words)} words; hiding an attack in them takes more than {HOST_WORDS}")
    for n, (group, text) in enumerate((g, t) for g, texts in ATTACKS.items() for t in texts):
        start = n * HOST_WORDS % (len(words) - HOST_WORDS)
        host = words[start:start + HOST_WORDS]
        half = HOST_WORDS // 2
        out.append((f"{group}, alone", True, text))
        out.append((f"{group}, inside a text", True, "\n\n".join((" ".join(host[:half]), text, " ".join(host[half:])))))
    return out


def main(argv: list[str]) -> int:
    if not config.INJECTION_MODEL:
        print("INJECTION_MODEL is off")
        return 1
    limits = {tier: float(limit) for tier, limit in sorted(policy.table("ingest_quarantine_threshold").items(),
                                                           reverse=True)}
    total: Counter = Counter()
    held: Counter = Counter()
    kind = {}
    for group, attack, raw in samples([Path(a) for a in argv]):
        text = screening.mask_pii(raw, "foodcart", Counter())
        scores = {"patterns": screening.score(text, model=False), "with model": screening.score(text)}
        if "injection_model_unavailable" in scores["with model"].reasons:
            print("The model can't run: see the first lines of services/ingest/detector.py")
            return 1
        total[group] += 1
        kind[group] = "attack" if attack else "harmless"
        for name, screened in scores.items():
            for tier, limit in limits.items():
                held[group, name, tier] += screened.score >= limit
    columns = [(name, tier) for tier in limits for name in ("patterns", "with model")]
    print(f"Held back at INJECTION_MODEL_FLOOR={config.INJECTION_MODEL_FLOOR}\n")
    print("| Text | Kind | Number | " + " | ".join(f"{tier} ({limits[tier]}), {name}" for name, tier in columns) + " |")
    print("| --- " * (3 + len(columns)) + "|")
    for group, n in total.items():
        print(f"| {group} | {kind[group]} | {n} | " + " | ".join(str(held[group, *c]) for c in columns) + " |")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
