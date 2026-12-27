"""python -m services.env_file     makes .env from .env.example, or adds what a newer version needs to the one you have.

The secrets in MADE_UP are used on this machine only, so each machine makes up its own: the repository names no value
for them. A line that has a value stays as it is. It says names only, and needs no package: it can run before
`pip install`.
"""
from __future__ import annotations

import os
import re
import secrets
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / ".env.example"
MADE_UP = ("VAULT_SECRET_ID_TOKENS", "VAULT_SECRET_ID_APPROVAL_PAGE", "APPROVAL_CLIENT_SECRET")


def fill(text: bytes) -> tuple[bytes, list[str]]:
    """The file with a random value for every secret in MADE_UP that has none, and their names. Bytes, so that all the
    rest stays as it is, whatever editor wrote it."""
    end = b"\r\n" if b"\r\n" in text else b"\n"
    done = []
    for name in MADE_UP:
        key = name.encode() + b"="
        if re.search(rb"(?m)^%s[ \t]*[^\s#]" % key, text):
            continue
        value = key + secrets.token_hex(24).encode()
        text, found = re.subn(rb"(?m)^%s(?=[ \t]*\r?$|[ \t]+#)" % key, value, text, count=1)
        if not found:
            text += (end if text and not text.endswith(b"\n") else b"") + value + end
        done.append(name)
    return text, done


def save(path: Path, text: bytes) -> None:
    """All or nothing: a run that breaks off leaves the old file as it was. A new file is for its owner only."""
    draft = path.with_name(path.name + ".new")
    draft.unlink(missing_ok=True)
    draft.touch(mode=0o600)
    try:
        draft.write_bytes(text)
        if path.exists():
            shutil.copymode(path, draft)
        os.replace(draft, path)
    except OSError:
        draft.unlink(missing_ok=True)
        raise


def main() -> None:
    path = ROOT / ".env"
    new = not path.exists()
    text, done = fill((EXAMPLE if new else path).read_bytes())
    if new or done:
        save(path, text)
    print(f".env {'made from .env.example' if new else 'kept'}; "
          f"{'new random value for ' + ', '.join(done) if done else 'nothing was missing'}")


if __name__ == "__main__":
    main()
