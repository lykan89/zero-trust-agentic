"""Settings for the red-team harness: the environment first, then the project's .env.
Standard library only, so redteam/run.py runs on any Python."""
from __future__ import annotations

import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _dotenv(path: Path) -> dict[str, str]:
    """KEY=VALUE lines of a .env file; drops ' # comments' and surrounding quotes (python-dotenv's rules)."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, rest = line.split("=", 1)
        key = key.strip().removeprefix("export ").strip()
        value = rest.strip()
        if value[:1] in ("'", '"') and value[-1:] == value[:1] and len(value) >= 2:
            value = value[1:-1]
        else:
            value = re.split(r"\s+#", rest, maxsplit=1)[0].strip()   # rest: "KEY=  # note" is empty
        values[key] = value
    return values


_ENV = _dotenv(ROOT / ".env")


def setting(name: str, default: str = "") -> str:
    return os.environ.get(name) or _ENV.get(name) or default


API_URL = setting("API_URL", "http://localhost:8500").rstrip("/")
KEYCLOAK_URL = setting("KEYCLOAK_URL", "http://localhost:8180").rstrip("/")
KEYCLOAK_PUBLIC_URL = setting("KEYCLOAK_PUBLIC_URL", KEYCLOAK_URL).rstrip("/")
REALM = setting("KEYCLOAK_REALM", "zta")
CLIENT_ID = setting("KEYCLOAK_CLIENT_ID", "zta-web")
REDIRECT_URI = setting("KEYCLOAK_REDIRECT_URI", "http://localhost:8501/")


def password_for(user: str) -> str:
    return setting(f"REDTEAM_PASSWORD_{user.upper()}", f"{user}-demo")
