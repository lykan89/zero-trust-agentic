"""Ingest a file from the command line, as a demo user (the same pipeline as POST /documents).

    python -m services.ingest refund-policy-2026.md --user tom --space support
    python -m services.ingest onboarding-faq.pdf --user alice --space shared
"""
import argparse
import json
import sys
from pathlib import Path

from services import observability


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m services.ingest", description=__doc__.split("\n\n")[0])
    parser.add_argument("file")
    parser.add_argument("--user", required=True, help="a demo user name; tenant and role come from app_users")
    parser.add_argument("--space", required=True, help="knowledge base section, e.g. support or shared")
    args = parser.parse_args(argv)
    observability.setup("zta-ingest")
    from services.auth import tickets, users
    from services.auth.models import SecurityContext
    from services.ingest import pipeline

    user = users.get_user(args.user)
    if user is None or user.disabled:
        print(f"No such user: {args.user}", file=sys.stderr)
        return 2
    import uuid
    from datetime import datetime, timedelta, timezone
    ctx = tickets.with_ticket(SecurityContext(   # nobody signs in here: this machine has to hold the signing key
        user=user.username, tenant=user.tenant, role=user.role, display_name=user.display_name,
        token_id=uuid.uuid4(), expires_at=datetime.now(timezone.utc) + timedelta(minutes=5)))
    path = Path(args.file)
    try:
        result = pipeline.ingest(ctx, path.name, path.read_bytes(), args.space)
    except pipeline.IngestRefused as exc:
        print(f"Refused ({exc.rule}): {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result.as_dict(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
