"""python -m services.approval_page                     starts the page on this machine (APPROVAL_PAGE_URL's port)
python -m services.approval_page forget <username>   ends that person's passkey, so that they can set up a new one: the
                                                     device is lost, or somebody else set it up. As the database's owner
"""
from __future__ import annotations

import os
import sys
from urllib.parse import urlparse

os.environ["VAULT_IDENTITY"] = "approval-page"   # before the settings are read


def forget(username: str) -> int:
    import psycopg

    from services import observability, secrets

    observability.setup("zta-approval-page")
    with psycopg.connect(secrets.admin_database_url()) as conn:   # nosemgrep: admin-database-login (an operator's step)
        secrets.assume_owner_role(conn)
        ended = conn.execute("UPDATE passkeys SET removed_at = clock_timestamp() "
                             "WHERE username = %s AND removed_at IS NULL", (username,)).rowcount
    print(f"{username}'s passkey no longer counts, and neither do signatures made with it. They can set up a new one."
          if ended else f"{username} has no passkey.")
    return 0 if ended else 1


def main(argv: list[str]) -> int:
    if len(argv) == 2 and argv[0] == "forget":
        return forget(argv[1])
    if argv:
        print(__doc__)
        return 2
    import uvicorn

    from services import config

    uvicorn.run("services.approval_page.main:app", host="127.0.0.1", access_log=False,
                port=urlparse(config.APPROVAL_PAGE_URL).port or 8517)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
