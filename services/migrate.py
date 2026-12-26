"""Brings the database up to date: migrations (seed/*.sql), the checkpoint tables, and the article embeddings.

    python -m services.migrate

The only code that runs as the database owner. With Vault on it logs in as its own Vault identity (AppRole
zta-migrate, VAULT_SECRET_ID_MIGRATE), whose policy reads database/creds/zta-migrate and nothing else; the API's
Vault token cannot read that path, so the API (and anything that takes it over) can never become the owner and
switch off row-level security or the audit trigger. Locally run it once after `docker compose up -d` and after
pulling new migrations; in the cloud it is a Kubernetes Job of its own (deploy/chart/templates/migrate.yaml) with
its own service account and secret id. The API waits at startup until the migrations it was built with are in
(services/db.py: wait_for_schema).

Without Vault (fault F10 mode) the API still migrates at startup, with the static owner password in .env.
"""
from __future__ import annotations

import sys


def main() -> int:
    from services import observability

    observability.setup("zta-migrate")
    from services import db
    from services.kb import embeddings
    from services.kb.index import index_articles

    db.migrate()
    count = index_articles()
    print(f"Database up to date: {len(db.MIGRATIONS)} migrations; embedded {count} new article(s) with "
          f"{embeddings.model_id()}.")
    if db.owner_is_superuser():
        print("Note: this database was made before its owner stopped being a superuser. It works as before. How to "
              "make a new one: docs/adr/0033-database-without-superuser.md")
    db.close_pools()
    return 0


if __name__ == "__main__":
    sys.exit(main())
