"""Test code for semgrep/admin-database-login.yaml. Semgrep reads these files; nothing runs them."""


def finds_every_company(secrets, psycopg):
    # ruleid: admin-database-login
    return psycopg.connect(secrets.admin_database_url())


def keeps_to_one_company(db, ctx):
    # ok: admin-database-login
    return db.scoped_connection(ctx)
