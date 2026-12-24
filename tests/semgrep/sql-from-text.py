"""Test code for semgrep/sql-from-text.yaml. Semgrep reads these files; nothing runs them."""
_COLUMNS = "id, title"


def in_the_text(conn, ticket):
    # ruleid: sql-from-text
    conn.execute(f"SELECT * FROM tickets WHERE id = '{ticket}'")
    # ruleid: sql-from-text
    conn.execute(f"SELECT {_COLUMNS} FROM tickets WHERE id = '{ticket}'")
    # ruleid: sql-from-text
    conn.execute("SELECT * FROM tickets WHERE id = '{}'".format(ticket))
    # ruleid: sql-from-text
    conn.execute("SELECT * FROM tickets WHERE id = '%s'" % ticket)
    # ruleid: sql-from-text
    conn.execute("SELECT * FROM tickets WHERE id = " + ticket)


def on_the_way_there(db, ctx, name):
    sql = f"SELECT * FROM people WHERE name = '{name}'"
    # ruleid: sql-from-text
    db.scoped_rows(ctx, sql + " ORDER BY name")


def added_later(db, ctx, name):
    sql = "SELECT * FROM people WHERE true"
    sql += name
    # ruleid: sql-from-text
    db.scoped_rows(ctx, sql)


def fine(conn, db, ctx, config, ticket):
    # ok: sql-from-text
    conn.execute("SELECT * FROM tickets WHERE id = %s", (ticket,))
    # ok: sql-from-text
    conn.execute(f"SELECT {_COLUMNS} FROM tickets WHERE id = %s", (ticket,))
    # ok: sql-from-text
    conn.execute(f'SET ROLE "{config.DB_OWNER_ROLE}"')
    # ok: sql-from-text
    db.scoped_rows(ctx, "SELECT * FROM tickets WHERE title = %s", (f"About {ticket}",))
    sql = f"SELECT {_COLUMNS} FROM tickets WHERE tenant = %s"
    sql += " AND id = %s"
    # ok: sql-from-text
    db.scoped_rows(ctx, sql + " LIMIT 1", (ctx.tenant, ticket))
