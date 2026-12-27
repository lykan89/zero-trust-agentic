"""How many web searches an organisation may still start today (UTC): seed/019_web_research.sql, 023."""
from __future__ import annotations

from services import db


def take(scope: db.Scope, limit: int) -> bool:
    """Counts one search; False when today's are used up. Counted before the search leaves, so a search that fails
    afterwards still counts. It counts for the company in scope.scope_proof, the API's note in the tool token: this
    server can't name another one."""
    with db.scoped_connection(scope, "web") as conn:
        row = conn.execute("SELECT take_web_search(%s)", (limit,)).fetchone()
    return bool(row and row[0])
