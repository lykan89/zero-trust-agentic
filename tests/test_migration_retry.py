"""A migration that meets a deadlock starts again (B-279). Postgres itself can cause one: its own clean-up may work on
the same table. It then ends one of the two, and everything that one did is undone."""
import psycopg
import pytest

from services import db


@pytest.fixture
def deadlocks(monkeypatch):
    """Lets the migration end in a deadlock as often as told, at its very last step."""
    left = {"n": 0, "tried": 0}
    digest = db._digest

    def _digest(name: str) -> str:
        if name == db.MIGRATIONS[-1]:
            left["tried"] += 1
            if left["n"]:
                left["n"] -= 1
                raise psycopg.errors.DeadlockDetected("deadlock detected")
        return digest(name)

    monkeypatch.setattr(db, "_digest", _digest)
    return left


def test_a_deadlock_is_tried_again(deadlocks):
    deadlocks["n"] = 2
    db.migrate()
    assert deadlocks["tried"] == 3


def test_it_gives_up_when_it_never_ends(deadlocks):
    deadlocks["n"] = 99
    with pytest.raises(psycopg.errors.DeadlockDetected):
        db.migrate()
    assert deadlocks["tried"] == 3
