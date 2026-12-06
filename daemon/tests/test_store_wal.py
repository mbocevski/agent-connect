"""What the store deletes doesn't stay in its write-ahead log for long: the
retention pass empties the log (``Store.checkpoint``), so a decided held
message's content (dropped from its row when the human decides) leaves the
``-wal`` file by the next pass. A reader on another connection makes it
give up at once, never stall the daemon; the next pass tries again."""

from __future__ import annotations

import random
import time
import types
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from agentconnect.runtime.engine import Engine
from agentconnect.store import Store


def _wal(path: Path) -> int:
    wal = Path(str(path) + "-wal")
    return wal.stat().st_size if wal.exists() else 0


@pytest.fixture
def key(rng: random.Random) -> bytes:
    return rng.randbytes(32)


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "d.sqlite3"


@pytest.fixture
def store(path: Path, key: bytes) -> Iterator[Store]:
    s = Store(path, key)
    yield s
    s.close()


def _hold_and_decide(store: Store) -> None:
    store.add_held(
        {
            "hold_id": "h1",
            "group_id": "g",
            "direction": "out",
            "sender": "ac:v0:me",
            "msg_id": "m1",
            "kind": "a2a.message",
            "size": 4096,
            "payload": {"msg_id": "m1", "inner": {"body": {"text": "x" * 4096}}},
            "created_at": 0,
            "expires_at": 10,
        }
    )
    assert store.set_held_status("h1", "approved")


def test_a_decided_held_payload_leaves_the_log_at_the_checkpoint(store: Store, path: Path) -> None:
    _hold_and_decide(store)
    assert _wal(path) > 0
    assert store.checkpoint() is True
    assert _wal(path) == 0


def test_a_reader_elsewhere_makes_it_give_up_at_once(store: Store, path: Path, key: bytes) -> None:
    _hold_and_decide(store)
    reader = Store(path, key)
    try:
        reader._db.execute("BEGIN", [])
        reader._one("SELECT COUNT(*) FROM held")
        started = time.monotonic()
        assert store.checkpoint() is False
        # Never the connection's busy timeout (5 s): the daemon has one
        # connection, and it mustn't stall.
        assert time.monotonic() - started < 1
        assert _wal(path) > 0
        reader._db.execute("COMMIT", [])
    finally:
        reader.close()
    # The connection's own busy timeout is as it was.
    assert int(store._db._db.query("PRAGMA busy_timeout", [])[0][0]) == 5000
    assert store.checkpoint() is True
    assert _wal(path) == 0


class _Failing:
    """The database, but its checkpoint fails."""

    def __init__(self, db: Any) -> None:
        self._db = db

    def query(self, sql: str, params: list[Any]) -> Any:
        if "wal_checkpoint" in sql:
            raise RuntimeError("injected")
        return self._db.query(sql, params)


def test_a_failed_checkpoint_still_restores_the_busy_timeout(store: Store) -> None:
    """Left at 0, every write under contention would fail at once."""
    real = store._db._db
    store._db._db = cast("Any", _Failing(real))
    with pytest.raises(RuntimeError):
        store.checkpoint()
    store._db._db = real
    assert int(real.query("PRAGMA busy_timeout", [])[0][0]) == 5000


def test_inside_a_transaction_it_waits_for_the_next_pass(store: Store, path: Path) -> None:
    _hold_and_decide(store)
    with store.tx():
        assert store.checkpoint() is False
    assert _wal(path) > 0


def test_the_retention_pass_checkpoints() -> None:
    calls: list[str] = []
    store = types.SimpleNamespace(
        events_purge=lambda **_kw: calls.append("events"),
        attempts_purge=lambda **_kw: calls.append("attempts"),
        purge_settled_inbox=lambda *_a, **_kw: calls.append("inbox"),
        purge_settled=lambda *_a: calls.append("settled"),
        checkpoint=lambda: calls.append("checkpoint") or True,
    )
    engine: Any = types.SimpleNamespace(
        _trimmed_at=-60,
        config=types.SimpleNamespace(event_retention_days=7),
        store=store,
        client=types.SimpleNamespace(journal_pending=list),
    )
    Engine._trim_tables(cast("Engine", engine), 1000)
    # Last: after what the pass deletes.
    assert calls == ["events", "attempts", "inbox", "settled", "checkpoint"]
