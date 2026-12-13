"""Fixtures for the harness tests."""

from __future__ import annotations

import pytest

from agentconnect import store


@pytest.fixture(autouse=True)
def daemon_stores_without_a_sync_per_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    """The daemon's store runs in FULL synchronous mode (ADR-004), so every
    commit, and every statement of the schema it creates on opening, is an
    fsync that SQLite makes itself, which `no_fsync` (a patch of `os.fsync`)
    doesn't reach. One harness test of a crash and restart makes about 200 of
    them on the daemons' stores; on a disk other processes write to each can
    take tens of milliseconds and, at the worst, seconds, and the test passed
    alone and failed in a loaded full run, past its timeout. What a harness
    test checks is read back from a running or reopened store (a crash is the
    runtime stopping, not a power cut), so the stores here don't sync.
    `daemon/tests/test_store_pragmas.py` pins that the production store does."""
    real = store._Connection.executescript

    def executescript(self: store._Connection, sql: str) -> None:
        real(self, sql.replace("PRAGMA synchronous=FULL;", "PRAGMA synchronous=OFF;"))

    monkeypatch.setattr(store._Connection, "executescript", executescript)
