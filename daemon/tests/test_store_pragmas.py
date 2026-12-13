"""The daemon's store syncs every commit (ADR-004)."""

from __future__ import annotations

import random
from pathlib import Path

from agentconnect.store import Store

FULL = 2  # PRAGMA synchronous: 0 OFF, 1 NORMAL, 2 FULL, 3 EXTRA


def test_a_commit_survives_a_power_loss_so_the_store_syncs_in_full_mode(
    tmp_path: Path, rng: random.Random
) -> None:
    """With NORMAL in WAL mode the last commits can roll back after their
    effects (frames sent, acks) went out. The harness tests turn the sync off
    for speed (harness/tests/conftest.py); nothing else does, and this pins
    the production setting."""
    store = Store(tmp_path / "daemon.db", rng.randbytes(32))
    try:
        assert store._one("SELECT synchronous FROM pragma_synchronous") == (FULL,)
        assert store._one("SELECT journal_mode FROM pragma_journal_mode") == ("wal",)
    finally:
        store.close()
