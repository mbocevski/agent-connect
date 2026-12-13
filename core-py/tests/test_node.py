"""The Rust runtime's node, opened from Python (ADR-011 phase 3): a node
opens a data directory, starts on the binding's own runtime and stops,
closing its databases and releasing the data directory's lock before its
awaitable resolves.

Each node here opens a fresh data directory, where it makes its identity
and database key in its volatile keys; nothing listens on the relay's
address, so its link only retries."""

from __future__ import annotations

import gc
import json
import random
from pathlib import Path
from typing import Any, cast

import pytest

import agentconnect_core as ac


def _open(data: Path, keys: dict[str, bytes] | None = None, *, holder: str = "daemon") -> ac.Node:
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data)},
    }
    return ac.Node.open(
        json.dumps(tables),
        config_path=data.parent / "config.toml",
        root_owned=False,
        environ={},
        volatile_keys={} if keys is None else keys,
        holder=holder,
    )


async def test_a_node_opens_starts_and_stops(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    assert node.is_open
    assert node.me.startswith("ac:v0:")
    node.start(rules_active=False, serves_restricted=False)
    assert repr(node) == "Node(running)"
    await node.stop()
    assert not node.is_open
    assert repr(node) == "Node(stopped)"
    with pytest.raises(RuntimeError, match="stopped"):
        _ = node.me
    await node.stop()  # stopping again does nothing


async def test_the_data_directory_is_locked_while_the_node_is_open(tmp_path: Path) -> None:
    """Another node can't open the data directory until the first stops: its
    lock is released, with both databases closed, before stop resolves."""
    data = tmp_path / "data"
    node = _open(data)
    node.start(rules_active=False, serves_restricted=False)
    with pytest.raises(ac.DataDirLockedError):
        _open(data)
    await node.stop()
    # Open again: the lock is free. The keys were volatile, so the
    # database it made can't be opened without its key.
    with pytest.raises(ValueError, match="database key"):
        _open(data)


async def test_a_node_dropped_without_a_stop_releases_the_data_directory(
    tmp_path: Path,
) -> None:
    data = tmp_path / "data"
    node = _open(data)
    node.start(rules_active=True, serves_restricted=False)
    del node
    gc.collect()
    with pytest.raises(ValueError, match="database key"):
        _open(data)


async def test_a_node_starts_once(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    node.start(rules_active=False, serves_restricted=False)
    with pytest.raises(RuntimeError, match="starts once"):
        node.start(rules_active=False, serves_restricted=False)
    await node.stop()
    with pytest.raises(RuntimeError, match="stopped"):
        node.start(rules_active=False, serves_restricted=False)


async def test_a_database_newer_than_the_runtime_is_refused(
    tmp_path: Path, rng: random.Random
) -> None:
    """A data directory a newer runtime migrated is refused before anything
    is written to it, by the error the host maps to its own."""
    data, key = tmp_path / "data", rng.randbytes(32)
    node = _open(data, {"db_key": key})
    await node.stop()
    db = ac.Database(str(data / "daemon.sqlite3"), key)
    (version,) = db.query("PRAGMA user_version", [])
    db.execute_script(f"PRAGMA user_version = {version[0] + 1};")
    db.close()
    with pytest.raises(ac.SchemaTooNewError, match="newer than this runtime"):
        _open(data, {"db_key": key})


def test_what_a_node_cant_open_with_is_refused(tmp_path: Path) -> None:
    data = tmp_path / "data"
    with pytest.raises(ValueError, match="JSON object"):
        ac.Node.open(
            "[]",
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
            volatile_keys={},
        )
    with pytest.raises(ValueError, match="bytes"):
        _open(data, cast("Any", {"db_key": "not bytes"}))
    with pytest.raises(ValueError, match="holder"):
        _open(data, holder="someone")
    tables = {"daemon": {"data_dir": str(data)}}
    with pytest.raises(ValueError, match="no relay"):
        ac.Node.open(
            json.dumps(tables),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
            volatile_keys={},
        )
