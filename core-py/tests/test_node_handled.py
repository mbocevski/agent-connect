"""The ids an in-process agent's handlers finished with, kept by the Rust
node in its encrypted database (the Python runtime's ``HandledIds``), so a
redelivery after a restart doesn't reach user code again."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import agentconnect_core as ac


def _open(data: Path) -> ac.Node:
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
    }
    return ac.Node.open(
        json.dumps(tables),
        config_path=data.parent / "config.toml",
        root_owned=False,
        environ={},
    )


async def test_a_handled_id_is_kept_across_a_restart(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    handled = node.handled
    assert "m1" not in handled
    handled.add("m1")
    handled.add("m1")
    assert "m1" in handled
    assert "m2" not in handled
    assert 1 not in handled  # only a string is an id, as in Python
    await node.stop()

    again = _open(tmp_path / "data")
    assert "m1" in again.handled
    assert "m2" not in again.handled
    await again.stop()


async def test_the_handled_ids_of_a_stopped_node_raise(tmp_path: Path) -> None:
    """Never a ``False``: it would hand a handled delivery over again."""
    node = _open(tmp_path / "data")
    handled = node.handled
    await node.stop()
    with pytest.raises(RuntimeError, match="stopped"):
        assert "m1" in handled
    with pytest.raises(RuntimeError, match="stopped"):
        handled.add("m1")
    with pytest.raises(RuntimeError, match="stopped"):
        _ = node.handled
