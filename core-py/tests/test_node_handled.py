"""The ids an in-process agent's handlers finished with, kept by the Rust
node in its encrypted database (the Python runtime's ``HandledIds``), so a
redelivery after a restart doesn't reach user code again."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, cast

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


class _FinishesAsItCloses:
    """An adapter whose handlers finish only when it closes, one on the
    host's loop and one on a thread of its own."""

    name = "agent"
    restricted = False

    def __init__(self, handled: ac.HandledIds) -> None:
        self.handled = handled
        self.saw: list[bool] = []

    def capabilities_json(self) -> str:
        return "{}"

    async def deliver_json(self, view: str, delivery: str) -> str:
        return "ack"

    async def event_json(self, view: str | None, event: str) -> None:
        return None

    def _bind_deliverable(self, check: Any) -> None:
        return None

    def _bind_events(self, queue: Any) -> None:
        return None

    def _bind_a2a_store(self, store: Any) -> None:
        return None

    def _bind_capabilities_changed(self, changed: Any) -> None:
        return None

    async def _outbound(self, send: Any) -> None:
        return None

    async def _close(self) -> None:
        self.saw.append("before" in self.handled)
        self.handled.add("on the loop")
        await asyncio.to_thread(self.handled.add, "on a thread")


async def test_the_handled_ids_answer_while_an_adapter_closes(tmp_path: Path) -> None:
    """The stop closes the adapters before it takes the store: what their
    handlers finish with last is kept too, and the next run finds it."""
    node = _open(tmp_path / "data")
    adapter = _FinishesAsItCloses(node.handled)
    await node.start_with_adapters(
        adapters=cast("Any", [adapter]),
        deliveries=False,
        sse=False,
    )
    node.handled.add("before")
    await node.stop()
    assert adapter.saw == [True]
    with pytest.raises(RuntimeError, match="stopped"):
        adapter.handled.add("too late")

    again = _open(tmp_path / "data")
    kept = [key in again.handled for key in ("on the loop", "on a thread", "too late")]
    assert kept == [True, True, False]
    await again.stop()
