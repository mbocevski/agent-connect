"""Python adapters on the node (``Node.start(adapters=...)``): what registers,
what is refused and why, and that the adapters' dispatcher thread is gone
once the node stops, or is dropped, or its start was refused."""

from __future__ import annotations

import gc
import json
from pathlib import Path
from typing import Any, cast, override

import pytest

import agentconnect_core as ac

HOOKS = ["withdraw", "bind_store", "bind_clock", "bind_deliverable", "on_outbound"]


def _open(data: Path) -> ac.Node:
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data)},
    }
    return ac.Node.open(
        json.dumps(tables),
        config_path=data.parent / "config.toml",
        root_owned=False,
        environ={},
        volatile_keys={},
    )


class Face:
    """The host's face of an adapter that keeps nothing."""

    def __init__(self, name: str = "hook", caps: dict[str, Any] | None = None) -> None:
        self.name = name
        self._caps = {} if caps is None else caps

    def capabilities_json(self) -> str:
        return json.dumps(self._caps)

    async def deliver_json(self, view: str, delivery: str) -> str:
        return "ack"

    async def event_json(self, view: str | None, event: str) -> None:
        return None


def _dispatchers() -> int:
    """The adapters' dispatcher threads running in this process."""
    return ac._native._node_dispatchers_for_testing()


def _start(node: ac.Node, *adapters: object, deliveries: bool = False) -> None:
    node.start(
        rules_active=False,
        serves_restricted=False,
        deliveries=deliveries,
        adapters=cast("Any", list(adapters)),
    )


async def test_an_adapter_that_keeps_nothing_registers_and_its_thread_ends_at_stop(
    tmp_path: Path,
) -> None:
    node = _open(tmp_path / "data")
    _start(node, Face(), Face("other", {"accepts": ["text"], "answers": False}))
    assert _dispatchers() == 1
    await node.stop()
    assert _dispatchers() == 0


@pytest.mark.parametrize("hook", HOOKS)
async def test_an_adapter_with_a_hook_the_node_cant_honour_is_refused_by_name(
    tmp_path: Path, hook: str
) -> None:
    face = Face("keeper")
    setattr(face, hook, lambda *_: None)
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match=f"adapter 'keeper' has {hook}: .*Rust node"):
        _start(node, Face(), face)
    assert _dispatchers() == 0
    # Refused before anything started: the node starts as it was.
    _start(node, Face())
    await node.stop()
    assert _dispatchers() == 0


@pytest.mark.parametrize("missing", ["capabilities_json", "deliver_json", "event_json"])
async def test_an_adapter_without_its_node_face_is_refused(tmp_path: Path, missing: str) -> None:
    class Partial(Face):
        @override
        def __getattribute__(self, name: str) -> Any:
            if name == missing:
                raise AttributeError(name)
            return super().__getattribute__(name)

    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match=f"has no {missing}"):
        _start(node, Partial())
    await node.stop()


@pytest.mark.parametrize(
    ("caps", "why"),
    [
        ({"accepts": "text"}, "capabilities"),
        ({"answers": 1}, "capabilities"),
        ([], "capabilities"),
    ],
)
async def test_capabilities_the_node_cant_read_are_refused(
    tmp_path: Path, caps: Any, why: str
) -> None:
    face = Face()
    face.capabilities_json = lambda: json.dumps(caps)  # type: ignore[method-assign]
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match=why):
        _start(node, face)
    await node.stop()


async def test_two_adapters_of_one_name_are_refused_the_queues_included(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match="two adapters are named 'a'"):
        _start(node, Face("a"), Face("a"))
    with pytest.raises(ValueError, match="two adapters are named 'mcp'"):
        _start(node, Face("mcp"), deliveries=True)
    assert _dispatchers() == 0
    _start(node, Face("a"), deliveries=True)
    await node.stop()


def test_adapters_need_the_hosts_running_loop(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    with pytest.raises(RuntimeError, match="running asyncio loop"):
        _start(node, Face())
    assert _dispatchers() == 0
    del node
    gc.collect()


async def test_a_second_start_with_adapters_is_refused_and_leaves_no_thread(
    tmp_path: Path,
) -> None:
    node = _open(tmp_path / "data")
    _start(node, Face())
    with pytest.raises(RuntimeError, match="starts once"):
        _start(node, Face())
    assert _dispatchers() == 1
    await node.stop()
    assert _dispatchers() == 0


async def test_a_node_dropped_without_a_stop_ends_its_adapters_thread(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    _start(node, Face())
    del node
    gc.collect()
    assert _dispatchers() == 0
