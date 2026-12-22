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

HOOKS = ["withdraw", "bind_store", "bind_clock", "on_outbound"]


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

    def _bind_deliverable(self, check: Any) -> None:
        self.check = check


def _dispatchers() -> int:
    """The adapters' dispatcher threads running in this process."""
    return ac._native._node_dispatchers_for_testing()


def _start(node: ac.Node, *adapters: object, deliveries: bool = False, sse: bool = False) -> None:
    node.start(
        rules_active=False,
        serves_restricted=False,
        deliveries=deliveries,
        sse=sse,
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


@pytest.mark.parametrize(
    "missing", ["capabilities_json", "deliver_json", "event_json", "_bind_deliverable"]
)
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


async def test_a_registered_adapter_gets_the_nodes_delivery_check(tmp_path: Path) -> None:
    """The face of each adapter gets the node's check of whether a delivery is
    still due: it answers from the node while it runs, and once the node has
    stopped it raises, never answering False (which an adapter takes as
    dropped)."""
    face = Face()
    node = _open(tmp_path / "data")
    _start(node, face)
    check = face.check
    assert repr(check) == "DeliverableCheck"
    assert check("Z3JvdXAtb25lLXRlc3Q", "ac:v0:peer", "00", "never-received") is False
    await node.stop()
    with pytest.raises(RuntimeError, match="stopped"):
        check("Z3JvdXAtb25lLXRlc3Q", "ac:v0:peer", "00", "never-received")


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


@pytest.mark.parametrize("name", ["sse", "restricted-sse"])
@pytest.mark.parametrize("sse", [False, True])
async def test_an_adapter_named_as_the_nodes_own_sse_hub_is_refused(
    tmp_path: Path, name: str, sse: bool
) -> None:
    """The event stream reads the node's own hubs only, so a Python adapter
    under one of their names would take the messages and stream nothing: it
    is refused whether or not the node starts its hubs, and the node starts
    as it was."""
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match=f"adapter '{name}'.*sse=True"):
        _start(node, Face(name), sse=sse)
    assert _dispatchers() == 0
    _start(node, Face("a"), deliveries=True, sse=True)
    await node.stop()
    assert _dispatchers() == 0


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


class Recording(Face):
    """An adapter that keeps nothing, recording what reaches its handler."""

    def __init__(self, name: str = "rec") -> None:
        super().__init__(name)
        self.delivered: list[str] = []

    @override
    async def deliver_json(self, view: str, delivery: str) -> str:
        self.delivered.append(json.loads(delivery)["msg_id"])
        return "ack"


VIEW = {
    "group_id": "g",
    "name": "g",
    "purpose": "p",
    "epoch": 1,
    "floor": "open",
    "floor_holder": None,
}


def _delivery(msg_id: str) -> str:
    return json.dumps(
        {
            "group_id": "g",
            "msg_id": msg_id,
            "kind": "a2a.message",
            "body": {"parts": [{"text": "hi"}]},
            "sender": {"identity": "ac:v0:peer", "instance_id": "p1", "verified": False},
            "to": ["*"],
            "addressed_to_me": True,
            "scope": "g",
            "trust_state": {},
            "origin": "agent",
            "hop": 0,
            "inner": {},
        }
    )


async def test_a_delivery_no_longer_due_at_its_start_never_reaches_the_handler(
    tmp_path: Path,
) -> None:
    """The delivery worker checks a delivery in a step of its own, and a
    revoke may commit before its handler starts on the host's loop. So the
    node is asked again at the start: a delivery whose inbox row isn't
    pending (here, none was ever recorded, as after a revoke dropped it) is
    acknowledged, and the adapter never sees it."""
    node = _open(tmp_path / "data")
    rec = Recording()
    _start(node, rec)
    try:
        outcome = await node._hand_over_for_testing("rec", json.dumps(VIEW), _delivery("m1"))
        assert outcome == "ack"
        assert rec.delivered == []
    finally:
        await node.stop()
