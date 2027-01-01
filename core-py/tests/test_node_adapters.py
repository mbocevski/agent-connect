"""Python adapters on the node (``Node.start_with_adapters``): what registers,
what is refused and why, the send each is given, and that the adapters'
dispatcher thread is gone once the node stops, or is dropped, or its start
was refused."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import json
import os
import subprocess
import sys
import threading
import time
import weakref
from collections.abc import Awaitable
from pathlib import Path
from typing import Any, cast, override

import pytest

import agentconnect_core as ac

HOOKS = ["withdraw", "bind_store", "bind_clock"]


def _open(data: Path, **daemon: object) -> ac.Node:
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data), "keystore": "file", **daemon},
        "webhook": {"callback_url": "http://127.0.0.1:9/hook"},
    }
    return ac.Node.open(
        json.dumps(tables),
        config_path=data.parent / "config.toml",
        root_owned=False,
        environ={},
    )


def _open_on_test_clock(data: Path) -> ac.Node:
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
    }
    return ac.Node._open_for_testing(
        json.dumps(tables),
        config_path=data.parent / "config.toml",
        root_owned=False,
        environ={},
        seed=1,
        now_secs=1_800_000_000.0,
    )


class Face:
    """The host's face of an adapter that keeps nothing."""

    def __init__(self, name: str = "hook", caps: dict[str, Any] | None = None) -> None:
        self.name = name
        self.restricted = False
        self._caps = {} if caps is None else caps

    def capabilities_json(self) -> str:
        return json.dumps(self._caps)

    async def deliver_json(self, view: str, delivery: str) -> str:
        return "ack"

    async def event_json(self, view: str | None, event: str) -> None:
        return None

    def _bind_deliverable(self, check: Any) -> None:
        self.check = check

    def _bind_a2a_store(self, store: Any) -> None:
        self.store = store

    def _bind_capabilities_changed(self, changed: Any) -> None:
        self.changed = changed

    async def _outbound(self, send: Any) -> None:
        self.send = send

    async def _close(self) -> None:
        return None

    def _bind_events(self, queue: Any) -> None:
        self.queue = queue


def _dispatchers() -> int:
    """The adapters' dispatcher threads running in this process."""
    return ac._native._node_dispatchers_for_testing()


def _start(
    node: ac.Node,
    *adapters: object,
    deliveries: bool = False,
    sse: bool = False,
    deliver_to: list[str] | None = None,
) -> Awaitable[None]:
    return node.start_with_adapters(
        adapters=cast("Any", list(adapters)),
        deliveries=deliveries,
        sse=sse,
        deliver_to=deliver_to,
    )


async def test_an_adapter_that_keeps_nothing_registers_and_its_thread_ends_at_stop(
    tmp_path: Path,
) -> None:
    node = _open(tmp_path / "data")
    await _start(node, Face(), Face("other", {"accepts": ["text"], "answers": False}))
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
    with pytest.raises(ValueError, match=f"adapter 'keeper' has {hook}: .*can.t run on the node"):
        await _start(node, Face(), face)
    assert _dispatchers() == 0
    # Refused before anything started: the node starts as it was.
    await _start(node, Face())
    await node.stop()
    assert _dispatchers() == 0


@pytest.mark.parametrize(
    "missing",
    [
        "capabilities_json",
        "deliver_json",
        "event_json",
        "_bind_deliverable",
        "_bind_events",
        "_bind_a2a_store",
        "_bind_capabilities_changed",
        "_outbound",
        "_close",
    ],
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
        await _start(node, Partial())
    await node.stop()


async def test_a_registered_adapter_gets_the_nodes_delivery_check(tmp_path: Path) -> None:
    """The face of each adapter gets the node's check of whether a delivery is
    still due: it answers from the node while it runs, and once the node has
    stopped it raises, never answering False (which an adapter takes as
    dropped)."""
    face = Face()
    node = _open(tmp_path / "data")
    await _start(node, face)
    check = face.check
    assert repr(check) == "DeliverableCheck"
    assert check("Z3JvdXAtb25lLXRlc3Q", "ac:v0:peer", "00", "never-received") is False
    await node.stop()
    with pytest.raises(RuntimeError, match="stopped"):
        check("Z3JvdXAtb25lLXRlc3Q", "ac:v0:peer", "00", "never-received")


def _event(n: int, group: str | None = None) -> str:
    return json.dumps({"group": None if group is None else {"id": group}, "n": n})


async def test_each_adapters_queue_reaches_its_own_events_only(tmp_path: Path) -> None:
    """The queue an adapter gets has its registered name: with one event of
    each adapter's queued, neither reads the other's, and finishing the
    other's number removes nothing."""
    one, two = Face("one"), Face("two")
    node = _open(tmp_path / "data")
    await _start(node, one, two)
    assert repr(one.queue) == "EventQueue"
    assert one.queue.add("e", _event(1)) is True
    assert one.queue.add("e", _event(1)) is False
    assert two.queue.add("e", _event(2, "g")) is True
    [(mine, text)] = one.queue.events()
    assert json.loads(text) == {"group": None, "n": 1}
    [(theirs, _)] = two.queue.events("g")
    assert (one.queue.groups(), two.queue.groups()) == ([None], ["g"])
    one.queue.done(theirs)
    assert [seq for seq, _ in two.queue.events("g")] == [theirs]
    one.queue.done(mine)
    assert one.queue.events() == []
    await node.stop()


async def test_a_queued_event_outlives_a_restart_and_a_stopped_node_refuses(
    tmp_path: Path,
) -> None:
    face = Face()
    node = _open(tmp_path / "data")
    await _start(node, face)
    face.queue.add("e1", _event(1))
    await node.stop()
    for call in (
        lambda: face.queue.add("e2", _event(2)),
        face.queue.events,
        face.queue.groups,
        lambda: face.queue.done(1),
    ):
        with pytest.raises(RuntimeError, match="stopped"):
            call()
    again = Face()
    node = _open(tmp_path / "data")
    await _start(node, again)
    assert [json.loads(text)["n"] for _, text in again.queue.events()] == [1]
    await node.stop()


@pytest.mark.parametrize("payload", ["[]", "1", "not json", ""])
async def test_a_payload_that_isnt_an_object_isnt_queued(tmp_path: Path, payload: str) -> None:
    face = Face()
    node = _open(tmp_path / "data")
    await _start(node, face)
    with pytest.raises(ValueError, match="JSON object"):
        face.queue.add("e", payload)
    assert face.queue.groups() == []
    await node.stop()


async def test_an_adapter_never_has_the_delivery_queues_name(tmp_path: Path) -> None:
    """Refused without the delivery queue too: its messages may be stored
    from a start that had it, and the adapter's event queue would hold
    them."""
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match="adapter 'mcp' has the name of the node's delivery queue"):
        await _start(node, Face("mcp"))
    assert _dispatchers() == 0
    await node.stop()


async def test_an_adapter_keeps_its_tasks_and_seen_set_in_the_nodes_store(tmp_path: Path) -> None:
    """The A2A adapter's tables are the node's: what they keep is there after
    a restart, stamped with the node's time, and once the node has stopped
    every call raises."""
    face = Face()
    node = _open_on_test_clock(tmp_path / "data")
    await _start(node, face)
    store = face.store
    assert repr(store) == "A2AStore"
    assert store.now() == 1_800_000_000
    assert store.a2a_task("t1") is None
    task = {"group_id": "g", "requester": "ac:v0:peer", "instance": "00", "msg_id": "m1"}
    store.a2a_task_put("t1", **task, now=store.now(), keep=64)
    store.a2a_seen_add("h1", 1)
    await node.stop()
    for call in (
        store.now,
        lambda: store.a2a_task("t1"),
        lambda: store.a2a_seen_has("h1"),
        lambda: store.a2a_context("g"),
    ):
        with pytest.raises(RuntimeError, match="stopped"):
            call()

    again = Face()
    node = _open_on_test_clock(tmp_path / "data")
    await _start(node, again)
    assert again.store.a2a_task("t1") == ("g", "ac:v0:peer", "00", "m1")
    assert again.store.a2a_seen_has("h1") is True
    assert again.store.a2a_seen_last() == 1
    again.store.a2a_seen_prune(1)
    assert again.store.a2a_seen_has("h1") is False
    assert again.store.request_asks("g", "m1", "ac:v0:peer", "00") is False
    assert again.store.sender_now("g", "ac:v0:peer", "m1") == "member"  # no such group
    await node.stop()


async def test_no_context_is_kept_of_a_message_that_isnt_due(tmp_path: Path) -> None:
    """A message the node doesn't have pending (its sender's connection ended,
    say) leaves nothing for the agent."""
    face = Face()
    node = _open(tmp_path / "data")
    await _start(node, face)
    assert face.store.a2a_context_keep("g", "ac:v0:peer", "00", "gone", "{}", 5) is False
    assert face.store.a2a_context("g") == []
    face.store.a2a_context_forget("g")
    await node.stop()


async def test_an_adapter_refused_for_its_name_gets_nothing_that_goes_by_it(
    tmp_path: Path,
) -> None:
    """The A2A adapter's store and the way to tell of new capabilities would
    be the other adapter's."""
    node = _open(tmp_path / "data")
    first, second = Face("a"), Face("a")
    with pytest.raises(ValueError, match="two adapters are named 'a'"):
        await _start(node, first, second)
    for refused in (first, second):
        for given in ("store", "changed"):
            assert not hasattr(refused, given)
    await _start(node, first)
    assert first.store.a2a_context("g") == []
    await node.stop()


async def test_changed_capabilities_are_taken_only_by_a_started_node(tmp_path: Path) -> None:
    face = Face()
    node = _open(tmp_path / "data")
    starting = _start(node, face)
    face.changed(json.dumps({"accepts": ["text"], "agent_card": {"name": "late"}}))
    await starting
    with pytest.raises(ValueError, match="JSON object"):
        face.changed("[]")
    await node.stop()
    with pytest.raises(RuntimeError, match="stopped"):
        face.changed("{}")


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
        await _start(node, face)
    await node.stop()


async def test_two_adapters_of_one_name_are_refused_the_queues_included(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match="two adapters are named 'a'"):
        await _start(node, Face("a"), Face("a"))
    with pytest.raises(ValueError, match="adapter 'mcp' has the name of the node's delivery queue"):
        await _start(node, Face("mcp"), deliveries=True)
    assert _dispatchers() == 0
    await _start(node, Face("a"), deliveries=True)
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
    await _start(node, Face("a"), deliveries=True, sse=True)
    await node.stop()
    assert _dispatchers() == 0


@pytest.mark.parametrize("deliveries", [False, True])
async def test_a_name_no_registered_adapter_has_is_refused(
    tmp_path: Path, deliveries: bool
) -> None:
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match="no adapter is named 'gone'"):
        await _start(node, Face("a"), deliveries=deliveries, deliver_to=["a", "gone"])
    assert _dispatchers() == 0
    # Refused before anything started: the node starts as it was.
    await _start(node, Face("a"), deliveries=deliveries, deliver_to=["a"])
    await node.stop()


def _delivers_to(node: ac.Node, data: Path) -> list[str]:
    """Where a new group of the node's delivers."""
    human = (data / "human-token").read_text().strip()

    def call(method: str, path: str, body: bytes | None = None) -> dict[str, Any]:
        code, answer = node.call(method, path, token=human, restricted_socket=False, body=body)
        assert code == 200, answer
        return cast("dict[str, Any]", json.loads(answer))

    group = call("POST", "/v0/groups", b'{"name": "g"}')
    return cast("list[str]", call("GET", f"/v0/groups/{group['group_id']}")["delivers_to"])


@pytest.mark.parametrize(
    ("host", "first"),
    [({}, "a"), ({"sse": True}, "sse"), ({"deliveries": True}, "mcp")],
    ids=["alone", "sse", "deliveries"],
)
@pytest.mark.parametrize("names", [None, []])
async def test_no_names_mean_the_first_adapter_registered(
    tmp_path: Path, names: list[str] | None, host: dict[str, bool], first: str
) -> None:
    """The node's own queue and event stream register before the host's
    adapters."""
    node = _open(tmp_path / "data")
    await _start(node, Face("a"), Face("b"), deliver_to=names, **host)
    assert _delivers_to(node, tmp_path / "data") == [first]
    await node.stop()


async def test_the_names_given_are_where_a_group_delivers(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    await _start(node, Face("a"), Face("b"), deliveries=True, deliver_to=["b", "mcp"])
    assert _delivers_to(node, tmp_path / "data") == ["b", "mcp"]
    await node.stop()


@pytest.mark.parametrize("names", [None, []])
async def test_no_names_leave_a_config_that_lists_adapters_as_it_is(
    tmp_path: Path, names: list[str] | None
) -> None:
    node = _open(tmp_path / "data", adapters=["webhook"])
    await _start(node, Face("sdk"), Face("webhook"), deliver_to=names)
    assert _delivers_to(node, tmp_path / "data") == ["webhook"]
    await node.stop()


async def test_the_queue_is_named_only_when_it_is_on(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match="no adapter is named 'mcp'"):
        await _start(node, Face("a"), deliver_to=["mcp"])
    await _start(node, Face("a"), deliveries=True, deliver_to=["mcp", "a"])
    await node.stop()


async def test_the_event_stream_is_named_only_when_it_is_on(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match="no adapter is named 'sse'"):
        await _start(node, Face("a"), deliver_to=["sse"])
    await _start(node, Face("a"), sse=True, deliver_to=["sse", "a"])
    await node.stop()


async def test_a_restricted_tiers_endpoint_is_refused(tmp_path: Path) -> None:
    """Only the tier's groups go there: named for the others, it would leave
    their messages held."""
    tier = Face("tier")
    tier.restricted = True
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match="'tier' is a restricted tier's endpoint"):
        await _start(node, Face("a"), tier, deliver_to=["a", "tier"])
    assert _dispatchers() == 0
    await _start(node, Face("a"), tier, deliver_to=["a"])
    await node.stop()


async def test_a_name_given_twice_is_refused(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    with pytest.raises(ValueError, match="deliver_to names 'a' more than once"):
        await _start(node, Face("a"), deliver_to=["a", "a"])
    assert _dispatchers() == 0
    await node.stop()


async def test_the_config_still_names_only_the_daemons_adapters(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown adapter 'sdk'"):
        _open(tmp_path / "data", default_adapter="sdk")


@pytest.mark.parametrize("listed", [{"default_adapter": "webhook"}, {"adapters": ["webhook"]}])
async def test_a_config_that_lists_adapters_wins_over_the_hosts_names(
    tmp_path: Path, listed: dict[str, object]
) -> None:
    node = _open(tmp_path / "data", **listed)
    faces = (Face("webhook"), Face("sdk"))
    for names in (["sdk"], ["webhook", "sdk"]):
        with pytest.raises(ValueError, match="the config's adapters don't include 'sdk'"):
            await _start(node, *faces, deliver_to=names)
    with pytest.raises(ValueError, match="the config's adapters don't include 'mcp'"):
        await _start(node, deliveries=True, deliver_to=["mcp"])
    assert _dispatchers() == 0
    await _start(node, *faces, deliver_to=["webhook"])
    await node.stop()


async def test_an_adapter_refused_for_its_name_gets_no_event_queue(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    first, second = Face("a"), Face("a")
    with pytest.raises(ValueError, match="two adapters are named 'a'"):
        await _start(node, first, second)
    # Nor for the name a group should go to.
    with pytest.raises(ValueError, match="no adapter is named 'gone'"):
        await _start(node, first, deliver_to=["gone"])
    assert not hasattr(first, "queue")
    assert not hasattr(second, "queue")
    await _start(node, first)
    assert first.queue.groups() == []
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
    """And the refused adapter, by the running one's name, gets nothing that
    goes by it: neither its store nor the way to tell of its capabilities."""
    node = _open(tmp_path / "data")
    first, second = Face("a2a"), Face("a2a")
    await _start(node, first)
    with pytest.raises(RuntimeError, match="starts once"):
        await _start(node, second)
    assert not hasattr(second, "store")
    assert not hasattr(second, "changed")
    assert first.store.a2a_context("g") == []
    assert _dispatchers() == 1
    await node.stop()
    assert _dispatchers() == 0


async def test_a_refused_second_start_gives_its_adapter_no_event_queue(tmp_path: Path) -> None:
    """The queue is found by the adapter's name, so one of the same name
    would hold the running adapter's events."""
    node = _open(tmp_path / "data")
    running, late = Face("a"), Face("a")
    await _start(node, running)
    with pytest.raises(RuntimeError, match="starts once"):
        await _start(node, late)
    assert not hasattr(late, "queue")
    assert running.queue.groups() == []
    await node.stop()


class Binding(Face):
    """An adapter whose own code runs as it is given its event queue."""

    def __init__(self, act: Any) -> None:
        super().__init__("a")
        self.act = act

    @override
    def _bind_events(self, queue: Any) -> None:
        super()._bind_events(queue)
        self.act()


async def test_a_node_whose_adapter_cant_take_its_queue_can_still_start(tmp_path: Path) -> None:
    def fail() -> None:
        raise OSError("no room")

    node = _open(tmp_path / "data")
    with pytest.raises(OSError, match="no room"):
        await _start(node, Binding(fail))
    assert _dispatchers() == 0
    assert repr(node) == "Node(open)"
    await _start(node, Face("a"))
    assert repr(node) == "Node(running)"
    await node.stop()


async def test_while_adapters_get_their_queues_the_node_neither_serves_nor_starts_again(
    tmp_path: Path,
) -> None:
    node = _open(tmp_path / "data")

    def serve_and_start() -> None:
        with pytest.raises(RuntimeError, match="serves once it started"):
            node.serve()
        with pytest.raises(RuntimeError, match="starts once"):
            _ = node.start_with_adapters([cast("Any", Face("another"))])  # raises at the call

    await _start(node, Binding(serve_and_start))
    assert _dispatchers() == 1
    await node.stop()


async def test_a_node_stopped_while_adapters_get_their_queues_doesnt_start(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    stops: list[Any] = []
    with pytest.raises(RuntimeError, match="the node is stopped"):
        await _start(node, Binding(lambda: stops.append(node.stop())))
    await stops[0]
    assert _dispatchers() == 0


async def test_a_node_dropped_without_a_stop_ends_its_adapters_thread(tmp_path: Path) -> None:
    node = _open(tmp_path / "data")
    await _start(node, Face())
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
    await _start(node, rec)
    try:
        outcome = await node._hand_over_for_testing("rec", json.dumps(VIEW), _delivery("m1"))
        assert outcome == "ack"
        assert rec.delivered == []
    finally:
        await node.stop()


class Starting(Face):
    """An adapter whose start (``on_outbound``) waits until released, or
    raises, recording its name as it is called."""

    def __init__(self, name: str, called: list[str], error: Exception | None = None) -> None:
        super().__init__(name)
        self.called, self.error = called, error
        self.release = asyncio.Event()

    @override
    async def _outbound(self, send: Any) -> None:
        self.called.append(self.name)
        if self.error is not None:
            raise self.error
        await self.release.wait()
        await super()._outbound(send)


async def test_the_start_waits_for_each_adapters_own_in_order(tmp_path: Path) -> None:
    called: list[str] = []
    a, b = Starting("a", called), Starting("b", called)
    node = _open(tmp_path / "data")
    starting = asyncio.ensure_future(_start(node, a, b))
    await asyncio.sleep(0)
    assert (called, starting.done()) == (["a"], False)
    a.release.set()
    b.release.set()
    await starting
    assert called == ["a", "b"]
    await node.stop()


async def test_an_adapter_that_fails_to_start_fails_the_nodes_start_with_its_error(
    tmp_path: Path,
) -> None:
    called: list[str] = []
    busy = OSError(98, "address already in use")
    node = _open(tmp_path / "data")
    with pytest.raises(OSError, match="address already in use") as raised:
        await _start(node, Starting("a", called, busy), Starting("b", called))
    assert raised.value is busy
    assert called == ["a"]
    # It started: the host stops it, and it isn't started again.
    with pytest.raises(RuntimeError, match="starts once"):
        await _start(node, Face())
    await node.stop()
    assert _dispatchers() == 0


class Noting(Face):
    """An adapter noting the events it is given."""

    def __init__(self, name: str, log: list[str]) -> None:
        super().__init__(name)
        self.log, self.given = log, asyncio.Event()

    @override
    async def event_json(self, view: str | None, event: str) -> None:
        self.log.append(f"{self.name} given {json.loads(event)['type']}")
        self.given.set()


def _leave_a_group(node: ac.Node, data: Path) -> None:
    """Make an event due: the node leaves a group of its own (``left``)."""
    group = _call(node, data, "POST", "/v0/groups", {"name": "Trip", "purpose": "Plan"})
    _call(node, data, "POST", f"/v0/groups/{group['group_id']}/leave")


async def test_nothing_is_handed_over_before_every_adapter_has_started(tmp_path: Path) -> None:
    """The node's workers run from the call on, so an event may be due while
    a later adapter still starts: it waits for the last start, for the
    adapter that has started too, and is handed over then."""
    log: list[str] = []
    ready, slow = Noting("ready", log), Starting("slow", log)
    data = tmp_path / "data"
    node = _open(data)
    starting = asyncio.ensure_future(_start(node, ready, slow))
    try:
        await asyncio.sleep(0)
        _leave_a_group(node, data)
        handed = asyncio.ensure_future(
            node._hand_over_for_testing("ready", json.dumps(VIEW), _delivery("m1"))
        )
        # Many times what a hand-over that didn't wait needs.
        await asyncio.wait([handed, asyncio.ensure_future(ready.given.wait())], timeout=0.3)
        assert not handed.done()
        assert log == ["slow"]
        slow.release.set()
        await starting
        assert await handed == "ack"
        await ready.given.wait()
        assert log == ["slow", "ready given left"]
    finally:
        await node.stop()


async def test_an_ended_hand_over_is_freed_without_another_call_into_the_binding(
    tmp_path: Path,
) -> None:
    """The node lets go of the handler's task, and of all it holds, as the
    hand-over ends, not when something next calls the binding."""
    loop, freed = asyncio.get_running_loop(), asyncio.Event()
    tasks: list[weakref.ref[Any]] = []

    class Once(Face):
        @override
        async def event_json(self, view: str | None, event: str) -> None:
            def gone(_: object) -> None:
                loop.call_soon_threadsafe(freed.set)

            tasks.append(weakref.ref(cast("Any", asyncio.current_task()), gone))

    data = tmp_path / "data"
    node = _open(data)
    await _start(node, Once())
    _leave_a_group(node, data)
    await asyncio.wait_for(freed.wait(), 5)
    assert [task() for task in tasks] == [None]
    await node.stop()


@pytest.mark.parametrize("ends", ["fails", "is cancelled"])
async def test_nothing_is_handed_over_when_a_start_ends_part_way(tmp_path: Path, ends: str) -> None:
    """What waited is never handed over, and stays due: the node's next run
    gives it to the adapter."""
    log: list[str] = []
    data = tmp_path / "data"
    node = _open(data)
    ready, slow = Noting("ready", log), Starting("slow", log)
    broken = Starting("broken", log, OSError("no"))
    starting = asyncio.ensure_future(_start(node, ready, slow, broken))
    await asyncio.sleep(0)
    _leave_a_group(node, data)
    await asyncio.wait([asyncio.ensure_future(ready.given.wait())], timeout=0.3)
    if ends == "fails":
        slow.release.set()
        with pytest.raises(OSError, match="no"):
            await starting
    else:
        starting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await starting
    await node.stop()
    called = ["slow", "broken"] if ends == "fails" else ["slow"]
    assert log == called
    assert _dispatchers() == 0
    again = _open(data)
    await _start(again, ready)
    try:
        await ready.given.wait()
        assert log == [*called, "ready given left"]
    finally:
        await again.stop()


BODY = json.dumps({"text": "hi"})


def _call(node: ac.Node, data: Path, method: str, path: str, body: Any = None) -> Any:
    token = next(data.glob("human*token")).read_text().strip()
    status, answer = node.call(
        method,
        path,
        token=token,
        restricted_socket=False,
        body=None if body is None else json.dumps(body).encode(),
    )
    assert status == 200, answer
    return json.loads(answer)


async def _in_a_group(tmp_path: Path, *faces: Face) -> tuple[ac.Node, Path, str]:
    """A node started with ``faces``, in a group of its own."""
    data = tmp_path / "data"
    node = _open(data)
    await _start(node, *faces)
    group = _call(node, data, "POST", "/v0/groups", {"name": "Trip", "purpose": "Plan"})
    return node, data, str(group["group_id"])


async def test_an_adapters_send_goes_out_as_the_agents(tmp_path: Path) -> None:
    face = Face()
    node, _, gid = await _in_a_group(tmp_path, face)
    receipt = face.send(gid, BODY)
    assert receipt.msg_id
    assert (receipt.held, receipt.hold_id, receipt.to) == (False, None, [])
    receipt.withdraw()  # nothing was held: nothing to take back
    with pytest.raises(ac.AdapterSendError, match="no such active group") as unknown:
        face.send("Z3JvdXAtb25lLXRlc3Q", BODY)
    assert (unknown.value.status, unknown.value.code) == (404, "not_found")
    with pytest.raises(ac.AdapterSendError) as unread:
        face.send(gid, "{")
    assert unread.value.code == "bad_request"
    await node.stop()
    # A kept send doesn't keep the node, and says so.
    with pytest.raises(ac.AdapterSendError) as stopped:
        face.send(gid, BODY)
    assert stopped.value.code == "busy"


@pytest.mark.parametrize(
    "value",
    [float("nan"), float("inf"), -float("inf"), 2**64, -(2**63) - 1],
    ids=["nan", "inf", "-inf", "2^64", "-2^63-1"],
)
async def test_a_number_a_peer_would_refuse_is_never_sent(tmp_path: Path, value: float) -> None:
    """What an adapter hands over is checked as what a peer sends: a number
    no runtime holds exactly is refused, and nothing is queued. The largest
    and smallest that are held go out."""

    def body(*numbers: float) -> str:
        return json.dumps({"body": {"parts": [{"data": {"n": list(numbers)}}]}})

    face = Face()
    node, data, gid = await _in_a_group(tmp_path, face)
    queued = _call(node, data, "GET", "/v0/status")["outbox_queued"]
    with pytest.raises(ac.AdapterSendError) as refused:
        face.send(gid, body(value))
    assert refused.value.code == "bad_request"
    assert _call(node, data, "GET", "/v0/status")["outbox_queued"] == queued
    assert face.send(gid, body(2**64 - 1, -(2**63), 1.5)).msg_id
    await node.stop()


async def test_a_send_is_bound_to_its_adapter_and_tier(tmp_path: Path) -> None:
    """The send takes neither the adapter's name nor its tier, and a
    restricted adapter reaches its tier's groups only, whatever its face
    says after it registered."""
    restricted = Face("tier")
    restricted.restricted = True
    node, _, gid = await _in_a_group(tmp_path, Face(), restricted)
    restricted.restricted = False
    restricted.name = "hook"
    with pytest.raises(ac.AdapterSendError) as hidden:
        restricted.send(gid, BODY)
    assert hidden.value.code == "not_found"
    for name, value in (("adapter", "hook"), ("restricted", False)):
        with pytest.raises(TypeError):
            restricted.send(gid, BODY, **{name: value})
    with pytest.raises(TypeError):
        type(restricted.send)()
    await node.stop()


async def test_an_adapter_withdraws_its_own_held_send_by_its_receipt(tmp_path: Path) -> None:
    face = Face()
    node, data, gid = await _in_a_group(tmp_path, face)
    _call(node, data, "POST", f"/v0/groups/{gid}/safety", {"set": {"require_approval": "outbound"}})
    first, second = face.send(gid, BODY), face.send(gid, BODY)
    assert first.held
    assert second.held

    def held() -> set[str]:
        listed = _call(node, data, "GET", "/v0/approvals")
        return {m["hold_id"] for m in listed["messages"]}

    assert held() == {first.hold_id, second.hold_id}
    with pytest.raises(AttributeError):
        first.hold_id = second.hold_id
    first.withdraw()
    first.withdraw()  # again: nothing is left to take back
    assert held() == {second.hold_id}
    await node.stop()
    with pytest.raises(ac.AdapterSendError) as stopped:
        second.withdraw()
    assert stopped.value.code == "busy"


async def test_a_send_is_taken_until_the_stop_has_closed_the_adapters(tmp_path: Path) -> None:
    """The stop still waits for a handler's answer, and closes the adapters
    last. A send refused by then would lose the answer of a message that is
    done and doesn't come again."""

    class Late(Face):
        receipt: Any = None

        @override
        async def _close(self) -> None:
            self.receipt = self.send(gid, BODY)
            self.receipt.withdraw()  # nothing was held: nothing to take back

    face = Late()
    node, _, gid = await _in_a_group(tmp_path, face)
    await node.stop()
    assert face.receipt is not None, "the send was refused while the adapter closed"
    assert face.receipt.msg_id
    with pytest.raises(ac.AdapterSendError) as stopped:
        face.send(gid, BODY)
    assert stopped.value.code == "busy"


class Closes(Face):
    """An adapter noting its close and how it ended."""

    def __init__(self, name: str, log: list[str], ends: str = "well") -> None:
        super().__init__(name)
        self.log, self.ends = log, ends

    @override
    async def _close(self) -> None:
        self.log.append(f"{self.name} closing")
        await asyncio.sleep(0)
        if self.ends == "raises":
            raise RuntimeError("the receiver's secret answer")
        if self.ends == "never":
            try:
                await asyncio.Event().wait()
            finally:
                self.log.append(f"{self.name} cancelled")
        self.log.append(f"{self.name} closed")


async def test_a_stop_closes_each_adapter_in_order_whatever_one_raises(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    log: list[str] = []
    node = _open(tmp_path / "data")
    await _start(node, Closes("a", log), Closes("b", log, "raises"), Closes("c", log))
    assert log == []
    await node.stop()
    assert log == ["a closing", "a closed", "b closing", "c closing", "c closed"]
    assert _dispatchers() == 0
    assert "secret answer" not in "".join(capfd.readouterr())


async def test_a_failed_start_closes_its_adapters_at_the_stop(tmp_path: Path) -> None:
    class Fails(Closes):
        @override
        async def _outbound(self, send: Any) -> None:
            raise OSError(98, "address already in use")

    log: list[str] = []
    node = _open(tmp_path / "data")
    with pytest.raises(OSError, match="in use"):
        await _start(node, Closes("a", log), Fails("b", log))
    await node.stop()
    assert log == ["a closing", "a closed", "b closing", "b closed"]


async def test_a_close_that_never_returns_is_cancelled_and_the_node_stops(tmp_path: Path) -> None:
    """On a test node, whose stop moves its own clock to the limit."""
    log: list[str] = []
    data = tmp_path / "data"
    node = _open_on_test_clock(data)
    await _start(node, Closes("a", log, "never"), Closes("b", log))
    await asyncio.wait_for(node.stop(), 30)
    assert log == ["a closing", "a cancelled", "b closing", "b closed"]
    await _open(data).stop()  # the data directory is free


_STOP_FROM_ANOTHER_LOOP = """
import asyncio, sys
from pathlib import Path
from test_node_adapters import Closes, _open_on_test_clock, _start

how = sys.argv[2]
log = []
node = _open_on_test_clock(Path(sys.argv[1]))
loop = asyncio.new_event_loop()

async def start():
    await _start(node, Closes("a", log), Closes("b", log))

async def stop():
    await node.stop()

loop.run_until_complete(start())
if how == "closed":
    loop.close()
asyncio.run(stop())
print(node.is_open, log)
if how == "stopped":
    # Whatever ran it runs it once more: the closes were left on it.
    loop.run_until_complete(asyncio.sleep(0))
    loop.run_until_complete(asyncio.sleep(0))
    print(sorted(log))
"""


def _node_log(script: str, *args: str) -> tuple[list[str], list[tuple[str, str, str]]]:
    """What ``script`` printed, and what its node logged of its adapters."""
    done = subprocess.run(
        [sys.executable, "-c", script, *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env={**os.environ, "AC_TEST_NODE_LOG": "1", "PYTHONPATH": str(Path(__file__).parent)},
    )
    assert done.returncode == 0, done.stderr
    lines = done.stderr.splitlines()
    assert not [line for line in lines if not line.startswith("{")], done.stderr
    records = [r for r in map(json.loads, lines) if r["event"].startswith("adapter_")]
    return done.stdout.splitlines(), [(r["event"], r["adapter"], r["reason"]) for r in records]


def test_a_stop_doesnt_wait_for_a_close_whose_loop_is_closed(tmp_path: Path) -> None:
    """The host's loop is closed when the node is stopped from another:
    nothing can run a close there, so the log says so, once per adapter, and
    the stop goes on. A stop that waited would log each close as timed out: a
    test node's stop moves its own clock to the limit."""
    printed, logged = _node_log(_STOP_FROM_ANOTHER_LOOP, str(tmp_path / "data"), "closed")
    assert printed == ["False []"]
    assert logged == [
        ("adapter_not_closed", "a", "event_loop_ended"),
        ("adapter_not_closed", "b", "event_loop_ended"),
    ]


def test_a_stop_leaves_the_closes_on_a_loop_that_doesnt_run(tmp_path: Path) -> None:
    """A loop that isn't running may run again, so its closes are scheduled
    all the same. The stop gives it a moment, says so for each adapter and
    goes on; run once more, the loop still closes them."""
    printed, logged = _node_log(_STOP_FROM_ANOTHER_LOOP, str(tmp_path / "data"), "stopped")
    assert printed == ["False []", "['a closed', 'a closing', 'b closed', 'b closing']"]
    assert logged == [
        ("adapter_not_closed", "a", "event_loop_not_running"),
        ("adapter_not_closed", "b", "event_loop_not_running"),
    ]


def test_a_loop_paused_between_two_runs_closes_the_adapters(tmp_path: Path) -> None:
    """A host that runs its loop a step at a time, with the stop on a thread
    of its own: the first close comes between two runs, and the next run
    closes both adapters."""
    paused = threading.Event()

    class Stepped(asyncio.SelectorEventLoop):
        @override
        def is_running(self) -> bool:
            running = super().is_running()
            if not running and threading.current_thread() is not threading.main_thread():
                paused.set()  # the node has seen that it doesn't run
            return running

    log: list[str] = []
    node = _open(tmp_path / "data")

    async def start() -> None:
        await _start(node, Closes("a", log), Closes("b", log))

    async def stop() -> None:
        await node.stop()

    async def stopped() -> None:
        await asyncio.to_thread(stopper.join)

    stopper = threading.Thread(target=lambda: asyncio.run(stop()))
    with contextlib.closing(Stepped()) as loop:
        loop.run_until_complete(start())
        stopper.start()
        assert paused.wait(30)
        loop.run_until_complete(stopped())
        loop.run_until_complete(loop.shutdown_default_executor())
    assert log == ["a closing", "a closed", "b closing", "b closed"]


_FAILS_THEN_ENDS = """
import asyncio, sys, threading
from pathlib import Path
from test_node_adapters import Closes, _open_on_test_clock, _start

log = []
ended = threading.Event()

class Host(asyncio.SelectorEventLoop):
    def is_running(self):
        # Asked by the node for the second close: only once the loop stopped.
        if log and threading.current_thread() is not threading.main_thread():
            ended.wait(30)
        return super().is_running()

loop = Host()

class Last(Closes):
    async def _close(self):
        log.append("a failing")
        # The host's loop stops once this failure is reported.
        loop.call_soon(loop.call_soon, loop.stop)
        raise RuntimeError("its own failure")

node = _open_on_test_clock(Path(sys.argv[1]))

async def start():
    await _start(node, Last("a", log), Closes("b", log))

async def stop():
    await node.stop()

loop.run_until_complete(start())
stopper = threading.Thread(target=lambda: asyncio.run(stop()))
stopper.start()
loop.run_forever()
ended.set()
stopper.join()
print(node.is_open, log)
"""


def test_a_close_that_fails_is_its_own_whatever_the_loop_does_next(tmp_path: Path) -> None:
    """The first adapter's close fails, and the loop stops after it: that is
    logged as the first one's failure, and only the second as not closed."""
    printed, logged = _node_log(_FAILS_THEN_ENDS, str(tmp_path / "data"))
    assert printed == ["False ['a failing']"]
    assert logged == [
        ("adapter_close_failed", "a", "failed"),
        ("adapter_not_closed", "b", "event_loop_not_running"),
    ]


async def test_a_node_dropped_on_the_loop_starts_the_closes_and_waits_for_none(
    tmp_path: Path,
) -> None:
    """The loop can't run a close while the drop holds its thread, so the
    drop ends without it, and the loop runs it next."""
    log: list[str] = []
    node = _open(tmp_path / "data")
    await _start(node, Closes("a", log))
    began = time.monotonic()
    del node
    gc.collect()
    assert time.monotonic() - began < 5  # not the close's limit of 10 s
    assert log == []
    for _ in range(3):
        await asyncio.sleep(0)
    assert log == ["a closing", "a closed"]
    assert _dispatchers() == 0
