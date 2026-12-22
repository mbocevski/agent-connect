"""An adapter's face for the Rust node (``agentconnect._node_adapter``): it
refuses the adapters the node can't run yet, by name and hook, and reads the
node's JSON into the objects the adapter takes, answering as the Python
runtime's delivery does."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, cast, override

import pytest

import agentconnect_core as ac
from agentconnect._node_adapter import REFUSED, NodeAdapter, Receives
from agentconnect.adapter import (
    Capabilities,
    Delivery,
    DeliveryResult,
    Event,
    GroupView,
    RecordingAdapter,
    Sender,
)

GROUP = GroupView(group_id="g1", name="Trip", purpose="Plan the offsite", epoch=3, floor="free")
VIEW = asdict(GROUP)


def _delivery(msg_id: str = "m1") -> Delivery:
    return Delivery(
        group_id="g1",
        msg_id=msg_id,
        kind="a2a.message",
        body={"text": "hi"},
        sender=Sender("ac:v0:peer", "00000000000000aa", "Peer", verified=False),
        to=["*"],
        addressed_to_me=True,
        scope="Plan the offsite",
        trust_state={"members": 2},
        origin="ac:v0:peer",
        hop=0,
        inner={},
    )


class Receiver:
    """An adapter that only receives: what runs on the node."""

    def __init__(self, answer: DeliveryResult = DeliveryResult.ACK) -> None:
        self.name = "receiver"
        self.times_deliveries = False
        self.answer = answer
        self.got: list[tuple[GroupView, Sender, list[str], Delivery]] = []
        self.events: list[tuple[GroupView | None, Event]] = []
        self.ignored: list[str] = []

    def capabilities(self) -> Capabilities:
        return Capabilities(accepts=["text"], agent_card={"name": "r"}, answers=False)

    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        self.got.append((group, sender, to, inner))
        return self.answer

    async def on_event(self, group: GroupView | None, event: Event) -> None:
        self.events.append((group, event))

    def ignored_cancel(self, group: str) -> None:
        self.ignored.append(group)


class Raising(Receiver):
    """An adapter whose delivery raises."""

    @override
    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        raise RuntimeError("the agent is down")


def _face(adapter: object) -> NodeAdapter:
    return NodeAdapter(cast("Receives", adapter))


@pytest.mark.parametrize("hook", sorted(REFUSED))
def test_an_adapter_the_node_cant_run_is_refused_by_name_and_hook(hook: str) -> None:
    adapter = Receiver()
    setattr(adapter, hook, lambda *_: None)
    with pytest.raises(ValueError, match=f"adapter 'receiver' has {hook}: .*Rust node yet"):
        _face(adapter)


def test_the_recording_adapter_sends_so_the_node_refuses_it() -> None:
    with pytest.raises(ValueError, match="has on_outbound: it sends messages"):
        _face(RecordingAdapter())


def test_an_adapter_without_a_name_is_refused() -> None:
    adapter = Receiver()
    adapter.name = cast("Any", None)
    with pytest.raises(ValueError, match="name is a string"):
        _face(adapter)


def test_its_capabilities_are_the_fields_the_node_reads() -> None:
    caps = json.loads(_face(Receiver()).capabilities_json())
    assert caps == {"accepts": ["text"], "agent_card": {"name": "r"}, "answers": False}


async def test_a_delivery_is_read_as_the_python_runtime_hands_it_over() -> None:
    adapter = Receiver()
    face = _face(adapter)
    sent = _delivery()
    answer = await face.deliver_json(json.dumps(VIEW), json.dumps(sent.to_json()))
    assert answer == "ack"
    ((group, sender, to, inner),) = adapter.got
    assert group == GROUP
    assert inner == sent
    assert (sender, to) == (sent.sender, sent.to)


async def test_anything_but_an_ack_is_a_retry_and_an_exception_reaches_the_node() -> None:
    adapter = Receiver(DeliveryResult.RETRY)
    face = _face(adapter)
    text = json.dumps(_delivery().to_json())
    assert await face.deliver_json(json.dumps(VIEW), text) == "retry"
    adapter.answer = cast("Any", None)
    assert await face.deliver_json(json.dumps(VIEW), text) == "retry"

    with pytest.raises(RuntimeError, match="the agent is down"):
        await _face(Raising()).deliver_json(json.dumps(VIEW), text)


async def test_an_event_is_read_with_its_group_or_none() -> None:
    adapter = Receiver()
    face = _face(adapter)
    event = {"type": "joined", "group_id": "g1", "data": {"epoch": 3}, "event_id": "e1"}
    await face.event_json(json.dumps(VIEW), json.dumps(event))
    await face.event_json(None, json.dumps({**event, "group_id": None, "data": {}}))
    (group, first), (none, second) = adapter.events
    assert group == GROUP
    assert first == Event(type="joined", group_id="g1", data={"epoch": 3}, event_id="e1")
    assert none is None
    assert second == Event(type="joined", group_id=None, data={}, event_id="e1")


class Deaf:
    """An adapter without the optional ``ignored_cancel`` hook."""

    name = "deaf"

    def capabilities(self) -> Capabilities:
        return Capabilities()

    async def deliver(self, *_: object) -> DeliveryResult:
        return DeliveryResult.ACK

    async def on_event(self, *_: object) -> None:
        return None


class Waiting(Receiver):
    """An adapter that waits before it hands a delivery over, and asks the
    check it was bound after its wait."""

    def __init__(self) -> None:
        super().__init__()
        self.deliverable: Any = None

    def bind_deliverable(self, check: Any) -> None:
        self.deliverable = check


def test_a_waiting_adapter_asks_the_nodes_check_by_group_sender_instance_and_id() -> None:
    adapter = Waiting()
    asked: list[tuple[str, str, str, str]] = []

    def check(group: str, sender: str, instance: str, msg_id: str) -> bool:
        asked.append((group, sender, instance, msg_id))
        return msg_id == "m1"

    _face(adapter)._bind_deliverable(check)
    assert adapter.deliverable(_delivery("m1")) is True
    assert adapter.deliverable(_delivery("m2")) is False
    assert asked == [
        ("g1", "ac:v0:peer", "00000000000000aa", "m1"),
        ("g1", "ac:v0:peer", "00000000000000aa", "m2"),
    ]


def test_the_checks_failure_reaches_the_adapter_never_a_false() -> None:
    adapter = Waiting()

    def check(*_: str) -> bool:
        raise RuntimeError("the node is stopping")

    _face(adapter)._bind_deliverable(check)
    with pytest.raises(RuntimeError, match="stopping"):
        adapter.deliverable(_delivery())


def test_an_adapter_that_doesnt_wait_is_bound_no_check() -> None:
    _face(Receiver())._bind_deliverable(lambda *_: True)  # nothing to bind, and no error


def test_a_face_says_whether_the_adapter_times_its_deliveries() -> None:
    adapter = Receiver()
    assert not _face(adapter).times_deliveries  # the node does, then
    adapter.times_deliveries = True
    assert _face(adapter).times_deliveries


def test_an_ignored_cancel_reaches_only_an_adapter_with_the_hook() -> None:
    adapter = Receiver()
    _face(adapter).ignored_cancel("g1")
    assert adapter.ignored == ["g1"]
    _face(Deaf()).ignored_cancel("g1")  # nothing to tell, and no error


async def test_the_node_takes_the_face_and_refuses_the_adapter_itself(tmp_path: Path) -> None:
    data = tmp_path / "data"
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(data), "keystore": "file"},
    }
    node = ac.Node.open(
        json.dumps(tables),
        config_path=tmp_path / "config.toml",
        root_owned=False,
        environ={},
    )
    with pytest.raises(ValueError, match="has no capabilities_json"):
        node.start(False, False, adapters=cast("Any", [Receiver()]))
    node.start(False, False, adapters=[_face(Receiver())])
    await node.stop()
