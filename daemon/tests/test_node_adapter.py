"""An adapter's face for the Rust node (``agentconnect._node_adapter``): it
refuses the adapters the node can't run yet, by name and hook, and reads the
node's JSON into the objects the adapter takes, answering as the Python
runtime's delivery does."""

from __future__ import annotations

import asyncio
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
    OutboundSend,
    RecordingAdapter,
    Sender,
    SendReceipt,
    enrich_event_data,
    short_id_from_fingerprint,
)
from agentconnect.callback import CallbackAdapter
from agentconnect.clock import FakeClock
from agentconnect.runtime import ApiError

GROUP = GroupView(group_id="g1", name="Trip", purpose="Plan the offsite", epoch=3, floor="free")
VIEW = asdict(GROUP)


def _delivery(msg_id: str = "m1") -> Delivery:
    return Delivery(
        group_id="g1",
        msg_id=msg_id,
        kind="a2a.message",
        body={"text": "hi"},
        sender=Sender(
            "ac:v0:peer", "00000000000000aa", "Peer", verified=False, new_since_verified=False
        ),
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
    with pytest.raises(ValueError, match=f"adapter 'receiver' has {hook}: .*can.t run on the node"):
        _face(adapter)


def test_an_adapter_without_a_name_is_refused() -> None:
    adapter = Receiver()
    adapter.name = cast("Any", None)
    with pytest.raises(ValueError, match="name is a string"):
        _face(adapter)


def test_its_capabilities_are_the_fields_the_node_reads() -> None:
    caps = json.loads(_face(Receiver()).capabilities_json())
    assert caps == {
        "accepts": ["text"],
        "agent_card": {"name": "r"},
        "card_expected": False,
        "card_unavailable": None,
        "answers": False,
    }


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


class Queue:
    """The binding's event queue, in memory: payloads as JSON text."""

    def __init__(self) -> None:
        self.rows: dict[int, tuple[str, str]] = {}

    def add(self, event_id: str, payload: str) -> bool:
        if any(event_id == queued for queued, _ in self.rows.values()):
            return False
        self.rows[len(self.rows) + 1] = (event_id, payload)
        return True

    def events(self, group_id: str | None = None, limit: int = 100) -> list[tuple[int, str]]:
        rows = [(seq, text) for seq, (_, text) in self.rows.items()]
        return [r for r in rows if json.loads(r[1])["group"] == group_id][:limit]

    def groups(self) -> list[str | None]:
        return [json.loads(text)["group"] for _, text in self.rows.values()]

    def done(self, seq: int) -> None:
        self.rows.pop(seq, None)


class Keeping(Receiver):
    """An adapter that keeps its events until a callback took them."""

    def __init__(self) -> None:
        super().__init__()
        self.queue: Any = None

    def bind_events(self, queue: Any) -> None:
        self.queue = queue


def test_an_adapter_that_keeps_events_gets_its_queue_with_payloads_as_objects() -> None:
    adapter = Keeping()
    _face(adapter)._bind_events(Queue())
    queue = adapter.queue
    assert queue.add("e1", {"group": None, "n": 1}) is True
    assert queue.add("e1", {"group": None, "n": 1}) is False
    assert queue.add("e2", {"group": "g", "n": 2}) is True
    assert queue.groups() == [None, "g"]
    assert queue.events() == [(1, {"group": None, "n": 1})]
    assert queue.events("g", limit=0) == []
    queue.done(1)
    assert queue.events() == []
    assert queue.events("g") == [(2, {"group": "g", "n": 2})]


def test_an_adapter_that_keeps_no_events_is_bound_no_queue() -> None:
    _face(Receiver())._bind_events(Queue())  # nothing to bind, and no error


def test_the_callback_adapter_times_its_own_deliveries() -> None:
    async def callback(_payload: dict[str, Any]) -> None:
        return None

    assert not _face(Receiver()).times_deliveries  # the node does, then
    assert _face(CallbackAdapter(callback, callback, FakeClock())).times_deliveries


class Keeps(Receiver):
    """An adapter that keeps messages, in the node's store when it runs there,
    and whose capabilities change after its start."""

    def __init__(self) -> None:
        super().__init__()
        self.store: Any = None
        self.notify: Any = None
        self.card: dict[str, Any] | None = None

    @override
    def capabilities(self) -> Capabilities:
        return Capabilities(accepts=["text"], agent_card=self.card)

    def withdraw(self, *_: object) -> list[dict[str, Any]]:
        raise AssertionError("the node withdraws what it keeps")

    def bind_store(self, _: object) -> None:
        raise AssertionError("the daemon's store isn't the node's")

    def bind_clock(self, _: object) -> None:
        raise AssertionError("the node's store has its own time")

    def bind_node_store(self, store: Any) -> None:
        self.store = store

    def bind_capabilities_changed(self, notify: Any) -> None:
        self.notify = notify


def test_an_adapter_that_keeps_in_the_nodes_store_is_taken_and_given_it() -> None:
    adapter = Keeps()
    face = _face(adapter)
    for hook in REFUSED:
        assert not hasattr(face, hook), "the binding refuses these by name"
    store = cast("Any", object())
    face._bind_a2a_store(store)
    assert adapter.store is store


def test_changed_capabilities_reach_the_node_whole() -> None:
    adapter = Keeps()
    told: list[dict[str, Any]] = []
    _face(adapter)._bind_capabilities_changed(lambda text: told.append(json.loads(text)))
    adapter.card = {"name": "late"}
    adapter.notify()
    (now,) = told
    assert (now["agent_card"], now["card_expected"]) == ({"name": "late"}, False)


def test_an_adapter_without_those_hooks_is_bound_neither() -> None:
    face = _face(Receiver())
    face._bind_a2a_store(cast("Any", object()))  # nothing to bind, and no error
    face._bind_capabilities_changed(lambda _: None)


def test_an_ignored_cancel_reaches_only_an_adapter_with_the_hook() -> None:
    adapter = Receiver()
    _face(adapter).ignored_cancel("g1")
    assert adapter.ignored == ["g1"]
    _face(Deaf()).ignored_cancel("g1")  # nothing to tell, and no error


class Receipt:
    """The node's receipt, recording its withdrawal, or refusing it."""

    def __init__(self, *, held: bool, refuse: Exception | None = None) -> None:
        self.msg_id, self.held = "m9", held
        self.hold_id = "h9" if held else None
        self.to = ["ac:v0:b"]
        self.refuse, self.withdrawn = refuse, 0

    def withdraw(self) -> None:
        if self.refuse is not None:
            raise self.refuse
        self.withdrawn += 1


def _node_error(status: int, code: str, message: str) -> ac.AdapterSendError:
    e = ac.AdapterSendError(message)
    e.status, e.code = status, code
    return e


async def _send_of(send: Any) -> OutboundSend:
    """What the recording adapter is given as its send, over the node's."""
    adapter = RecordingAdapter()
    await _face(adapter)._outbound(send)
    assert adapter.send is not None
    return adapter.send


async def test_an_adapters_send_reaches_the_node_and_answers_a_receipt() -> None:
    sent: list[tuple[Any, Any]] = []
    receipt = Receipt(held=True)

    def node(*args: Any, **kwargs: Any) -> Receipt:
        sent.append((args, kwargs))
        return receipt

    send = await _send_of(node)
    got = await send("g1", {"text": "hé"}, ["*"], "a2a.task", ["m1"], addressee=["b"], instance="i")
    assert isinstance(got, SendReceipt)
    assert (got, got.held, got.hold_id, got.to) == ("m9", True, "h9", ("ac:v0:b",))
    (((group, body, *rest), named),) = sent
    assert (group, json.loads(body)) == ("g1", {"text": "hé"})
    assert rest == [["*"], "a2a.task", ["m1"]]
    assert named == {"addressee": ["b"], "instance": "i"}
    assert receipt.withdrawn == 0
    await got.withdraw()
    assert receipt.withdrawn == 1

    receipt = Receipt(held=False)
    plain = await send("g1", {})
    assert isinstance(plain, SendReceipt)
    await plain.withdraw()  # nothing was held
    assert (plain.held, plain.hold_id, receipt.withdrawn) == (False, None, 0)


async def test_a_refusal_of_the_node_is_the_runtimes_error() -> None:
    def refuses(*_: Any, **__: Any) -> Receipt:
        raise _node_error(404, "not_found", "no such active group")

    send = await _send_of(refuses)
    with pytest.raises(ApiError, match="no such active group") as refused:
        await send("g1", {})
    assert (refused.value.status, refused.value.code) == (404, "not_found")

    held = Receipt(held=True, refuse=_node_error(503, "busy", "the node is stopping"))
    got = await (await _send_of(lambda *_, **__: held))("g1", {})
    assert isinstance(got, SendReceipt)
    with pytest.raises(ApiError, match="stopping") as stopping:
        await got.withdraw()
    assert (stopping.value.status, stopping.value.code) == (503, "busy")


async def test_an_adapters_failed_start_reaches_the_node_and_one_without_is_fine() -> None:
    class Busy(Receiver):
        async def on_outbound(self, send: OutboundSend) -> None:
            raise OSError(98, "address already in use")

    with pytest.raises(OSError, match="in use"):
        await _face(Busy())._outbound(cast("Any", None))
    await _face(Receiver())._outbound(cast("Any", None))


async def test_the_nodes_stop_closes_an_adapter_that_has_a_close() -> None:
    class Closes(Receiver):
        closed = 0

        async def close(self) -> None:
            self.closed += 1

    adapter = Closes()
    await _face(adapter)._close()
    assert adapter.closed == 1
    await _face(Receiver())._close()  # nothing to close, and no error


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
        _ = node.start_with_adapters(cast("Any", [Receiver()]))  # raises at the call
    await node.start_with_adapters([_face(Receiver())])
    await node.stop()


async def test_an_event_no_callback_took_is_handed_over_after_the_nodes_restart(
    tmp_path: Path, fake_clock: FakeClock
) -> None:
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.test"},
        "daemon": {"data_dir": str(tmp_path / "data"), "keystore": "file"},
    }
    taken: list[str] = []
    done = asyncio.Event()

    async def callback(payload: dict[str, Any]) -> None:
        taken.append(payload["event_id"])
        done.set()

    async def start() -> tuple[ac.Node, CallbackAdapter]:
        node = ac.Node.open(
            json.dumps(tables),
            config_path=tmp_path / "config.toml",
            root_owned=False,
            environ={},
        )
        adapter = CallbackAdapter(callback, callback, fake_clock)
        await node.start_with_adapters([NodeAdapter(adapter)])
        return node, adapter

    node, adapter = await start()
    await adapter.on_event(GROUP, Event("member_joined", "g1", {}, "e1"))
    await node.stop()  # the adapter never opened
    assert taken == []

    node, adapter = await start()
    adapter.open()
    await asyncio.wait_for(done.wait(), 5)
    await node.stop()
    assert taken == ["e1"]

    node, _ = await start()
    await node.stop()
    assert taken == ["e1"]


def test_an_event_says_the_short_id_wherever_it_names_somebody() -> None:
    ada, bob = (ac.Identity.generate() for _ in range(2))
    shorts = [short_id_from_fingerprint(one.fingerprint) for one in (ada, bob)]
    event = {
        "members": [
            {"identity": ada.id, "display_name": "Ada", "role": "owner"},
            {"identity": bob.id, "fingerprint": bob.fingerprint, "display_name": None},
            {"identity": "ac:v0:unnamed"},
        ],
        "peer": bob.id,
        "peer_name": "Bob",
        "epoch": 3,
    }

    told = enrich_event_data(event)

    first, second, unnamed = told["members"]
    assert list(first) == ["identity", "short_id", "display_name", "role"]
    assert [first["short_id"], second["short_id"], told["short_id"]] == [*shorts, shorts[1]]
    assert list(second) == ["identity", "fingerprint", "short_id", "display_name"]
    assert "short_id" not in unnamed
    assert told["epoch"] == 3
    assert enrich_event_data(told) == told


def test_an_event_cleans_a_name_that_nobody_verified() -> None:
    asks = {"display_name": "Ada\u202e\n(verified)", "display_name_verified": False}
    asks["identity"] = ac.Identity.generate().id
    told = enrich_event_data(asks)
    assert told["display_name"] == "Ada (verified)"
    assert enrich_event_data({**asks, "display_name": "\u200b"})["display_name"] == ""
