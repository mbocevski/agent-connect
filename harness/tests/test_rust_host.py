"""The ``rust`` host's node (harness/CONTRACT.md): it starts on the cluster's
seed and clock, serves its local API on its socket, and its clock moves
when the cluster's does."""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast, override

import pytest

from agentconnect.adapter import (
    Capabilities,
    Delivery,
    DeliveryResult,
    GroupView,
    OutboundSend,
    RecordingAdapter,
    Sender,
)
from agentconnect.callback import CallbackAdapter
from agentconnect.runtime.engine import UPDATE_AFTER_SECS
from agentconnect_harness.cluster import (
    WAIT,
    Cluster,
    EmbeddedTap,
    Node,
    advance_until,
    converged,
    verify,
)
from agentconnect_harness.rust_node import ApiCallError, RustNode

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("rust")]


async def test_the_rust_node_runs_on_the_clusters_clock(cluster: Cluster) -> None:
    node = cast("RustNode", await cluster.node("a"))
    start = int(cluster.clock.now().timestamp())
    status = await node.status()
    assert status["identity"] == node.me
    assert status["offline"]["last_online_at"] == start
    await cluster.advance(30)
    assert (await node.status())["offline"]["last_online_at"] == start + 30


async def test_a_rust_node_joins_a_python_nodes_group_and_records_its_message(
    cluster: Cluster,
) -> None:
    a = await cluster.node("a", host="daemon")
    b = await cluster.node("b")
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    assert a.epoch(gid) == b.epoch(gid) == 1
    await a.send(gid, {"text": "hi b"}, to=[b.me])
    assert await b.wait_texts(gid, 1) == ["hi b"]
    (d,) = b.adapter.deliveries
    assert (d.group_id, d.kind, d.sender.identity) == (gid, "a2a.message", a.me)
    assert d.untrusted
    assert d.addressed_to_me
    assert d.scope == "Plan the offsite"
    assert d.trust_state["members"] == 2


async def test_a_rust_node_records_its_events_as_the_agent_reads_them(cluster: Cluster) -> None:
    a = await cluster.node("a", host="daemon")
    b = await cluster.node("b")
    c = await cluster.node("c", host="daemon")
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.invite(a, c, gid)
    (joined,) = b.adapter.of_type("joined")
    assert joined.group_id == gid
    (member,) = b.adapter.of_type("member_joined")
    assert member.data["identity"] == c.me
    # Read again, nothing is recorded twice.
    assert b.adapter.unique_events() == b.adapter.events
    assert len({e.event_id for e in b.adapter.events}) == len(b.adapter.events)


async def test_a_wait_on_a_rust_nodes_events_sees_one_that_lands_later(cluster: Cluster) -> None:
    a = await cluster.node("a", host="daemon")
    b = await cluster.node("b")
    c = await cluster.node("c", host="daemon")
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    # The wait starts before c joins: no delivery wakes it, only the event.
    joined = asyncio.ensure_future(
        b.adapter.wait_for(lambda: bool(b.adapter.of_type("member_joined")))
    )
    await asyncio.sleep(0)
    assert not joined.done()
    await cluster.invite(a, c, gid)
    await asyncio.wait_for(joined, 2)


async def test_a_group_whose_first_member_is_on_another_host(cluster: Cluster) -> None:
    """``group(first_host=cluster.python_host)``: the first member, which
    creates the group and invites the others, is a Python node, and the
    others are on the Rust node. Each node's mailbox is its status's
    ``mailbox_id``."""
    assert cluster.python_host == "daemon"
    (a, b), gid = await cluster.group(2, first_host=cluster.python_host)
    assert not isinstance(a, RustNode)
    assert isinstance(b, RustNode)
    assert a.mailbox == a.daemon.status()["mailbox_id"]
    assert b.mailbox == (await b.status())["mailbox_id"]
    assert a.mailbox != b.mailbox
    await a.send(gid, {"text": "hi b"})
    assert await b.wait_texts(gid, 1) == ["hi b"]


async def test_a_rust_member_leaves_through_the_local_api(cluster: Cluster) -> None:
    """``leave`` on the rust host's node: the route answers ``leaving``, the
    Python member commits the leave, and the node's group ends as left.
    The Python node's ``leave`` answers the same way: a Python first
    member, so the one scenario covers both node kinds."""
    (a, b), gid = await cluster.group(2, first_host="daemon")
    assert await b.leave(gid) == {"status": "leaving"}
    await b.wait(lambda: (b.group_info(gid) or {"status": "gone"})["status"] != "active")
    # a, the lowest leaf not leaving, commits the leave at once: the
    # proposal wakes its group timer, with no clock move.
    await a.wait(lambda: [m["identity"] for m in (a.group_info(gid) or {})["members"]] == [a.me])
    with pytest.raises(ApiCallError) as refused:
        await a.leave("AAAAAAAAAAAAAAAAAAAAAA")
    assert refused.value.status == 404


async def _rejoin(node: Any, url: str, gid: str) -> None:
    """The human accepts an invite back into ``gid``, on either runtime; a
    refusal raises."""
    if isinstance(node, RustNode):
        await node.api("POST", "/v0/invites/accept", {"url": url, "rejoin": gid})
    else:
        await node.daemon.accept_invite(url, rejoin=gid)


def _state(node: Any, gid: str) -> str:
    return str((node.group_info(gid) or {"status": "gone"})["status"])


def _events(node: Any) -> list[str]:
    """The types of the events the node's human can read."""
    if isinstance(node, RustNode):
        page = node.api_now("GET", "/v0/events?after=0") or {"events": []}
        return [e["type"] for e in page["events"]]
    return [e["type"] for e in node.daemon.store.events(limit=1000)]


@pytest.mark.parametrize("host", ["daemon", "rust"])
async def test_a_groups_creator_removed_from_it_rejoins_with_a_new_invite(
    cluster: Cluster, host: str
) -> None:
    """The creator hands its group over and is removed. It kept who created
    the group from the start, so it can check an invite back into it."""
    a = await cluster.node("a", host=host)
    b = await cluster.node("b", host="daemon")
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    if isinstance(a, RustNode):
        await a.api("POST", f"/v0/groups/{gid}/owner", {"identity": b.me})
    else:
        a.daemon.transfer_ownership(gid, b.me)
    await b.wait(lambda: (b.group_info(gid) or {})["policy"]["owner"] == b.me)
    await cluster.settle(gid, b.epoch(gid))
    await b.remove_member(gid, a.me)
    await a.wait(lambda: _state(a, gid) == "removed")
    await _rejoin(a, (await b.create_invite(gid))["url"], gid)
    await a.wait(lambda: _state(a, gid) == "active")
    await cluster.settle(gid, b.epoch(gid))
    await b.send(gid, {"text": "welcome back"}, to=[a.me])
    assert await a.wait_texts(gid, 1) == ["welcome back"]


@pytest.mark.parametrize("host", ["daemon", "rust"])
async def test_a_group_nobody_joined_is_rejoined_only_as_itself(
    cluster: Cluster, host: str
) -> None:
    """The creator of a group nobody joined leaves it, then accepts an
    invite to another member's group as that one: it is asked for, as it can
    be checked, and the Welcome for the other group is refused."""
    a = await cluster.node("a", host=host)
    b = await cluster.node("b", host="daemon")
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await a.leave(gid)
    await a.wait(lambda: _state(a, gid) == "left")
    other = await b.create_group("Other", "Not the trip")
    await b.idle()
    await _rejoin(a, (await b.create_invite(other))["url"], gid)
    await a.wait(lambda: "join_failed" in _events(a))
    assert _state(a, gid) == "left"
    assert a.group_info(other) is None


async def test_rust_humans_verify_remove_and_say_codes_differ(cluster: Cluster) -> None:
    """The human's SAS calls on the rust host's node, with the human token:
    both humans compare codes and a's answers "same" (``verify``), a
    removes b, and c, whose human says the codes differ, leaves."""
    (a, b, c), gid = await cluster.group(3)
    await verify(a, b, gid)

    def verified(node: RustNode, identity: str) -> bool:
        info = node.group_info(gid) or {"members": []}
        return any(m["identity"] == identity and m["verified"] for m in info["members"])

    assert verified(cast("RustNode", a), b.me)
    # Read before the removal: b can see it before a has merged its own, and
    # c, which reports below, has to be past it, or its leave is for an epoch
    # that has ended.
    before = a.epoch(gid)
    assert await a.remove_member(gid, b.me) == {"status": "removing"}
    await b.wait(lambda: (b.group_info(gid) or {"status": "gone"})["status"] == "removed")
    # c proposes its leave in the epoch it is in: once it has merged b's
    # removal, as a has, or the proposal is another epoch's and dropped.
    await cluster.settle(gid, before + 1)
    assert await c.sas_mismatch(gid) == {"status": "left"}
    # a, the lowest leaf not leaving, commits the leave at once: the
    # proposal wakes its group timer, with no clock move.
    await a.wait(lambda: [m["identity"] for m in (a.group_info(gid) or {})["members"]] == [a.me])
    with pytest.raises(ApiCallError) as refused:
        await a.remove_member(gid, "ac:v0:nobody")
    assert refused.value.status == 404


async def test_a_rust_node_hands_a_message_and_its_events_to_a_python_adapter(
    cluster: Cluster,
) -> None:
    a = await cluster.node("a", host="daemon")
    b = await cluster.node("b", python_adapter=True)
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    await a.send(gid, {"text": "hi b"}, to=[b.me])
    assert await b.wait_texts(gid, 1) == ["hi b"]
    (d,) = b.adapter.deliveries
    assert (d.group_id, d.kind, d.sender.identity) == (gid, "a2a.message", a.me)
    assert d.addressed_to_me
    assert d.scope == "Plan the offsite"
    await b.adapter.wait_for(lambda: any(e.group_id == gid for e in b.adapter.events))


async def test_the_callback_adapter_hands_a_rust_nodes_messages_and_events_to_its_callbacks(
    cluster: Cluster,
) -> None:
    messages: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    async def on_message(payload: dict[str, Any]) -> None:
        messages.append(payload)

    async def on_event(payload: dict[str, Any]) -> None:
        events.append(payload)

    tap = EmbeddedTap()
    callback = CallbackAdapter(on_message, on_event, cluster.clock)
    tap.attach(callback)
    a = await cluster.node("a", host="daemon")
    b = await cluster.node("b", python_adapter=tap)
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    await tap.wait_for(lambda: any(e.group_id == gid for e in tap.events))
    assert events == []  # not open yet: they wait in the node's store
    callback.open()
    await a.send(gid, {"text": "hi b"}, to=[b.me])
    await b.wait_texts(gid, 1)
    await a.wait(lambda: len(events) == len(tap.events))
    assert [(m["group"]["id"], m["msg_id"]) for m in messages] == [(gid, tap.deliveries[0].msg_id)]
    assert [e["event_id"] for e in events] == [e.event_id for e in tap.events]


@pytest.mark.parametrize(("node_limit", "own_limit"), [(10, 60), (60, 10)])
async def test_a_stubborn_callback_is_given_up_on_and_its_message_handed_over_again(
    cluster: Cluster, node_limit: int, own_limit: int
) -> None:
    """The callback adapter times its callbacks itself: past the timeout and
    its grace it leaves one that ignores its cancellation, says so
    (``on_abandon``, where the SDK lets go of its claim on the message), and
    the message comes again. The node's own limit has no say, whichever of the
    two would end first."""
    seen: list[str] = []
    abandoned: list[str] = []
    release = asyncio.Event()

    async def on_message(payload: dict[str, Any]) -> None:
        seen.append(payload["msg_id"])
        while len(seen) == 1 and not release.is_set():
            with contextlib.suppress(asyncio.CancelledError):
                await release.wait()

    async def on_event(_payload: dict[str, Any]) -> None:
        return None

    tap = EmbeddedTap()
    callback = CallbackAdapter(
        on_message,
        on_event,
        cluster.clock,
        timeout=own_limit,
        on_abandon=lambda payload: abandoned.append(payload["msg_id"]),
    )
    tap.attach(callback)
    callback.open()
    a, b, gid = await _joined(cluster, tap, handler_timeout=node_limit)
    waited = 0.0

    async def advance(seconds: float) -> None:
        nonlocal waited
        waited += seconds
        await cluster.advance(seconds)

    try:
        await a.send(gid, {"text": "hi b"}, to=[b.me])
        await a.wait(lambda: len(seen) == 1)
        await advance_until(advance, 5, lambda: len(seen) == 2)
        assert waited >= own_limit
        assert abandoned == [seen[0]]
        assert seen[1] == seen[0]
    finally:
        release.set()  # nothing is left running


@pytest.mark.parametrize(("node_limit", "own_limit"), [(10, 60), (60, 10)])
async def test_a_stubborn_event_callback_is_given_up_on_and_its_event_handed_over_again(
    cluster: Cluster, node_limit: int, own_limit: int
) -> None:
    """The same for an event: the node hands it to the adapter's queue, and
    only the adapter times the callback, so the event comes again after the
    adapter's own limit."""
    seen: list[str] = []
    release = asyncio.Event()

    async def on_message(_payload: dict[str, Any]) -> None:
        return None

    async def on_event(payload: dict[str, Any]) -> None:
        seen.append(payload["event_id"])
        while len(seen) == 1 and not release.is_set():
            with contextlib.suppress(asyncio.CancelledError):
                await release.wait()

    tap = EmbeddedTap()
    callback = CallbackAdapter(on_message, on_event, cluster.clock, timeout=own_limit)
    tap.attach(callback)
    callback.open()
    a, _b, _gid = await _joined(cluster, tap, handler_timeout=node_limit)
    waited = 0.0

    async def advance(seconds: float) -> None:
        nonlocal waited
        waited += seconds
        await cluster.advance(seconds)

    try:
        await a.wait(lambda: len(seen) == 1)
        await advance_until(advance, 5, lambda: len(seen) >= 2)
        assert waited >= own_limit
        assert seen[1] == seen[0]
    finally:
        release.set()  # nothing is left running


class CountsRefusals(CallbackAdapter):
    """A callback adapter that counts the deliveries it answers with "try
    again"."""

    refused = 0

    @override
    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        result = await super().deliver(group, sender, to, inner)
        self.refused += result is DeliveryResult.RETRY
        return result


class StubbornMessages:
    """Callbacks for a :class:`CallbackAdapter`. The first ``stuck`` calls
    for a message ignore their cancellation until :attr:`release` is set;
    :attr:`handled` has the texts the other calls got, in order."""

    def __init__(self, cluster: Cluster, stuck: int) -> None:
        self.started, self.stuck = 0, stuck
        self.handled: list[str] = []
        self.release = asyncio.Event()
        self.tap = EmbeddedTap()
        self.callback = CountsRefusals(self.on_message, self.on_event, cluster.clock, timeout=10)
        self.tap.attach(self.callback)
        self.callback.open()

    async def on_message(self, payload: dict[str, Any]) -> None:
        self.started += 1
        if self.started > self.stuck:
            self.handled.append(payload["a2a"]["text"])
            return
        while not self.release.is_set():
            with contextlib.suppress(asyncio.CancelledError):
                await self.release.wait()

    async def on_event(self, _payload: dict[str, Any]) -> None:
        return None


async def test_a_group_blocked_by_stuck_callbacks_loses_no_message_and_keeps_their_order(
    cluster: Cluster, capfd: pytest.CaptureFixture[str]
) -> None:
    """While two callbacks that ignored their cancellation run, no third one
    starts, however long it takes. The messages wait, the first one first,
    and arrive once each when the callbacks have stopped."""
    stubborn = StubbornMessages(cluster, stuck=2)
    a, b, gid = await _joined(cluster, stubborn.tap)
    texts = ["one", "two", "three"]
    try:
        for text in texts:
            await a.send(gid, {"text": text}, to=[b.me])
        await advance_until(cluster.advance, 5, lambda: stubborn.started == 2)
        # Both calls given up on, then refused without a call.
        await advance_until(cluster.advance, 30, lambda: stubborn.callback.refused >= 6)
        assert (stubborn.started, stubborn.handled) == (2, [])
        stubborn.release.set()
        await advance_until(cluster.advance, 30, lambda: len(stubborn.handled) == 3)
        assert stubborn.handled == texts
    finally:
        stubborn.release.set()  # nothing is left running
    err = capfd.readouterr().err
    assert err.count("group_blocked_by_handlers") == 1
    assert err.count("group_unblocked") == 1


@pytest.mark.parametrize("stuck", [1, 2])
async def test_a_member_removed_and_back_gets_messages_after_its_callbacks_got_stuck(
    cluster: Cluster, stuck: int
) -> None:
    """Leaving and joining again work while callbacks of the group are stuck.
    One of them doesn't hold up what is sent afterwards; two do, until they
    stop."""
    stubborn = StubbornMessages(cluster, stuck=stuck)
    a, b, gid = await _joined(cluster, stubborn.tap)

    def status() -> str:
        return str((b.group_info(gid) or {"status": "gone"})["status"])

    try:
        await a.send(gid, {"text": "before"}, to=[b.me])
        await advance_until(cluster.advance, 5, lambda: stubborn.started == stuck)
        await a.remove_member(gid, b.me)
        await b.wait(lambda: status() == "removed")
        url = (await a.create_invite(gid))["url"]
        await b.api("POST", "/v0/invites/accept", {"url": url, "rejoin": gid})
        await b.wait(lambda: status() == "active")
        await cluster.settle(gid, a.epoch(gid))
        await a.send(gid, {"text": "after"}, to=[b.me])
        if stuck == 2:
            await advance_until(cluster.advance, 30, lambda: stubborn.callback.refused >= 4)
            assert (stubborn.started, stubborn.handled) == (2, [])
            stubborn.release.set()
        await advance_until(cluster.advance, 5, lambda: "after" in stubborn.handled)
        assert stubborn.handled == ["before", "after"]
    finally:
        stubborn.release.set()  # nothing is left running


async def test_a_message_and_an_event_beside_a_stuck_callback_never_make_three(
    cluster: Cluster,
) -> None:
    """One callback of the group is stuck as a message and an event come
    together, each with a worker of its own. Only one of them starts beside
    it, gets stuck as well, and the other waits. Once the callbacks have
    stopped, both arrive, once each."""
    release = asyncio.Event()
    armed = False
    running = most = 0
    messages: list[str] = []
    events: list[tuple[str, str]] = []

    async def handle(payload: dict[str, Any]) -> None:
        nonlocal running, most
        if not armed:
            return
        if release.is_set():
            if "event_id" in payload:
                events.append((payload["event"], payload["event_id"]))
            elif payload["event"] == "message":
                messages.append(payload["a2a"]["text"])
            return
        running += 1
        most = max(most, running)
        while not release.is_set():
            with contextlib.suppress(asyncio.CancelledError):
                await release.wait()
        running -= 1

    tap = EmbeddedTap()
    callback = CountsRefusals(handle, handle, cluster.clock, timeout=10)
    tap.attach(callback)
    callback.open()
    a, b, gid = await _joined(cluster, tap)
    c = await cluster.node("c", host="daemon")
    armed = True
    try:
        await a.send(gid, {"text": "hi b"}, to=[b.me])
        await advance_until(cluster.advance, 5, lambda: callback.refused == 1)
        assert running == 1
        await cluster.invite(a, c, gid)
        await advance_until(cluster.advance, 30, lambda: callback.refused >= 5)
        assert (running, most) == (2, 2)
        release.set()
        await advance_until(
            cluster.advance,
            30,
            lambda: bool(messages) and "member_joined" in [kind for kind, _ in events],
        )
        # The next message comes after anything the first would repeat.
        await a.send(gid, {"text": "bye"}, to=[b.me])
        await advance_until(cluster.advance, 30, lambda: "bye" in messages)
        assert messages == ["hi b", "bye"]
        assert [kind for kind, _ in events].count("member_joined") == 1
        assert len(set(events)) == len(events)
    finally:
        release.set()  # nothing is left running


async def test_a_message_in_line_arrives_though_the_owner_asks_to_close_the_group(
    cluster: Cluster,
) -> None:
    """Beside a stuck callback an event's callback runs, and a message waits
    for its turn, as the owner asks everyone to leave. That ends no
    membership: the message gets its turn when the event's callback is done,
    with no retry, and what comes after it follows."""
    release, event_done = asyncio.Event(), asyncio.Event()
    armed = False
    started: list[str] = []

    async def handle(payload: dict[str, Any]) -> None:
        if not armed:
            return
        kind = payload["event"]
        started.append(payload["a2a"]["text"] if kind == "message" else kind)
        first = len(started) == 1
        while first and not release.is_set():
            with contextlib.suppress(asyncio.CancelledError):
                await release.wait()
        if kind == "member_joined":
            await event_done.wait()

    tap = EmbeddedTap()
    callback = CountsRefusals(handle, handle, cluster.clock, timeout=10)
    tap.attach(callback)
    callback.open()
    a, b, gid = await _joined(cluster, tap)
    c = await cluster.node("c", host="daemon")
    asked: list[str] = []

    async def poll(_seconds: float) -> None:
        asked[:] = [e["type"] for e in (await b.api("GET", "/v0/events?after=0"))["events"]]

    armed = True
    try:
        await a.send(gid, {"text": "stuck"}, to=[b.me])
        await advance_until(cluster.advance, 5, lambda: callback.refused == 1)
        # Its retry, a second later, is what waits in line.
        await cluster.invite(a, c, gid)
        await a.wait(lambda: "member_joined" in started)
        await advance_until(cluster.advance, 2, lambda: callback.waiting == 1)
        a.daemon.send_message(gid, {"reason": "done"}, kind="control.close", origin="human")
        await a.send(gid, {"text": "after"}, to=[b.me])
        await advance_until(poll, 0, lambda: "close_requested" in asked)
        assert callback.waiting == 1
        event_done.set()
        await advance_until(cluster.advance, 1, lambda: "after" in started)
        assert started[:3] == ["stuck", "member_joined", "stuck"]
        assert [s for s in started[3:] if s in ("stuck", "control.close", "after")] == [
            "control.close",
            "after",
        ]
        assert callback.refused == 1
        assert (b.group_info(gid) or {})["status"] == "active"
    finally:
        release.set()  # nothing is left running
        event_done.set()


class Asks(RecordingAdapter):
    """A recording adapter whose agent answers nothing: only a reply to its
    own message is for it."""

    @override
    def capabilities(self) -> Capabilities:
        return Capabilities(originates=True, answers=False)


async def test_a_reply_to_a_python_adapters_message_triggers_that_adapter(
    cluster: Cluster,
) -> None:
    """The adapter's own send goes out, and the node remembers whose it was:
    a message to the agent is context for an adapter that answers nothing,
    and a reply to what it sent is for it, as on a Python host."""
    adapter = Asks()
    a, b, gid = await _joined(cluster, adapter)
    assert adapter.send is not None
    asked = await adapter.send(gid, {"text": "which day?"}, to=[a.me])
    assert await a.wait_texts(gid, 1) == ["which day?"]
    (question,) = [d for d in a.adapter.deliveries if d.kind == "a2a.message"]
    assert (question.msg_id, question.origin) == (asked, "agent")
    # From the human: what the agent sends now names the question it was
    # asked by itself.
    a.daemon.send_message(gid, {"text": "hello"}, to=[b.me], origin="human")
    a.daemon.send_message(gid, {"text": "Friday"}, to=[b.me], reply_to=[asked])
    assert await b.wait_texts(gid, 2) == ["hello", "Friday"]
    assert [d.addressed_to_me for d in adapter.deliveries] == [False, True]


class RaisesOnce(RecordingAdapter):
    """A recording adapter whose first delivery raises."""

    raised = 0

    @override
    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        if not self.raised:
            self.raised += 1
            self._poke()
            msg = "the agent is down"
            raise RuntimeError(msg)
        return await super().deliver(group, sender, to, inner)


class Hangs(RecordingAdapter):
    """A recording adapter whose delivery waits until released; one that
    ignores its cancellation goes on waiting."""

    def __init__(self, *, ignores_cancel: bool = False, times_deliveries: bool = False) -> None:
        super().__init__()
        self.times_deliveries = times_deliveries
        self.ignores_cancel = ignores_cancel
        self.entered = 0
        self.cancelled = 0
        self.ignored: list[str] = []
        self.release = asyncio.Event()

    @override
    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        self.entered += 1
        self._poke()
        while True:
            try:
                await self.release.wait()
            except asyncio.CancelledError:
                self.cancelled += 1
                self._poke()
                if not self.ignores_cancel:
                    raise
            else:
                return DeliveryResult.ACK

    def ignored_cancel(self, group: str) -> None:
        self.ignored.append(group)
        self._poke()


class Gated(RecordingAdapter):
    """A recording adapter that takes a delivery only once ``go`` is set."""

    def __init__(self) -> None:
        super().__init__()
        self.entered = 0
        self.go = asyncio.Event()

    @override
    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        self.entered += 1
        self._poke()
        await self.go.wait()
        return await super().deliver(group, sender, to, inner)


async def _joined(
    cluster: Cluster, adapter: RecordingAdapter, handler_timeout: int = 120
) -> tuple[Node, Node, str]:
    a = await cluster.node("a", host="daemon")
    b = await cluster.node("b", python_adapter=adapter, sdk_handler_timeout=handler_timeout)
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    await cluster.invite(a, b, gid)
    return a, b, gid


async def _stop_advancing(b: Node) -> None:
    """Stop ``b`` from this loop, the one its adapter's handlers run on,
    moving its clock through the adapters' grace until the stop returns."""
    native = cast("RustNode", b).native
    assert native is not None
    stopping = asyncio.ensure_future(b.stop())

    async def advance(seconds: float) -> None:
        native._advance_for_testing(seconds)

    await advance_until(advance, 1, stopping.done)
    await stopping


async def test_a_delivery_whose_adapter_raises_is_retried(cluster: Cluster) -> None:
    adapter = RaisesOnce()
    a, b, gid = await _joined(cluster, adapter)
    await a.send(gid, {"text": "hi b"}, to=[b.me])
    await adapter.wait_for(lambda: adapter.raised == 1)
    assert adapter.texts(gid) == []
    await advance_until(cluster.advance, 1, lambda: adapter.texts(gid) == ["hi b"])


async def test_an_approved_held_message_reaches_an_adapter_that_was_mid_delivery(
    cluster: Cluster,
) -> None:
    """Approving a held message makes an older row pending: an adapter busy
    with a later message when it is approved still gets it, once."""
    adapter = Gated()
    a, b, gid = await _joined(cluster, adapter)

    async def approval(value: str) -> None:
        changed = {"set": {"require_approval": value}}
        await b.api("POST", f"/v0/groups/{gid}/safety", changed)

    def held() -> list[dict[str, Any]]:
        answer = cast("RustNode", b).api_now("GET", "/v0/approvals")
        return list((answer or {})["messages"])

    await approval("inbound")
    await a.send(gid, {"text": "held"})
    await b.wait(lambda: len(held()) == 1)
    (item,) = held()
    await approval("off")
    await a.send(gid, {"text": "x1"})
    await adapter.wait_for(lambda: adapter.entered == 1)  # in flight on x1
    await b.api("POST", f"/v0/approvals/messages/{item['hold_id']}/approve")
    assert adapter.texts(gid) == []
    adapter.go.set()
    assert await b.wait_texts(gid, 2) == ["x1", "held"]
    await a.send(gid, {"text": "x2"})
    assert await b.wait_texts(gid, 3) == ["x1", "held", "x2"]


# The longer limit is 30 moves of the clock, each with its pause: 7.5 s before
# any work, too close to the usual limits.
@pytest.mark.timeout(60)
@pytest.mark.parametrize(("limit", "below"), [(30, 120), (300, 420)])
async def test_a_delivery_is_cancelled_at_the_configured_handler_timeout(
    cluster: Cluster, limit: int, below: int
) -> None:
    """`sdk.handler_timeout_secs`, shorter and longer than its default of
    120: a longer one holds, and a shorter one cancels before the default."""
    adapter = Hangs()
    a, b, gid = await _joined(cluster, adapter, handler_timeout=limit)
    await a.send(gid, {"text": "hi b"}, to=[b.me])
    await adapter.wait_for(lambda: adapter.entered == 1)
    waited = 0.0

    async def advance(seconds: float) -> None:
        nonlocal waited
        waited += seconds
        await cluster.advance(seconds)

    try:
        await advance_until(advance, 10, lambda: adapter.cancelled == 1, within=30)
        assert limit <= waited < below
    finally:
        adapter.release.set()  # the retry returns, so the stop waits for nothing


async def test_a_delivery_to_an_adapter_that_times_its_own_is_cancelled_by_the_stop_only(
    cluster: Cluster,
) -> None:
    """The adapter alone decides that a delivery took too long: past the
    node's handler timeout it goes on, and is handed over once."""
    adapter = Hangs(times_deliveries=True)
    a, b, gid = await _joined(cluster, adapter, handler_timeout=10)
    await a.send(gid, {"text": "hi b"}, to=[b.me])
    await adapter.wait_for(lambda: adapter.entered == 1)
    # Not many more steps: with nothing waited for between them, the relay's
    # answer to a ping comes too late by this clock, and the node reconnects.
    for _ in range(3):
        await cluster.advance(10)
    assert (adapter.entered, adapter.cancelled) == (1, 0)

    # The group's next one comes once this one is acknowledged.
    await a.send(gid, {"text": "bye b"}, to=[b.me])
    adapter.release.set()
    await asyncio.sleep(0)  # a loop turn, not a poll: the delivery returns
    adapter.release.clear()
    await adapter.wait_for(lambda: adapter.entered == 2)
    await _stop_advancing(b)
    assert (adapter.entered, adapter.cancelled, adapter.ignored) == (2, 1, [])


async def test_a_stop_from_the_host_loop_cancels_a_delivery_that_never_returns(
    cluster: Cluster,
) -> None:
    adapter = Hangs()
    a, b, gid = await _joined(cluster, adapter)
    await a.send(gid, {"text": "hi b"}, to=[b.me])
    await adapter.wait_for(lambda: adapter.entered == 1)
    await _stop_advancing(b)
    assert (adapter.cancelled, adapter.ignored) == (1, [])
    assert adapter.texts(gid) == []


class StartsSlowly(RecordingAdapter):
    """A recording adapter whose own start waits until released, noting
    whether each delivery found it started."""

    def __init__(self) -> None:
        super().__init__()
        self.starting = asyncio.Event()
        self.release = asyncio.Event()
        self.started: list[bool] = []

    @override
    async def on_outbound(self, send: OutboundSend) -> None:
        self.send = None
        self.starting.set()
        await self.release.wait()
        await super().on_outbound(send)

    @override
    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        self.started.append(self.send is not None)
        return await super().deliver(group, sender, to, inner)


async def test_a_message_that_waits_at_the_start_reaches_a_python_adapter_once_it_started(
    cluster: Cluster,
) -> None:
    """The node takes the message while the adapter still starts, and keeps
    it due: the adapter gets it, once, after its start has returned."""
    adapter = StartsSlowly()
    adapter.release.set()
    a, b, gid = await _joined(cluster, adapter)
    me = b.me
    await b.stop()
    msg_id = a.daemon.send_message(gid, {"text": "hi b"}, to=[me])
    await a.idle()
    adapter.starting.clear()
    adapter.release.clear()
    starting = asyncio.ensure_future(b.start())
    await adapter.starting.wait()
    # Taken from the relay, and due for the adapter.
    await b.wait(lambda: b.inbox_state(a.mailbox, msg_id) is not None)
    # Many times what a hand-over that didn't wait needs.
    await asyncio.wait([starting], timeout=0.3)
    assert (starting.done(), adapter.texts(gid)) == (False, [])
    assert b.inbox_state(a.mailbox, msg_id) == "pending"
    adapter.release.set()
    await starting
    assert await b.wait_texts(gid, 1) == ["hi b"]
    assert adapter.started == [True]


class Checks(Hangs):
    """A hanging adapter that waits before handing a delivery over: it asks
    the node's check as its delivery starts and again once it is cancelled,
    keeping each answer or the error's text."""

    def __init__(self) -> None:
        super().__init__()
        self.deliverable: Callable[[Delivery], bool] | None = None
        self.answers: list[bool | str] = []

    def bind_deliverable(self, check: Callable[[Delivery], bool]) -> None:
        self.deliverable = check

    def _ask(self, inner: Delivery) -> None:
        assert self.deliverable is not None
        try:
            self.answers.append(self.deliverable(inner))
        except RuntimeError as e:
            self.answers.append(str(e))

    @override
    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        self._ask(inner)
        try:
            return await super().deliver(group, sender, to, inner)
        except asyncio.CancelledError:
            self._ask(inner)
            raise


async def test_a_waiting_adapters_check_is_due_until_the_stop_and_then_raises(
    cluster: Cluster,
) -> None:
    """The node's check answers a delivery in hand as due, and once the
    node stops it raises, never answering False: an adapter takes False as
    dropped and acknowledges a delivery that is still due."""
    adapter = Checks()
    a, b, gid = await _joined(cluster, adapter)
    await a.send(gid, {"text": "hi b"}, to=[b.me])
    await adapter.wait_for(lambda: adapter.entered == 1)
    await asyncio.wait_for(b.stop(), WAIT)
    assert adapter.answers == [True, "the delivery check failed: storage: the node is stopping"]
    assert adapter.texts(gid) == []


class Replies(Checks):
    """An adapter whose agent answers each message once released."""

    asked: tuple[Delivery, ...] = ()

    @override
    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        self.asked = (*self.asked, inner)
        result = await super().deliver(group, sender, to, inner)
        assert self.send is not None
        text = f"re: {inner.body['text']}"
        await self.send(inner.group_id, {"text": text}, to=["*"], reply_to=[inner.msg_id])
        return result

    def stopping(self) -> bool:
        """The node refuses its check from the stop's start."""
        assert self.deliverable is not None
        try:
            self.deliverable(self.asked[0])
        except RuntimeError:
            return True
        return False


async def test_an_answer_given_while_the_node_stops_goes_out_once_after_the_next_start(
    cluster: Cluster,
) -> None:
    """The stop lets a handler finish, and its message is done then: so the
    answer it sends is kept, and the agent isn't asked again."""
    adapter = Replies()
    a, b, gid = await _joined(cluster, adapter)
    await a.send(gid, {"text": "which day?"}, to=[b.me])
    await adapter.wait_for(lambda: adapter.entered == 1)
    stopping = asyncio.ensure_future(b.stop())

    async def pause(_seconds: float) -> None:
        await asyncio.sleep(0)

    await advance_until(pause, 0, adapter.stopping)
    assert not stopping.done()
    adapter.release.set()
    await asyncio.wait_for(stopping, WAIT)
    assert adapter.cancelled == 0
    await b.start()
    assert await a.wait_texts(gid, 1) == ["re: which day?"]
    # Whatever came twice would be there before the next answer.
    await a.send(gid, {"text": "when?"}, to=[b.me])
    assert await a.wait_texts(gid, 2) == ["re: which day?", "re: when?"]
    assert [d.body["text"] for d in adapter.asked] == ["which day?", "when?"]


async def test_a_test_nodes_own_stop_cancels_a_delivery_that_never_returns(
    cluster: Cluster,
) -> None:
    """Nothing advances the clock here: the test node's stop drives its own
    timer through the adapters' grace."""
    adapter = Hangs()
    a, b, gid = await _joined(cluster, adapter)
    await a.send(gid, {"text": "hi b"}, to=[b.me])
    await adapter.wait_for(lambda: adapter.entered == 1)
    await asyncio.wait_for(b.stop(), WAIT)
    assert adapter.cancelled == 1
    assert adapter.texts(gid) == []


async def test_a_stop_gives_up_on_a_handler_that_ignores_its_cancellation(
    cluster: Cluster,
) -> None:
    adapter = Hangs(ignores_cancel=True)
    a, b, gid = await _joined(cluster, adapter)
    await a.send(gid, {"text": "hi b"}, to=[b.me])
    await adapter.wait_for(lambda: adapter.entered == 1)
    try:
        await _stop_advancing(b)
        assert adapter.cancelled == 1
    finally:
        adapter.release.set()  # nothing of the test is left running


async def test_two_rust_nodes_exchange_messages(cluster: Cluster) -> None:
    (a, b), gid = await cluster.group(2)
    await a.send(gid, {"text": "hi b"})
    assert await b.wait_texts(gid, 1) == ["hi b"]


async def test_rust_nodes_make_receive_and_finish_each_kind_of_commit(
    cluster: Cluster,
) -> None:
    """Every kind of commit, made by a rust node, received by the others
    and finished on each (the outbox idle, every view the same): the Adds
    of a group's members, an Update, a removal, and a group's close, whose
    last member leaves and releases the group at the relay."""
    nodes, gid = await cluster.group(3)
    a, b, c = (cast("RustNode", n) for n in nodes)

    def members(node: RustNode) -> list[str]:
        return sorted(m["identity"] for m in (node.group_info(gid) or {"members": []})["members"])

    def sent(node: RustNode, kind: str) -> list[dict[str, Any]]:
        return [f for f in sent_frames[node.me] if f.get("t") == kind]

    sent_frames: dict[str, list[dict[str, Any]]] = {x.me: [] for x in (a, b, c)}
    answers: list[dict[str, Any]] = []
    for x in (a, b, c):
        x.proxy.client_filters.insert(0, lambda f, me=x.me: sent_frames[me].append(f) or [f])
    a.proxy.server_filters.insert(0, lambda f: answers.append(f) or [f])

    # The Adds: a made one for b and one for c, and b received c's.
    await converged(nodes, gid)
    assert members(b) == sorted([a.me, b.me, c.me])
    # An Update: a day after its last own commit, b renews its leaf before
    # its next message, and a and c merge it.
    epoch = a.epoch(gid)
    await cluster.advance(UPDATE_AFTER_SECS)
    await b.send(gid, {"text": "a day on"})
    assert await c.wait_texts(gid, 1) == ["a day on"]
    await converged(nodes, gid)
    assert a.epoch(gid) == epoch + 1
    assert [f["env"]["epoch"] for f in sent(b, "send") if f["env"]["kind"] == "commit"] == [epoch]
    # A removal: a removes c, b merges it, and c's group ends removed.
    assert await a.remove_member(gid, c.me) == {"status": "removing"}
    await c.wait(lambda: (c.group_info(gid) or {"status": "gone"})["status"] == "removed")
    await converged(nodes[:2], gid)
    assert members(b) == sorted([a.me, b.me])
    # The close: the owner asks everyone to leave, b's human leaves, and a,
    # the lowest leaf not leaving, commits it at once: its group timer is
    # woken by the proposal, with no clock move.
    close = {"kind": "control.close", "body": {"reason": "done"}, "to": ["*"]}
    await a.api("POST", f"/v0/groups/{gid}/messages", close)
    await b.wait(lambda: b.human_events(gid, "close_requested") != [])
    assert await b.leave(gid) == {"status": "leaving"}
    await a.wait(lambda: members(a) == [a.me])
    await b.wait(lambda: (b.group_info(gid) or {"status": "gone"})["status"] != "active")
    # a, the last member, leaves at once and releases the group at the
    # relay, which takes it.
    assert await a.leave(gid) == {"status": "left"}
    await a.wait(lambda: sent(a, "group.delete") != [])
    (delete,) = sent(a, "group.delete")
    await a.wait(lambda: any(f.get("msg_id") == delete["msg_id"] for f in answers))
    (answer,) = [f for f in answers if f.get("msg_id") == delete["msg_id"]]
    assert answer["t"] == "accepted"


async def test_a_rust_nodes_event_reader_raises_on_a_404(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The events route reads a group's events whether or not the node
    still holds it (a leaver's ``left`` stays readable), as the Python
    runtime's store does: a group with none reads as an empty list. A 404
    from the route is an error, never an empty list, so a check that an
    event is absent can't pass on an answer that wasn't the events."""
    a = cast("RustNode", await cluster.node("a"))
    b = cast("RustNode", await cluster.node("b"))
    gid = await b.create_group("g")
    assert a.human_events(gid, "pending_approval") == []
    monkeypatch.setattr(a, "api_now", lambda *_args, **_kwargs: None)
    with pytest.raises(LookupError):
        a.human_events(gid, "pending_approval")


async def test_the_rust_nodes_api_takes_only_its_tokens(cluster: Cluster) -> None:
    node = cast("RustNode", await cluster.node("a"))
    agent = await node.api("GET", "/v0/groups", scope="agent")
    assert agent == {"groups": []}
    # A token of the right shape that isn't one of the node's.
    wrong = node.token("agent")[::-1]
    status, refused = await node.request("GET", "/v0/status", token=wrong)
    assert (status, refused["code"]) == (401, "auth_failed")
    with pytest.raises(ApiCallError) as refusal:
        await node.api("GET", "/v0/nowhere")
    assert refusal.value.status == 404


def _lock_free(data_dir: Path) -> bool:
    """Whether no node holds the data directory's lock."""
    with (data_dir / "daemon.lock").open("rb") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True


def _hold_accepted(node: RustNode) -> tuple[list[dict[str, Any]], Callable[[], None]]:
    """Hold back the relay's answers to ``node``'s sends: those held, and
    what lets later ones through again."""
    held: list[dict[str, Any]] = []

    def hold(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") != "accepted":
            return [frame]
        held.append(frame)
        return []

    node.proxy.server_filters.append(hold)
    return held, lambda: node.proxy.server_filters.remove(hold)


async def _stopping_with_a_send_unanswered(
    cluster: Cluster,
) -> tuple[RustNode, asyncio.Future[None], list[dict[str, Any]], Callable[[], None]]:
    """A node whose stop waits for a send the relay took but whose answer
    is held back."""
    (first, b), gid = await cluster.group(2)
    a = cast("RustNode", first)
    await a.idle()
    held, release = _hold_accepted(a)
    await a.send(gid, {"text": "last words"})
    assert await b.wait_texts(gid, 1) == ["last words"]
    await a.wait(lambda: bool(held))
    assert a.native is not None
    stopping = asyncio.ensure_future(a.native.stop())
    done, _ = await asyncio.wait({stopping}, timeout=0.2)
    assert not done, "the stop waits for the send"
    return a, stopping, held, release


async def test_a_rust_nodes_stop_waits_for_a_queued_send_while_its_api_answers(
    cluster: Cluster,
) -> None:
    """The local API still answers while the stop waits, and the relay's
    answer lets the stop end."""
    a, stopping, held, release = await _stopping_with_a_send_unanswered(cluster)
    assert (await a.status())["relay"]["connected"]
    release()
    for frame in held:
        await a.proxy.inject(frame)
    await asyncio.wait_for(stopping, 10)
    await asyncio.wait_for(a.proxy.wait_no_sessions(), 10)


async def test_cancelling_a_stop_that_waits_for_another_leaves_that_one_alone(
    cluster: Cluster,
) -> None:
    """The second stop waits for the first; cancelled, it ends alone: the
    first still waits for its send, the local API answering, and ends with
    the relay's answer."""
    a, stopping, held, release = await _stopping_with_a_send_unanswered(cluster)
    assert a.native is not None
    second = asyncio.ensure_future(a.native.stop(flush=0))
    done, _ = await asyncio.wait({stopping, second}, timeout=0.1)
    assert not done, "both wait"
    second.cancel()
    with pytest.raises(asyncio.CancelledError):
        await second
    assert (await a.status())["relay"]["connected"]
    assert not stopping.done()
    release()
    for frame in held:
        await a.proxy.inject(frame)
    await asyncio.wait_for(stopping, 10)
    assert _lock_free(a.data_dir)


async def test_a_stop_after_a_cancelled_one_ends_once_the_rust_node_has_stopped(
    cluster: Cluster,
) -> None:
    """Cancelled during its flush, a stop goes on by itself, though the
    relay's answer never came. Another stop waits for its end: the data
    directory's lock is free by then."""
    a, stopping, _held, _release = await _stopping_with_a_send_unanswered(cluster)
    assert a.native is not None
    assert not _lock_free(a.data_dir)
    stopping.cancel()
    with pytest.raises(asyncio.CancelledError):
        await stopping
    await asyncio.wait_for(a.native.stop(), 10)
    assert _lock_free(a.data_dir)
    await a.native.stop()  # a stopped node's: nothing to wait for
    await asyncio.wait_for(a.proxy.wait_no_sessions(), 10)
