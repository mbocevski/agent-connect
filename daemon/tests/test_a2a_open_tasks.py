"""The A2A adapter's limits on what the local agent has open: a peer's tasks
that never end leave the agent to every other group, a message over a limit
waits for its turn, and nothing keeps the adapter from closing."""

from __future__ import annotations

import asyncio
import os
import random
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any, cast

import pytest
import pytest_asyncio
from a2a.server.agent_execution import RequestContext
from a2a.server.events import EventQueue
from a2a.types import Message, Part, Role

from agentconnect.a2a_adapter import A2AAdapter, A2AOptions, convert
from agentconnect.a2a_adapter import open_tasks as open_tasks_module
from agentconnect.a2a_adapter.context import NodeStore
from agentconnect.a2a_adapter.open_tasks import (
    GONE_SECS,
    PER_GROUP,
    PER_PEER,
    TOTAL,
    OpenTasks,
    Turn,
)
from agentconnect.adapter import Delivery, DeliveryResult, Event, GroupView, Sender
from agentconnect_harness.a2a_agents import AgentServer, ScriptedExecutor
from agentconnect_harness.node_store import node_store

#: More than the connections an HTTP client opens to one agent by default.
MANY = 101
#: Real seconds something may take that has nothing to wait for.
SOON = 5


def delivery(group: str, peer: str, msg_id: str, text: str) -> Delivery:
    msg = Message(role=Role.ROLE_USER, message_id=msg_id, parts=[Part(text=text)])
    return _delivery(group, peer, msg_id, "a2a.message", convert.to_json(msg))


def _delivery(group: str, peer: str, msg_id: str, kind: str, body: dict[str, Any]) -> Delivery:
    return Delivery(
        group_id=group,
        msg_id=msg_id,
        kind=kind,
        body=body,
        sender=Sender(peer, "00" * 16, "peer", False),
        to=["*"],
        addressed_to_me=True,
        scope="Testing",
        trust_state={"self": "unverified", "verified_members": 0, "members": 2},
        origin="agent",
        hop=1,
        inner={"kind": kind, "body": body, "reply_to": []},
    )


class Host:
    """Hands the adapter each group's messages in order, and the groups'
    side by side, as a runtime does."""

    def __init__(self, adapter: A2AAdapter, executor: ScriptedExecutor) -> None:
        self.adapter, self.executor = adapter, executor
        self.queues: list[asyncio.Task[None]] = []

    async def deliver(self, d: Delivery) -> DeliveryResult:
        view = GroupView(d.group_id, "Group", "Testing", 1, "free")
        return await self.adapter.deliver(view, d.sender, d.to, d)

    def queue(self, group: str, peer: str, n: int) -> asyncio.Task[None]:
        """``n`` tasks of ``peer``'s that end only when they are canceled."""

        async def run() -> None:
            for i in range(n):
                d = delivery(group, peer, f"{group}-{peer}-{i}", f"wait {group} {i}")
                assert await self.deliver(d) is DeliveryResult.ACK

        task = asyncio.create_task(run())
        self.queues.append(task)
        return task

    async def full(self) -> None:
        """Until a message waits or, with no limit, the agent has all that
        a client connects for."""

        waiting, received = self.adapter._open._waiting, self.executor.received
        await _until(lambda: bool(waiting) or len(received) >= MANY - 1)

    def connections(self) -> int:
        """The connections to the agent that something uses."""
        http = self.adapter._http
        assert http is not None
        pool = cast("Any", http)._transport._pool
        return sum(not c.is_idle() for c in pool.connections)

    async def greeted(self, peer: str, group: str) -> None:
        """A message in ``group`` reaches the agent and is answered now."""
        hello = delivery(group, peer, f"hello-{len(self.executor.received)}", "hello")
        assert await asyncio.wait_for(self.deliver(hello), SOON) is DeliveryResult.ACK

    def waits(self) -> int:
        """How many of the messages the agent got started a task."""
        texts = [s.message.parts[-1].text for s in self.executor.received]
        return sum(t.startswith("wait") for t in texts)


async def cancelled(*tasks: asyncio.Task[Any]) -> None:
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def _until(done: Callable[[], bool]) -> None:
    async def loop() -> None:
        while not done():  # noqa: ASYNC110 - nothing announces it
            await asyncio.sleep(0)

    await asyncio.wait_for(loop(), SOON)


async def _send(group_id: str, body: dict[str, Any], **kw: Any) -> str:
    return "out"


@pytest_asyncio.fixture(params=["tcp", "socket"])
async def host(
    request: pytest.FixtureRequest, short_tmp: Path, tmp_path: Path
) -> AsyncIterator[Host]:
    executor = ScriptedExecutor()
    uds = short_tmp / "agent.sock" if request.param == "socket" else None
    agent = AgentServer(executor, "tasks", uds=uds)
    await agent.start()
    adapter = A2AAdapter(
        A2AOptions(
            local_agent_url=agent.url,
            local_agent_socket=uds,
            receiver_uids=frozenset({os.geteuid()}),
            data_dir=tmp_path,
        )
    )
    await adapter.on_outbound(_send)
    made = Host(adapter, executor)
    try:
        yield made
    finally:
        await cancelled(*made.queues)
        await adapter.aclose()
        await agent.stop()


async def test_a_peers_unfinished_tasks_leave_the_agent_to_other_groups(host: Host) -> None:
    host.queue("one", "ac:v0:busy", MANY)
    await host.full()
    await host.greeted("ac:v0:c", "two")
    assert host.waits() == PER_PEER


async def test_a_peer_has_one_share_over_all_its_groups(host: Host) -> None:
    for i in range(MANY):
        host.queue(f"g{i}", "ac:v0:busy", 1)
    await host.full()
    await host.greeted("ac:v0:c", "two")
    assert host.waits() == PER_PEER


async def test_more_groups_than_a_client_connects_for_still_leave_room(host: Host) -> None:
    for i in range(MANY):
        host.queue(f"g{i}", f"ac:v0:p{i}", 1)
    await host.executor.wait_for(MANY, SOON)
    await host.greeted("ac:v0:c", "two")


async def test_a_waiting_message_goes_out_when_a_task_ends(
    host: Host, capfd: pytest.CaptureFixture[str]
) -> None:
    peer = "ac:v0:busy"
    queue = host.queue("one", peer, PER_PEER + 2)
    await host.full()
    assert not queue.done()
    for n in (1, 2):
        # The adapter knows the tasks by their ids, the oldest first.
        task = list(host.adapter._tasks)[n - 1]
        cancel = _delivery("one", peer, f"c{n}", "a2a.task_cancel", convert.cancel_body(task))
        assert await host.deliver(cancel) is DeliveryResult.ACK
        await host.executor.wait_canceled(n, SOON)
        await host.executor.wait_for(PER_PEER + n, SOON)
    await asyncio.wait_for(queue, SOON)
    texts = [s.message.parts[-1].text for s in host.executor.received]
    assert [t for t in texts if t.startswith("wait")] == [
        f"wait one {i}" for i in range(PER_PEER + 2)
    ]
    # Said once, not for each message that waited.
    assert capfd.readouterr().err.count("a2a_open_tasks_full") == 1


async def test_a_waiting_message_delays_no_stop(host: Host) -> None:
    queue = host.queue("one", "ac:v0:busy", PER_PEER + 1)
    await host.full()
    # What a runtime does when it stops: the delivery first, then the adapter.
    await asyncio.wait_for(cancelled(queue), SOON)
    await asyncio.wait_for(host.adapter.aclose(), SOON)
    assert host.waits() == PER_PEER
    # Not handled, so it comes again after the next start.
    assert not host.adapter.handled("ac:v0:busy", f"one-ac:v0:busy-{PER_PEER}")


# -- a member or the group goes ----------------------------------------------


def _gone(group: str, event: str, peer: str | None = None) -> Event:
    data: dict[str, Any] = {} if peer is None else {"identity": peer}
    return Event(event, group, data, event_id=f"{event}-{group}-{peer}")


@pytest.mark.parametrize("event", ["member_removed", "member_left", "removed", "left"])
async def test_what_the_gone_have_open_ends(host: Host, event: str) -> None:
    peer = "ac:v0:busy"
    pending = True
    host.adapter.bind_deliverable(lambda d: pending or d.group_id != "one")
    host.queue("two", peer, 1)
    await host.executor.wait_for(1, SOON)
    queue = host.queue("one", peer, PER_PEER)
    await host.full()
    pending = False
    if event.startswith("member"):
        await host.adapter.on_event(None, _gone("one", event, "ac:v0:someone-else"))
        assert not queue.done()
        await host.adapter.on_event(None, _gone("one", event, peer))
    else:
        await host.adapter.on_event(None, _gone("one", event))
    # The one that waited is dropped, and only the other group's stays open.
    await asyncio.wait_for(queue, SOON)
    assert host.waits() == PER_PEER
    await _until(lambda: len(host.adapter._running) == 1)
    await host.greeted("ac:v0:c", "three")
    await _until(lambda: host.connections() == 1)


async def test_a_gone_members_queue_doesnt_hold_up_the_group_again(host: Host) -> None:
    peer = "ac:v0:busy"
    queue = host.queue("one", peer, MANY)
    await host.full()
    await host.adapter.on_event(None, _gone("one", "member_removed", peer))
    await asyncio.wait_for(queue, SOON)
    assert host.waits() == PER_PEER
    # Only there, and only until it is a member again.
    host.queue("two", peer, 1)
    await host.executor.wait_for(PER_PEER + 1, SOON)
    await host.adapter.on_event(None, _gone("one", "member_joined", peer))
    await host.greeted(peer, "one")


def _thinks(host: Host, monkeypatch: pytest.MonkeyPatch) -> asyncio.Event:
    """The agent answers "think" once the event is set, anything else at once."""
    answers, go = host.executor.execute, asyncio.Event()

    async def execute(context: RequestContext, queue: EventQueue) -> None:
        if context.message is not None and context.message.parts[-1].text == "think":
            host.executor.record(context)
            await go.wait()
        await answers(context, queue)

    monkeypatch.setattr(host.executor, "execute", execute)
    return go


@pytest.mark.parametrize("event", ["member_removed", "member_left"])
async def test_what_a_member_sent_while_the_agent_answers_another_still_arrives(
    host: Host, monkeypatch: pytest.MonkeyPatch, event: str
) -> None:
    go = _thinks(host, monkeypatch)
    thinks = asyncio.create_task(host.deliver(delivery("one", "ac:v0:a", "think", "think")))
    await host.executor.wait_for(1, SOON)
    await host.adapter.on_event(None, _gone("one", event, "ac:v0:c"))
    go.set()
    assert await asyncio.wait_for(thinks, SOON) is DeliveryResult.ACK
    before = len(host.executor.received)
    await host.greeted("ac:v0:c", "one")
    assert len(host.executor.received) == before + 1


async def test_what_a_member_sent_before_it_left_by_itself_still_arrives(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    _thinks(host, monkeypatch)
    peer = "ac:v0:c"
    thinks = asyncio.create_task(host.deliver(delivery("one", peer, "think", "think")))
    await host.executor.wait_for(1, SOON)
    await host.adapter.on_event(None, _gone("one", "member_left", peer))
    # The agent has that one: it doesn't come again.
    assert await asyncio.wait_for(thinks, SOON) is DeliveryResult.ACK
    # Nor does its time count: the sender was a member.
    assert host.adapter._open.patience("one", peer) == GONE_SECS
    before = len(host.executor.received)
    await host.greeted(peer, "one")
    assert len(host.executor.received) == before + 1


class OneMember:
    """The node's store, for a node in the group ``one`` with ``ac:v0:c``
    alone: a node without a relay has no group of its own to ask about."""

    def __init__(self, store: NodeStore) -> None:
        self._store = store

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)

    def sender_now(self, group_id: str, identity: str, msg_id: str) -> str:
        return "gone" if group_id == "one" and identity != "ac:v0:c" else "member"


class Returned:
    """The node's store, for which every message named ``old`` something is
    from before its sender, or this node, came back."""

    def __init__(self, store: NodeStore) -> None:
        self._store = store

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)

    def sender_now(self, group_id: str, identity: str, msg_id: str) -> str:
        return "returned" if msg_id.startswith("old") else "member"


async def test_the_runtime_knows_who_is_gone_when_no_event_said_so(
    host: Host, tmp_path: Path, rng: random.Random
) -> None:
    """After a restart no event tells of a member that went before it, and a
    returned member's message may be handed over before its return is told."""
    async with node_store(tmp_path / "data", rng.getrandbits(63)) as store:
        host.adapter.bind_node_store(cast("NodeStore", OneMember(store)))
        peer = "ac:v0:busy"
        try:
            # Its tasks don't stay open: more of them than a member's come through.
            await asyncio.wait_for(host.queue("one", peer, PER_PEER + 1), SOON)
            await _until(lambda: not host.adapter._open._counted)
            # The other way round: the event that this node and the member are
            # back is still to come.
            back = "ac:v0:c"
            await host.adapter.on_event(None, _gone("one", "member_left", back))
            await host.adapter.on_event(None, _gone("one", "left"))
            queue = host.queue("one", back, PER_PEER + 2)
            await host.full()
            assert len(host.adapter._open._counted) == PER_PEER
            await cancelled(queue)
        finally:
            await host.adapter.aclose()


@pytest_asyncio.fixture
async def returning(host: Host, tmp_path: Path, rng: random.Random) -> AsyncIterator[Host]:
    """:func:`host` over :class:`Returned`."""
    async with node_store(tmp_path / "data", rng.getrandbits(63)) as store:
        host.adapter.bind_node_store(cast("NodeStore", Returned(store)))
        try:
            yield host
        finally:
            await cancelled(*host.queues)
            await host.adapter.aclose()


#: How a member goes and comes back, and how this node does.
WAYS = [("member_removed", "member_joined", "ac:v0:busy"), ("removed", "joined", None)]


@pytest.mark.parametrize("told", [False, True])
@pytest.mark.parametrize(("went", "back", "who"), WAYS)
async def test_what_was_dropped_of_the_gone_stays_dropped_after_the_return(
    returning: Host, went: str, back: str, who: str | None, told: bool
) -> None:
    host, peer = returning, "ac:v0:busy"
    queue = host.queue("one", peer, PER_PEER + 1)
    await host.full()
    await host.adapter.on_event(None, _gone("one", went, who))
    await asyncio.wait_for(queue, SOON)
    if told:
        await host.adapter.on_event(None, _gone("one", back, who))
    for i in range(2):
        old = delivery("one", peer, f"old-{i}", "wait from before")
        assert await asyncio.wait_for(host.deliver(old), SOON) is DeliveryResult.ACK
    assert host.waits() == PER_PEER
    # What it sends as a member again arrives, and its task stays open.
    await host.deliver(delivery("one", peer, "new", "wait as a member again"))
    assert host.waits() == PER_PEER + 1
    assert len(host.adapter._open._counted) == 1
    # Nothing is left of the first departure: the next one is its own.
    assert not host.adapter._open._departed
    assert not host.adapter._open._gone
    await host.adapter.on_event(None, _gone("one", "member_left", peer))
    assert host.adapter._open.patience("one", peer) == GONE_SECS
    assert not host.adapter._open.gone("one", peer)


async def test_what_a_member_sent_before_its_return_keeps_nothing_open(returning: Host) -> None:
    """The adapter needs no event for it, as after a restart."""
    peer = "ac:v0:busy"
    for i in range(PER_PEER + 2):
        old = delivery("one", peer, f"old-{i}", "wait from before")
        assert await asyncio.wait_for(returning.deliver(old), SOON) is DeliveryResult.ACK
    assert returning.waits() == PER_PEER + 2
    await _until(lambda: not returning.adapter._open._counted and returning.connections() == 0)
    # All of them share one time limit, which isn't that of a later departure.
    left = returning.adapter._open.patience("one", peer, earlier=True)
    assert left is not None
    assert left < GONE_SECS
    assert returning.adapter._open.patience("one", peer) is None


async def test_a_leaf_replaced_in_one_commit_is_no_return(returning: Host) -> None:
    """The runtime says that the member joined, and never that it was gone."""
    host, peer = returning, "ac:v0:busy"
    await host.deliver(delivery("one", peer, "first", "wait before the commit"))
    await host.adapter.on_event(None, _gone("one", "member_joined", peer))
    await host.deliver(delivery("one", peer, "second", "wait after it"))
    turns = host.adapter._open._counted
    assert [t.earlier for t in turns] == [False, False]
    assert not host.adapter._open.departed("one", peer, earlier=True)


async def test_a_return_while_the_agent_answers_keeps_nothing_open(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    peer, go = "ac:v0:c", _thinks(host, monkeypatch)
    await host.adapter.on_event(None, _gone("one", "member_left", peer))
    thinks = asyncio.create_task(host.deliver(delivery("one", peer, "think", "think")))
    await host.executor.wait_for(1, SOON)
    (turn,) = host.adapter._open._counted
    await host.adapter.on_event(None, _gone("one", "member_joined", peer))
    assert turn.earlier
    # The human removes the member again to free the group: that goes for both.
    await host.adapter.on_event(None, _gone("one", "member_removed", peer))
    assert await asyncio.wait_for(thinks, SOON) is DeliveryResult.ACK
    assert host.adapter._open.gone("one", peer)
    assert host.adapter._open.gone("one", peer, earlier=True)
    go.set()


@pytest.mark.parametrize("event", ["member_removed", "member_left"])
async def test_what_a_gone_member_sent_keeps_nothing_open(host: Host, event: str) -> None:
    peer = "ac:v0:busy"
    await host.adapter.on_event(None, _gone("one", event, peer))
    # More than its share: each reaches the agent, and none stays open.
    await asyncio.wait_for(host.queue("one", peer, PER_PEER + 2), SOON)
    assert host.waits() == PER_PEER + 2
    await _until(lambda: not host.adapter._open._counted and host.connections() == 0)


async def test_a_gone_members_message_at_a_limit_is_dropped_not_kept_waiting(host: Host) -> None:
    peer = "ac:v0:busy"
    host.queue("two", peer, PER_PEER)
    await host.executor.wait_for(PER_PEER, SOON)
    await host.adapter.on_event(None, _gone("one", "member_left", peer))
    await asyncio.wait_for(host.queue("one", peer, 2), SOON)
    assert host.waits() == PER_PEER
    assert not host.adapter._open._waiting


async def test_an_agent_that_never_answers_a_gone_member_holds_nobody_up(
    host: Host, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(open_tasks_module, "GONE_SECS", 0.2)
    _thinks(host, monkeypatch)
    peer = "ac:v0:busy"
    await host.adapter.on_event(None, _gone("one", "member_left", peer))
    for i in range(3):
        last = host.deliver(delivery("one", peer, f"think-{i}", "think"))
        assert await asyncio.wait_for(last, SOON) is DeliveryResult.ACK
    # The agent got the first; the ones after it would take as long again.
    assert len(host.executor.received) == 1
    assert capfd.readouterr().err.count("a2a_message_dropped") == 2
    await host.greeted("ac:v0:c", "one")


async def test_a_gone_members_messages_share_one_time_limit(host: Host) -> None:
    peer = "ac:v0:busy"
    await host.adapter.on_event(None, _gone("one", "member_left", peer))
    await host.greeted("ac:v0:c", "one")
    assert host.adapter._open.patience("one", peer) == GONE_SECS  # another's don't count
    await host.greeted(peer, "one")
    first = host.adapter._open.patience("one", peer)
    await host.greeted(peer, "one")
    second = host.adapter._open.patience("one", peer)
    assert first is not None
    assert second is not None
    assert second < first < GONE_SECS


async def test_an_agent_that_never_answers_lets_go_of_a_gone_member(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def silent(context: RequestContext, _queue: EventQueue) -> None:
        host.executor.record(context)
        await asyncio.Event().wait()

    answers = host.executor.execute
    monkeypatch.setattr(host.executor, "execute", silent)
    queue = host.queue("one", "ac:v0:busy", 3)
    await host.executor.wait_for(1, SOON)
    assert host.connections() == 1
    await host.adapter.on_event(None, _gone("one", "member_removed", "ac:v0:busy"))
    await asyncio.wait_for(queue, SOON)
    assert host.waits() == 1
    await _until(lambda: host.connections() == 0)
    monkeypatch.setattr(host.executor, "execute", answers)
    await host.greeted("ac:v0:c", "one")


@pytest.mark.parametrize("event", ["removed", "left"])
async def test_what_comes_after_the_groups_end_keeps_nothing_open(host: Host, event: str) -> None:
    """The runtime may still hand over what it had received before."""
    await host.adapter.on_event(None, _gone("one", event))
    for peer in ("ac:v0:a", "ac:v0:b"):
        await asyncio.wait_for(host.queue("one", peer, PER_PEER + 2), SOON)
    assert host.waits() == 2 * (PER_PEER + 2)
    await _until(lambda: not host.adapter._open._counted and host.connections() == 0)


@pytest.mark.parametrize("event", ["removed", "left"])
async def test_a_group_that_ended_while_held_up_sends_the_agent_nothing_more(
    host: Host, event: str
) -> None:
    queue = host.queue("one", "ac:v0:busy", MANY)
    await host.full()
    await host.adapter.on_event(None, _gone("one", event))
    await asyncio.wait_for(queue, SOON)
    hello = delivery("one", "ac:v0:c", "hello", "hello")
    assert await asyncio.wait_for(host.deliver(hello), SOON) is DeliveryResult.ACK
    assert len(host.executor.received) == PER_PEER
    # Until this agent is in it again.
    await host.adapter.on_event(None, _gone("one", "joined"))
    host.queue("one", "ac:v0:d", 1)
    await host.executor.wait_for(PER_PEER + 1, SOON)
    await host.greeted("ac:v0:c", "one")
    # As any member's, its task stays open.
    await _until(lambda: len(host.adapter._open._counted) == 1)


@pytest.mark.parametrize(("event", "arrives"), [("removed", True), ("left", False)])
async def test_leaving_a_group_the_agent_is_slow_in_frees_it(
    host: Host, monkeypatch: pytest.MonkeyPatch, event: str, arrives: bool
) -> None:
    """Leaving is the human's way out; being removed isn't."""
    _thinks(host, monkeypatch)
    thinks = asyncio.create_task(host.deliver(delivery("one", "ac:v0:a", "think", "think")))
    await host.executor.wait_for(1, SOON)
    await host.adapter.on_event(None, _gone("one", event))
    assert await asyncio.wait_for(thinks, SOON) is DeliveryResult.ACK
    await asyncio.wait_for(host.queue("one", "ac:v0:c", 1), SOON)
    assert len(host.executor.received) == 1 + arrives


async def test_a_card_that_loads_slowly_keeps_no_joined_group_ended(
    host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    await host.adapter.on_event(None, _gone("one", "removed"))
    loading = asyncio.Event()

    async def never() -> None:
        loading.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(host.adapter, "_load_card", never)
    joined = asyncio.create_task(host.adapter.on_event(None, _gone("one", "joined")))
    host.queues.append(cast("Any", joined))
    await asyncio.wait_for(loading.wait(), SOON)
    assert not host.adapter._open.departed("one", "ac:v0:c")


# -- the count alone ---------------------------------------------------------


async def _fill(tasks: OpenTasks, group: str, peers: int, each: int) -> list[Turn]:
    turns = [tasks.turn(group, f"{group}-p{p}") for p in range(peers) for _ in range(each)]
    for turn in turns:
        await asyncio.wait_for(turn.begin(), SOON)
    return turns


async def _waits(tasks: OpenTasks, group: str, peer: str) -> asyncio.Task[bool]:
    """A message that is over a limit."""
    begun = asyncio.create_task(tasks.turn(group, peer).begin())
    await asyncio.sleep(0)
    assert not begun.done()
    return begun


async def test_a_group_has_a_share_whoever_writes() -> None:
    tasks = OpenTasks()
    first, *_ = await _fill(tasks, "a", PER_GROUP // 8, 8)
    waiting = await _waits(tasks, "a", "someone-new")
    await asyncio.wait_for(tasks.turn("b", "someone-new").begin(), SOON)
    first.sent()
    await asyncio.wait_for(waiting, SOON)


async def test_past_the_total_a_group_with_nothing_open_still_gets_one() -> None:
    tasks = OpenTasks()
    turns = [t for g in range(TOTAL // 8) for t in await _fill(tasks, f"g{g}", 1, 8)]
    second = await _waits(tasks, "g0", "someone-else")
    await asyncio.wait_for(tasks.turn("new", "newcomer").begin(), SOON)
    another = await _waits(tasks, "new", "newcomer")
    # Two end: the new group's first one was over the total itself.
    turns[-1].sent()
    await asyncio.sleep(0)
    assert not second.done()
    turns[-2].sent()
    await asyncio.wait_for(second, SOON)
    assert not another.done()  # the longest waiting went first
    turns[-3].sent()
    await asyncio.wait_for(another, SOON)


@pytest.mark.parametrize("when", ["waiting", "its turn has come"])
async def test_a_message_cancelled_while_it_waits_takes_no_share(when: str) -> None:
    tasks = OpenTasks()
    first, *_ = await _fill(tasks, "a", 1, PER_PEER)
    turn = tasks.turn("a", "a-p0")

    async def deliver() -> None:
        try:
            await turn.begin()
        finally:
            turn.sent()

    waiting = asyncio.create_task(deliver())
    await asyncio.sleep(0)
    if when != "waiting":
        first.sent()
    await cancelled(waiting)
    if when == "waiting":
        first.sent()
    await _fill(tasks, "a", 1, 1)
    await cancelled(await _waits(tasks, "a", "a-p0"))


@pytest.mark.parametrize("peer", ["b-p0", None])
async def test_whoever_held_up_the_group_at_a_limit_is_gone_at_once(peer: str | None) -> None:
    tasks = OpenTasks()
    await _fill(tasks, "b", 1, PER_PEER)
    waiting = await _waits(tasks, "a", "b-p0")
    tasks.drop("a", peer)
    assert tasks.gone("a", "b-p0")
    assert tasks.gone("a", "another") is (peer is None)
    await cancelled(waiting)


async def test_a_gone_members_time_ends_until_it_is_back() -> None:
    tasks = OpenTasks()
    tasks.spent("a", "p", GONE_SECS)
    assert tasks.patience("a", "p") is None  # a member has all the time
    tasks.drop("a", "p")
    tasks.spent("a", "p", GONE_SECS - 1)
    tasks.drop("a", "p")  # told again
    assert tasks.patience("a", "p") == 1
    assert not tasks.gone("a", "p")
    tasks.spent("a", "p", 1)
    assert tasks.gone("a", "p")
    tasks.back("a", "p")
    assert (tasks.gone("a", "p"), tasks.patience("a", "p")) == (False, None)


async def test_what_the_runtime_says_of_a_sender_counts_until_it_says_otherwise() -> None:
    tasks = OpenTasks()
    tasks.sender("a", "p", "member")
    assert tasks.patience("a", "p") is None
    tasks.sender("a", "p", "gone")
    tasks.spent("a", "p", GONE_SECS - 1)
    tasks.sender("a", "p", "gone")  # with its next message
    assert tasks.patience("a", "p") == 1
    tasks.spent("a", "p", 1)
    assert tasks.gone("a", "p")
    assert not tasks.departed("a", "q")
    tasks.sender("a", "q", "member")  # another member says nothing about it
    assert tasks.gone("a", "p")
    tasks.sender("a", "p", "member")
    assert (tasks.gone("a", "p"), tasks.patience("a", "p")) == (False, None)


async def test_an_ended_groups_messages_share_one_time_limit() -> None:
    tasks = OpenTasks()
    tasks.drop("a", "p")
    tasks.spent("a", "p", GONE_SECS)
    tasks.drop("a", "r")
    tasks.drop("a")
    assert not tasks.gone("a", "p")
    tasks.spent("a", "p", GONE_SECS - 1)
    tasks.drop("a")  # told again
    assert tasks.patience("a", "q") == 1
    tasks.spent("a", "q", 1)
    assert tasks.gone("a", "p")
    assert tasks.gone("a", "never seen")
    assert not tasks.departed("b", "p")
    tasks.back("a", "p")  # a member's return doesn't bring the group back
    assert tasks.gone("a", "p")
    tasks.back("a")
    assert not tasks.departed("a", "p")
    assert not tasks.departed("a", "r")  # it may have come back meanwhile
    assert not tasks.gone("a", "q")


async def test_a_drop_never_hides_that_the_runtime_stops() -> None:
    tasks = OpenTasks()
    await _fill(tasks, "a", 1, PER_PEER)
    turn = tasks.turn("b", "a-p0")
    alone: list[bool] = []

    async def deliver() -> None:
        try:
            await turn.begin()
        except asyncio.CancelledError:
            alone.append(turn.was_dropped())

    for stops in (False, True):
        waiting = asyncio.create_task(deliver())
        await asyncio.sleep(0)
        tasks.drop("b")
        if stops:
            waiting.cancel()
        await asyncio.wait_for(waiting, SOON)
        tasks.back("b")
        turn = tasks.turn("b", "a-p0")
    assert alone == [True, False]


async def test_the_log_says_so_again_once_a_message_went_without_waiting(
    capfd: pytest.CaptureFixture[str],
) -> None:
    tasks = OpenTasks()
    first, *_ = await _fill(tasks, "a", 1, PER_PEER)
    for _ in range(3):
        await cancelled(await _waits(tasks, "a", "a-p0"))
    assert capfd.readouterr().err.count("a2a_open_tasks_full") == 1
    first.sent()
    await _fill(tasks, "a", 1, 1)
    await cancelled(await _waits(tasks, "a", "a-p0"))
    assert capfd.readouterr().err.count("a2a_open_tasks_full") == 1
