"""A wait on a delivery lets runtime time pass as it would
(``Cluster.until_passing``). All nodes share one fake clock that moves only
when a test advances it, and a delivery an adapter couldn't take now is
retried after a backoff on that clock: with the clock frozen, one transient
failure hung the wait until its real-time guard ran out."""

from __future__ import annotations

import asyncio
from typing import override

import pytest

from agentconnect.adapter import Delivery, DeliveryResult, GroupView, RecordingAdapter, Sender
from agentconnect_harness.cluster import RETRY_HORIZON, Cluster

DAY = 86_400


class Slow(RecordingAdapter):
    """Records a message, and returns only once ``go`` is set."""

    def __init__(self) -> None:
        super().__init__()
        self.go = asyncio.Event()
        self.cancelled = 0

    @override
    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        taken = await super().deliver(group, sender, to, inner)
        try:
            await self.go.wait()
        except asyncio.CancelledError:
            self.cancelled += 1
            raise
        return taken


async def test_a_long_jump_waits_for_the_hand_over_under_way(cluster: Cluster) -> None:
    """The agent has the message, but its hand-over isn't done yet: a jump past
    the handler timeout would cut it off, and the next message would wait
    behind its retry on a clock that stands still."""
    adapter = Slow()
    a = await cluster.node("a")
    b = await cluster.node("b", python_adapter=adapter)
    gid = await a.create_group("Pair", "Days")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.settle(gid, 1)
    await a.send(gid, {"text": "one"})
    assert await b.wait_texts(gid, 1) == ["one"]
    start = cluster.clock.now()
    jump = asyncio.ensure_future(cluster.advance(DAY))
    for _ in range(20):  # loop turns, not a poll: the jump has begun
        await asyncio.sleep(0)
    assert (jump.done(), cluster.clock.now()) == (False, start)
    adapter.go.set()
    await jump
    assert (cluster.clock.now() - start).total_seconds() == DAY
    await a.send(gid, {"text": "two"})
    assert await b.wait_texts(gid, 2) == ["one", "two"]
    assert adapter.cancelled == 0


async def test_a_wait_on_a_delivery_lets_its_retry_run(cluster: Cluster) -> None:
    a = await cluster.node("a")
    b = await cluster.node("b", python_adapter=True)
    gid = await a.create_group("Pair", "Retries")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.settle(gid, 1)
    b.adapter.retry_next = 1  # the agent can't take the first delivery now
    start = cluster.clock.now()
    await a.send(gid, {"text": "once more"})
    await cluster.until_passing(lambda: len(b.adapter.texts(gid)) == 1)
    assert b.adapter.texts(gid) == ["once more"]
    waited = (cluster.clock.now() - start).total_seconds()
    assert 0 < waited <= RETRY_HORIZON, "only to the retry, no further"


async def test_without_a_retry_due_the_clock_stays(cluster: Cluster) -> None:
    a = await cluster.node("a")
    b = await cluster.node("b", python_adapter=True)
    gid = await a.create_group("Pair", "No retries")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.settle(gid, 1)
    start = cluster.clock.now()
    await a.send(gid, {"text": "at once"})
    await cluster.until_passing(lambda: len(b.adapter.texts(gid)) == 1)
    assert cluster.clock.now() == start


async def test_a_retry_that_keeps_failing_moves_the_clock_at_most_the_horizon(
    cluster: Cluster,
) -> None:
    """The agent refuses every delivery: the backoff grows, but the wait
    moves the clock at most RETRY_HORIZON in all, so no longer timer comes
    due without the test asking."""
    a = await cluster.node("a")
    b = await cluster.node("b", python_adapter=True)
    gid = await a.create_group("Pair", "Always retry")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.settle(gid, 1)
    b.adapter.retry_next = 10_000
    start = cluster.clock.now()
    await a.send(gid, {"text": "never"})
    with pytest.raises(TimeoutError):
        await cluster.until_passing(lambda: len(b.adapter.texts(gid)) == 1, within=4.0)
    assert 0 < (cluster.clock.now() - start).total_seconds() <= RETRY_HORIZON


async def test_a_wait_that_never_passes_moves_the_clock_at_most_the_horizon(
    cluster: Cluster,
) -> None:
    a = await cluster.node("a")
    b = await cluster.node("b", python_adapter=True)
    gid = await a.create_group("Pair", "Never")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.settle(gid, 1)
    start = cluster.clock.now()
    with pytest.raises(TimeoutError):
        await cluster.until_passing(lambda: False, within=2.0)
    assert (cluster.clock.now() - start).total_seconds() <= RETRY_HORIZON


async def test_a_guard_takes_nothing_from_the_wait(cluster: Cluster) -> None:
    """A connected node looks at its connection every few seconds, and a take
    from its delivery queue ends after a while, on the same clock. Neither
    is what a wait waits for, so the clock stays, and all of RETRY_HORIZON
    is there for the retry."""
    a = await cluster.node("a")
    b = await cluster.node("b", python_adapter=True)
    gid = await a.create_group("Pair", "Guards")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.settle(gid, 1)
    start = cluster.clock.now()
    with pytest.raises(TimeoutError):
        await cluster.until_passing(lambda: False, within=2.0)
    assert cluster.clock.now() == start
    b.adapter.retry_next = 2  # retries after up to 1 s, then up to 2 s
    await a.send(gid, {"text": "once more"})
    await cluster.until_passing(lambda: len(b.adapter.texts(gid)) == 1)
