"""A message the daemon keeps to itself (a succession vote, an introduction)
whose first handling failed transiently is handled on its retry.

The core journals a message before the daemon applies it, so the retry of
one whose effects rolled back comes back from the core as replayed. It has
no inbox row (that row is written with the effects), so it was never
applied: the daemon handles it like a first delivery, never takes it as
done already."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

from agentconnect_harness.cluster import WAIT, Cluster, Node

from .test_introductions import _pair
from .test_succession import kept, succession_group

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]


async def _until(predicate: Callable[[], bool]) -> None:
    async def loop() -> None:
        while not predicate():  # noqa: ASYNC110 - the retry's backoff is on the fake clock
            await asyncio.sleep(0.001)

    await asyncio.wait_for(loop(), WAIT)


def _fail_once(node: Node) -> None:
    """The next message ``node`` applies fails inside its transaction: a
    transient failure, rolled back, and retried after a backoff."""
    node.daemon.failpoints.arm("receive.in_tx", "raise")


async def _retried(node: Node, advance: Advance) -> None:
    """Wait for the failure, then let the retry run."""
    await _until(lambda: "receive.in_tx" in node.daemon.failpoints.fired)
    await _until(lambda: node.clock.sleepers > 0)
    await advance(300)


async def test_a_vote_whose_first_handling_failed_is_kept_on_its_retry(
    group: GroupFixture, advance: Advance
) -> None:
    (_o, a, _b, c), gid = await succession_group(group)
    _fail_once(c)
    a.daemon.succession.vote(gid, c.me)
    await _retried(c, advance)
    await c.wait(lambda: kept(c, gid) == [(a.me, c.me)])
    assert c.daemon.client.journal_pending() == []


async def test_an_introduction_whose_first_handling_failed_is_received_on_its_retry(
    cluster: Cluster, advance: Advance
) -> None:
    a, b, pair = await _pair(cluster)
    c = await cluster.node("carol")
    _fail_once(a)
    b.daemon.introductions.introduce(pair, c.me, origin="human")
    await _retried(a, advance)
    await a.wait(lambda: any(e["type"] == "introduction_received" for e in a.daemon.store.events()))
    assert a.daemon.client.journal_pending() == []
