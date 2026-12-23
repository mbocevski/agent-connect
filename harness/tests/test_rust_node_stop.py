"""The harness's rust node leaves nothing running after its test: stopping
it ends the task that records its deliveries, even when the node's own stop
raises or comes before the recorder's ack (harness/CONTRACT.md)."""

from __future__ import annotations

import asyncio
import random
from pathlib import Path
from typing import Any, cast

import pytest

import agentconnect_core as ac
from agentconnect.clock import FakeClock
from agentconnect_harness.cluster import Cluster
from agentconnect_harness.relay import RelayProcess
from agentconnect_harness.rust_node import RustNode

# Every node here is a Rust one: the harness's own part, not a scenario.
pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("rust")]

type Taken = tuple[str, list[tuple[int, str]], bool]


class Claimed:
    """A take's batch, with what claiming it gives."""

    def __init__(self, taken: Taken) -> None:
        self.taken = taken

    def claim(self) -> Taken:
        return self.taken


class StopFails:
    """A node whose stop raises."""

    async def stop(self, *, flush: float) -> None:
        msg = "the node failed to stop"
        raise RuntimeError(msg)


class NeverAnswers:
    """A delivery queue whose take waits for good."""

    def __init__(self) -> None:
        self.taking = asyncio.Event()

    async def take(self, **_: Any) -> Claimed:
        self.taking.set()
        await asyncio.Event().wait()
        raise AssertionError  # never reached


async def test_a_failed_stop_still_ends_the_recorder(tmp_path: Path) -> None:
    node = RustNode(
        "a",
        {},
        tmp_path,
        cast("Any", None),
        FakeClock(),
        1,
        native=cast("Any", StopFails()),
    )
    queue = NeverAnswers()
    node._recording = asyncio.ensure_future(node._record(cast("Any", queue)))
    await asyncio.wait_for(queue.taking.wait(), 1)  # the recorder is in its take
    recording = node._recording
    with pytest.raises(RuntimeError, match="failed to stop"):
        await asyncio.wait_for(node.stop(), 1)
    assert recording.done()
    others = asyncio.all_tasks() - {asyncio.current_task()}
    assert not others


class StopsBeforeTheAck:
    """A node's delivery queue, whose node stops once a take's messages are
    claimed: their ack is then refused."""

    def __init__(self, node: RustNode, queue: ac.DeliveryQueue) -> None:
        self.node, self.queue = node, queue

    async def take(self, **limits: Any) -> Claimed:
        batch = await self.queue.take(**limits)
        taken = batch.claim()
        if taken[0]:
            native, self.node.native = self.node.native, None
            assert native is not None
            await native.stop()
        return Claimed(taken)

    def ack(self, lease: str, delivery_ids: list[int]) -> list[int]:
        return self.queue.ack(lease, delivery_ids)


async def test_a_node_that_stops_before_the_ack_keeps_what_was_taken(
    relay: RelayProcess, tmp_path: Path, rng: random.Random
) -> None:
    c = Cluster(relay, tmp_path, rng, host="rust", rust_wired=True)
    try:
        (a, b), gid = await c.group(2)
        assert isinstance(b, RustNode)
        assert b.native is not None
        assert b._recording is not None
        queue = b.native.delivery_queue()
        b._recording.cancel()
        await asyncio.gather(b._recording, return_exceptions=True)
        recording = asyncio.ensure_future(b._record(cast("Any", StopsBeforeTheAck(b, queue))))
        b._recording = recording
        await a.send(gid, {"text": "taken, not acked"})
        await asyncio.wait_for(asyncio.wait([recording]), 10)
        assert b.adapter.texts(gid) == ["taken, not acked"]
        await b.stop()
    finally:
        await c.close()


class RefusesTheAck:
    """A delivery queue that hands over one message and refuses its ack."""

    def __init__(self, node: RustNode, reason: str, *, stopping: bool) -> None:
        self.node, self.reason, self.stopping = node, reason, stopping

    async def take(self, **_: Any) -> Claimed:
        if self.stopping:
            self.node.native = None
        return Claimed(("lease", [], False))

    def ack(self, _lease: str, _ids: list[int]) -> list[int]:
        raise RuntimeError(self.reason)


@pytest.mark.parametrize(
    ("reason", "stopping"),
    [
        ("the delivery queue failed: storage: the node is stopped", False),
        ("the delivery queue failed: storage: disk I/O error", True),
    ],
)
async def test_any_other_refused_ack_still_fails(
    tmp_path: Path, reason: str, *, stopping: bool
) -> None:
    node = RustNode(
        "a", {}, tmp_path, cast("Any", None), FakeClock(), 1, native=cast("Any", StopFails())
    )
    queue = RefusesTheAck(node, reason, stopping=stopping)
    with pytest.raises(RuntimeError, match="delivery queue failed"):
        await asyncio.wait_for(node._record(cast("Any", queue)), 1)
