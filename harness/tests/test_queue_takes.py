"""Takes from a Rust node's delivery queue as the MCP host's sessions make
them, over a real relay: a batch whose caller went away is queued again."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import json
import os
from pathlib import Path
from typing import cast

import pytest

import agentconnect_core as ac
from agentconnect_harness.cluster import WAIT, Cluster, Node
from agentconnect_harness.rust_node import RustNode

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("rust")]


async def queue_of(cluster: Cluster) -> tuple[RustNode, ac.DeliveryQueue, Node, str]:
    """A Rust node in a group, one message sent to it, and its queue, which
    nothing but the scenario takes from."""
    peer = await cluster.node("peer", host="daemon")
    node = cast("RustNode", await cluster.node("node"))
    gid = await peer.create_group("Trip", "Plan the offsite")
    await peer.idle()
    await cluster.invite(peer, cast("Node", node), gid)
    recording, node._recording = node._recording, None
    assert recording is not None
    recording.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await recording
    await peer.send(gid, {"text": "hi"})
    assert node.native is not None
    return node, node.native.delivery_queue(), peer, gid


async def taken(queue: ac.DeliveryQueue) -> list[str]:
    """The texts of the next batch, taken for good."""
    batch = await asyncio.wait_for(queue.take(wait_secs=60), WAIT)
    lease, items, _more = batch.claim()
    assert queue.ack(lease, [i for i, _ in items]) == [i for i, _ in items]
    return [json.loads(payload)["a2a"]["text"] for _, payload in items]


def stand_until(queue: ac.DeliveryQueue, *, waiting: int) -> None:
    """Until ``waiting`` takes wait, never letting the loop run."""
    while queue.waiting != waiting:
        pass


async def test_a_take_cancelled_as_its_message_arrives_hides_nothing(cluster: Cluster) -> None:
    """The node leased the message, and the caller is gone before the loop
    hears of it: the message is queued again at once, not after the lease."""
    node, queue, _peer, _gid = await queue_of(cluster)
    native = node.native
    assert native is not None
    there = await asyncio.wait_for(queue.take(wait_secs=60), WAIT)
    lease, items, _more = there.claim()
    take = asyncio.ensure_future(queue.take(wait_secs=60))
    held = [i for i, _ in items]
    # The loop stands still from here, so the take can't be answered. A
    # poll that finds nothing says the take has the message; one that got
    # there first gives it back once the take waits again.
    while held:
        stand_until(queue, waiting=1)
        queue.release(lease, held)
        stand_until(queue, waiting=0)
        status, answer = native.call(
            "GET",
            "/v0/deliveries?timeout=0",
            token=node.token("agent"),
            restricted_socket=False,
        )
        assert status == 200
        polled = json.loads(answer)
        lease = polled["lease"]
        held = [int(d["delivery_id"]) for d in polled["deliveries"]]
    take.cancel()
    assert await taken(queue) == ["hi"]


async def test_a_batch_nobody_claims_is_queued_again(cluster: Cluster) -> None:
    _node, queue, _peer, _gid = await queue_of(cluster)
    batch = await asyncio.wait_for(queue.take(wait_secs=60), WAIT)
    del batch
    gc.collect()
    assert await taken(queue) == ["hi"]


async def test_a_waiting_take_gets_what_another_left_unclaimed(
    cluster: Cluster, tmp_path: Path
) -> None:
    _node, queue, peer, gid = await queue_of(cluster)
    assert await taken(queue) == ["hi"]
    # The first take's own task ends last, and nothing calls the binding
    # after it.
    late = tmp_path / "late"
    os.mkfifo(late)
    ac._native._end_late_for_testing(late)
    takes = [asyncio.ensure_future(queue.take(wait_secs=60)) for _ in range(2)]
    await peer.send(gid, {"text": "again"})
    await asyncio.wait(takes, timeout=WAIT, return_when=asyncio.FIRST_COMPLETED)
    (waiting,) = [t for t in takes if not t.done()]
    takes.clear()  # the batch goes with the take that got it
    gc.collect()
    await asyncio.to_thread(late.write_bytes, b"now")
    _lease, items, _more = (await asyncio.wait_for(waiting, WAIT)).claim()
    assert [json.loads(payload)["a2a"]["text"] for _, payload in items] == ["again"]


async def test_a_claim_is_refused_once_the_lease_is_over(cluster: Cluster) -> None:
    node, queue, _peer, _gid = await queue_of(cluster)
    late = await asyncio.wait_for(queue.take(wait_secs=60), WAIT)
    node.advance(121)
    with pytest.raises(RuntimeError, match="no longer held"):
        late.claim()
    batch = await asyncio.wait_for(queue.take(wait_secs=60), WAIT)
    assert batch.claim()[1]
    with pytest.raises(RuntimeError, match="claimed once"):
        batch.claim()
    node.advance(121)
    kept = await asyncio.wait_for(queue.take(wait_secs=60), WAIT)
    await node.stop()
    with pytest.raises(RuntimeError, match="no longer held"):
        kept.claim()
