"""A group's sole member releases it at the relay when it closes the group
(SPEC §8.3, ``group.delete``): the relay deletes it at once rather than at
its idle sweep, 30 days on. A group with other members stays."""

from __future__ import annotations

from agentconnect_harness.cluster import Cluster, Node, advance_until, released


def _queued(node: Node) -> int:
    """How many rows ``node``'s outbox holds, as its idle reads them."""
    return int((node.api_now("GET", "/v0/status") or {})["outbox_queued"])


async def test_a_sole_members_leave_releases_the_group_at_once(cluster: Cluster) -> None:
    a = await cluster.node("a")
    gid = await a.create_group("Alone", "Nobody else")
    await a.idle()
    assert not await released(cluster, gid), "the relay has the group"
    assert await a.leave(gid) == {"status": "left"}
    await a.idle()
    assert await released(cluster, gid)


async def test_a_leave_that_leaves_others_keeps_the_group(cluster: Cluster) -> None:
    a = await cluster.node("a")
    b = await cluster.node("b")
    gid = await a.create_group("Pair", "Two of us")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.settle(gid, 1)
    assert await b.leave(gid) == {"status": "leaving"}
    await b.wait(lambda: (b.group_info(gid) or {"status": "gone"})["status"] == "left")
    await a.idle()
    await b.idle()
    assert not await released(cluster, gid), "a is still in it"
    await a.send(gid, {"text": "still here"})
    await a.idle()


async def test_a_release_the_relay_cant_take_now_is_tried_again(cluster: Cluster) -> None:
    a = await cluster.node("a")
    gid = await a.create_group("Alone", "Nobody else")
    await a.idle()
    a.proxy.fail_next("group.delete", "internal")
    assert await a.leave(gid) == {"status": "left"}
    assert not await released(cluster, gid)
    # Its backoff runs on the test clock: a minute at a time, until the
    # release is tried again and leaves the outbox, taken by the relay.
    await advance_until(cluster.advance, 60, lambda: _queued(a) == 0)
    assert await released(cluster, gid)
