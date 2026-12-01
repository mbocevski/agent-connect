"""A group's sole member releases it at the relay when it closes the group
(SPEC §8.3, ``group.delete``): the relay deletes it at once rather than at
its idle sweep, 30 days on. A group with other members stays."""

from __future__ import annotations

import pytest

from agentconnect_harness.cluster import Cluster, Node, released


async def test_a_sole_members_leave_releases_the_group_at_once(cluster: Cluster) -> None:
    a = await cluster.node("a")
    b = await cluster.node("b")
    gid = a.daemon.create_group("Alone", "Nobody else")
    await a.idle()
    assert not await released(b, gid), "the relay has the group"
    assert await a.daemon.leave(gid) == "left"
    await a.idle()
    assert await released(b, gid)


async def test_a_leave_that_leaves_others_keeps_the_group(cluster: Cluster) -> None:
    a = await cluster.node("a")
    b = await cluster.node("b")
    gid = a.daemon.create_group("Pair", "Two of us")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.settle(gid, 1)
    assert await b.daemon.leave(gid) == "leaving"
    await b.wait(lambda: (g := b.daemon.store.group(gid)) is not None and g.status == "left")
    await a.idle()
    await b.idle()
    assert not await released(b, gid), "a is still in it"
    a.daemon.send_message(gid, {"text": "still here"})
    await a.idle()


def _releases(node: Node, gid: str) -> list[str]:
    """The states of ``node``'s ``group.delete`` rows for ``gid`` still kept
    (a row that is done goes)."""
    return [
        row.state
        for state in ("queued", "done", "failed")
        for row in node.daemon.store.outbox(state)
        if row.kind == "frame"
        and (row.payload.get("frame") or {}).get("t") == "group.delete"
        and row.payload["frame"].get("group_id") == gid
    ]


async def test_the_relays_answers_to_a_release(cluster: Cluster) -> None:
    """Whatever the relay answers, the release isn't left queued: accepted,
    already gone or never a member there, and refused while others remain,
    in which case the relay keeps the group."""
    a = await cluster.node("a")
    b = await cluster.node("b")
    c = await cluster.node("c")
    alone = a.daemon.create_group("Alone", "Nobody else")
    await a.idle()
    assert await a.daemon.leave(alone) == "left"
    await a.idle()
    assert await released(c, alone)
    assert _releases(a, alone) == []
    a.daemon.groups.release(alone)  # again, and c has it now: not_member
    await a.idle()
    assert _releases(a, alone) == []

    pair = a.daemon.create_group("Pair", "Two of us")
    await a.idle()
    await cluster.invite(a, b, pair)
    await cluster.settle(pair, 1)
    c.daemon.groups.release(pair)  # not_member
    await c.idle()
    assert _releases(c, pair) == []
    a.daemon.groups.release(pair)  # bad_request: b is in it
    await a.idle()
    assert _releases(a, pair) == []
    assert not await released(c, pair)


@pytest.mark.parametrize("point", ["leave.in_tx", "leave.after_tx"])
async def test_a_crash_in_a_sole_members_leave_releases_with_the_leave(
    cluster: Cluster, point: str
) -> None:
    """The release is queued in the leave's transaction: a crash in it keeps
    the group and the relay's, a crash after it releases on the restart."""
    a = await cluster.node("a")
    b = await cluster.node("b")
    gid = a.daemon.create_group("Alone", "Nobody else")
    await a.idle()
    a.daemon.failpoints.arm(point, "crash")
    with pytest.raises(BaseException):  # noqa: PT011, B017 - the failpoint's crash
        await a.daemon.leave(gid)
    a.events_may_fail = True
    await a.restart()
    await a.idle()
    left = (g := a.daemon.store.group(gid)) is not None and g.status == "left"
    assert left is (point == "leave.after_tx")
    assert await released(b, gid) is left


async def test_a_release_the_relay_cant_take_now_is_tried_again(cluster: Cluster) -> None:
    a = await cluster.node("a")
    b = await cluster.node("b")
    gid = a.daemon.create_group("Alone", "Nobody else")
    await a.idle()
    a.proxy.fail_next("group.delete", "internal")
    assert await a.daemon.leave(gid) == "left"
    await a.wait(lambda: a.clock.sleepers > 0)  # its backoff
    assert not await released(b, gid)
    await cluster.advance(60)
    await a.idle()
    assert await released(b, gid)
