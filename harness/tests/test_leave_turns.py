"""Who commits a pending leave, and when (SPEC §9.2): the members step in one
after the other, counted from when each first saw the leave, however often the
epoch changes meanwhile."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect.runtime.groups import LEAVE_COMMIT_GRACE_SECS
from agentconnect_harness.cluster import Cluster, Node

pytestmark = pytest.mark.rust_wired

Cut = Callable[[Node], Awaitable[None]]

#: Less than a turn: with a commit this often, no epoch lasts a whole one.
BETWEEN_COMMITS = LEAVE_COMMIT_GRACE_SECS - 15


def _info(node: Node, gid: str) -> dict[str, Any]:
    return node.group_info(gid) or {"status": None, "members": [], "pending_leaves": []}


def _listed(node: Node, gid: str) -> set[str]:
    return {m["identity"] for m in _info(node, gid)["members"]}


def _leaving(node: Node, gid: str) -> set[str]:
    return {m["identity"] for m in _info(node, gid)["pending_leaves"]}


def _told_leaving(node: Node, who: str) -> int:
    """How often the node has said that ``who`` is leaving. It says so with
    the transaction that starts its wait for that leave, so a clock moved
    after this can't move the start of the wait: the pending leave shows
    earlier, from the core, before the node has seen it."""
    return sum(e.data["identity"] == who for e in node.adapter.of_type("member_leaving"))


async def test_commits_without_the_leave_dont_restart_the_wait(cluster: Cluster) -> None:
    """The lowest leaf never commits d's leave and commits something else
    before each turn is over. The next member still commits the leave in its
    turn, and the one after it doesn't have to."""
    (a, b, c, d), gid = await cluster.group(4, first_host=cluster.python_host)
    a.proxy.drop_deliveries(lambda env: env.get("kind") == "proposal")

    async def a_commits_something_else() -> None:
        epoch = a.epoch(gid)
        a.daemon.update(gid)
        for n in (a, b, c, d):
            await n.wait(lambda n=n: n.epoch(gid) == epoch + 1)

    await d.leave(gid)
    for n in (b, c):
        await n.wait(lambda n=n: _leaving(n, gid) == {d.me})
        await n.wait(lambda n=n: _told_leaving(n, d.me) == 1)
    await cluster.advance(BETWEEN_COMMITS)
    await a_commits_something_else()
    # The epoch ended d's proposal, and d proposed again.
    for n in (b, c):
        await n.wait(lambda n=n: _leaving(n, gid) == {d.me})
        assert d.me in _listed(n, gid)
    # b's turn has come since it first saw the leave; c's hasn't.
    await cluster.advance(BETWEEN_COMMITS)
    for n in (b, c):  # a refuses a commit of a proposal it never saw
        await n.wait(lambda n=n: d.me not in _listed(n, gid))
        await n.wait(lambda n=n: bool(n.adapter.of_type("member_left")))
        assert [e.data for e in n.adapter.of_type("member_left")] == [
            {"identity": d.me, "by": b.me}
        ]


async def test_a_new_leave_of_a_member_that_came_back_waits_its_turns(cluster: Cluster) -> None:
    """What was seen of a leave goes with the leaf: once c has left and
    joined again, its next leave waits from its own first sight."""
    (a, b), gid = await cluster.group(2, first_host=cluster.python_host)
    c = await cluster.node(host=cluster.python_host)  # it rejoins by the group's id
    await cluster.invite(a, c, gid)
    await c.leave(gid)
    for n in (a, b):
        await n.wait(lambda n=n: c.me not in _listed(n, gid))
    await c.wait(lambda: _info(c, gid)["status"] == "left")
    invite = await a.create_invite(gid)
    await c.daemon.accept_invite(invite["url"], rejoin=gid)
    for n in (a, b):
        await n.wait(lambda n=n: c.me in _listed(n, gid))
    # They list it from the commit that adds it; c joins by the Welcome, later.
    await c.wait(lambda: _info(c, gid)["status"] == "active")
    await cluster.settle(gid, a.epoch(gid))
    a.proxy.drop_deliveries(lambda env: env.get("kind") == "proposal")
    await cluster.advance(10 * LEAVE_COMMIT_GRACE_SECS)
    told = _told_leaving(b, c.me)
    await c.leave(gid)
    await b.wait(lambda: _leaving(b, gid) == {c.me})
    await b.wait(lambda: _told_leaving(b, c.me) == told + 1)
    await cluster.advance(LEAVE_COMMIT_GRACE_SECS - 1)
    await b.idle()
    assert c.me in _listed(b, gid)
    await cluster.advance(1)
    await b.wait(lambda: c.me not in _listed(b, gid))


async def test_a_restarted_member_goes_on_with_its_leave(
    cluster: Cluster, partition: Cut, heal: Cut
) -> None:
    """c leaves while a, whose turn is the first, is cut off, and b never gets
    the proposal. c goes on with its leave after a restart: once b's commit
    of something else has ended the proposal, c proposes again, and b commits
    its removal in its turn."""
    (a, b, c), gid = await cluster.group(3)
    await a.transfer_ownership(gid, b.me)  # b may commit while a is away
    for n in (a, b, c):
        await n.wait(lambda n=n: _info(n, gid)["policy"]["owner"] == b.me)
    await cluster.settle(gid, a.epoch(gid))
    lost: list[str] = []
    losing = True

    def lose(env: dict[str, Any]) -> bool:
        if losing and env.get("kind") == "proposal":
            lost.append(env["msg_id"])
            return True
        return False

    b.proxy.drop_deliveries(lose)
    await partition(a)
    await c.leave(gid)
    await b.wait(lambda: len(lost) == 1)
    await c.idle()
    await c.restart()
    await c.connected()
    losing = False
    epoch = b.epoch(gid)
    assert await b.change_policy(gid, {"max_agent_turns": 7}) == "committing"
    await b.wait(lambda: _leaving(b, gid) == {c.me})
    await b.wait(lambda: _told_leaving(b, c.me) == 1)
    assert b.epoch(gid) == epoch + 1
    assert _info(c, gid)["status"] == "active", "nobody has removed it yet"
    await cluster.advance(LEAVE_COMMIT_GRACE_SECS)
    await c.wait(lambda: _info(c, gid)["status"] == "left")
    await heal(a)
    for n in (a, b):
        await n.wait(lambda n=n: c.me not in _listed(n, gid))
        await n.wait(lambda n=n: bool(n.adapter.of_type("member_left")))
        assert [e.data for e in n.adapter.of_type("member_left")] == [
            {"identity": c.me, "by": b.me}
        ]
    # It has left, and stays so in its next run.
    await c.restart()
    assert _info(c, gid)["status"] == "left"
