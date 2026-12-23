"""A commit the group never followed (SPEC 8.3): the relay answers `accepted`
and fans nothing out, so the committer moves on alone. It notices when the
others go on talking in the old epoch, whatever freshness says."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect.runtime.forkwatch import key
from agentconnect_harness.cluster import WAIT, Cluster, Node, advance_until
from agentconnect_harness.limits import FORK_GRACE_SECS
from agentconnect_harness.proxy import Frame, RelayProxy
from agentconnect_harness.rust_node import RustNode

from .test_freshness import STEP, T, stale, tick, turn_on
from .test_freshness_anchored import _anchored

Proxy = Callable[[Node], RelayProxy]

pytestmark = pytest.mark.rust_wired


def alerts(node: Node) -> list[dict[str, Any]]:
    return [
        e.data
        for e in node.adapter.of_type("relay_misbehaviour")
        if e.data["reason"] == "commit_not_fanned_out"
    ]


def watched(node: Node, gid: str) -> list[str] | None:
    """The mailboxes ``node`` waits for in the group, ``None`` with no watch
    (a Python node's; a Rust node's isn't readable from outside)."""
    kept = node.daemon.store.kv_get(key(gid))
    return None if kept is None else list(json.loads(kept)["survivors"])


async def committed(node: Node, gid: str) -> None:
    """The human of ``node``, the owner, queues a commit that leaves the
    members as they are."""
    info = node.group_info(gid)
    assert info is not None
    pinned = info["policy"]["floor_pinned"]
    assert await node.change_policy(gid, {"floor_pinned": not pinned}) == "committing"


async def forked(node: Node, gid: str, relay: RelayProxy, commit: Awaitable[object]) -> None:
    """``commit`` on ``node``, never reaching the relay, then answered
    `accepted`: ``node`` merges it alone."""
    withheld: list[str] = []
    sent = asyncio.Event()

    def client(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if not withheld and frame.get("t") == "send" and env.get("kind") == "commit":
            withheld.append(env["msg_id"])
            sent.set()
            return []
        return [frame]

    relay.client_filters.append(client)
    epoch = node.epoch(gid)
    await commit
    await asyncio.wait_for(sent.wait(), WAIT)
    await relay.inject({"t": "accepted", "msg_id": withheld[0]})
    await node.wait(lambda: node.epoch(gid) == epoch + 1)


async def says(sender: Node, receiver: Node, gid: str, text: str) -> None:
    """``sender`` sends, and ``receiver`` has handled it, whatever its policy
    then did with it."""
    msg_id = await sender.send(gid, {"text": text})
    mailbox = sender.mailbox
    await receiver.wait(lambda: receiver.inbox_state(mailbox, msg_id) is not None)


async def test_the_others_still_talking_in_the_old_epoch_raise_one_alert(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """Freshness off. A message past the grace isn't enough alone; a second
    one of the same member, as long after the first, is. Once for the
    epoch."""
    (a, b, c), gid = await cluster.group(3)
    await forked(a, gid, malicious_relay(a), committed(a, gid))
    epoch = a.epoch(gid)
    await says(b, a, gid, "in flight")  # within the grace: counts for nothing
    await cluster.advance(FORK_GRACE_SECS)
    await says(b, a, gid, "late")
    await cluster.advance(FORK_GRACE_SECS - 1)
    await says(b, a, gid, "too soon after it")
    await says(c, a, gid, "another member's first")
    assert not alerts(a)
    await cluster.advance(1)
    await says(b, a, gid, "still the old epoch")
    assert alerts(a) == [{"reason": "commit_not_fanned_out", "epoch": epoch, "identity": b.me}]
    await cluster.advance(FORK_GRACE_SECS)
    await says(c, a, gid, "and on")
    assert len(alerts(a)) == 1
    assert not alerts(b)
    assert not alerts(c)


async def test_a_commit_that_reaches_everyone_raises_nothing(cluster: Cluster) -> None:
    (a, b), gid = await cluster.group(2)
    epoch = a.epoch(gid)
    await committed(a, gid)
    await cluster.settle(gid, epoch + 1)
    for n, text in enumerate(("one", "two", "three")):
        await cluster.advance(2 * FORK_GRACE_SECS)
        await says(b, a, gid, text)
        assert a.epoch(gid) == epoch + 1, n
    assert not alerts(a)
    if not isinstance(a, RustNode):
        assert watched(a, gid) is None  # followed


async def test_a_member_kept_back_is_noticed_though_another_followed(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """The relay passes the commit to bob and withholds it from carol: bob
    following ends only bob's watch. It keeps carol in the dark about the new
    epoch altogether (bob's messages too): one from it would tell her she
    missed a commit (SPEC 7.1, ``epoch_ahead``), and she would stop."""
    (a, b, c), gid = await cluster.group(3)
    malicious_relay(c).drop_deliveries(
        lambda env: (
            (env.get("kind") == "commit" and env.get("sender") == a.mailbox)
            or env.get("sender") == b.mailbox
        )
    )
    epoch = a.epoch(gid)
    await committed(a, gid)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    await says(b, a, gid, "bob followed")
    if not isinstance(a, RustNode):
        assert watched(a, gid) == [c.mailbox]
    for text in ("carol, old epoch", "carol, still"):
        await cluster.advance(FORK_GRACE_SECS)
        await says(c, a, gid, text)
    assert alerts(a) == [{"reason": "commit_not_fanned_out", "epoch": epoch + 1, "identity": c.me}]


async def test_late_messages_close_together_raise_nothing(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """What a member that did follow can still deliver late: one message
    sealed before, or a few at once."""
    (a, b), gid = await cluster.group(2)
    await forked(a, gid, malicious_relay(a), committed(a, gid))
    await cluster.advance(10 * FORK_GRACE_SECS)
    for text in ("one", "two", "three"):
        await says(b, a, gid, text)
    assert not alerts(a)


async def test_with_interval_freshness_the_old_beacons_raise_it(cluster: Cluster) -> None:
    """Nobody says anything: the others' beacons, still in the old epoch, are
    what the forked member hears."""
    nodes, gid = await cluster.group(3)
    a, *others = nodes
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    await forked(a, gid, a.proxy, committed(a, gid))
    before = len(a.proxy.delivered)

    def handled() -> list[int]:
        """The epoch of every message a has handled since."""
        envs = [f["env"] for f in a.proxy.delivered[before:]]
        return [
            env["epoch"]
            for env in envs
            if env.get("kind") == "application"
            and a.inbox_state(env["sender"], env["msg_id"]) is not None
        ]

    # Only the others are waited for: the forked member's own beacons are
    # refused by the relay, which never moved. Each step of an interval makes a
    # beacon of theirs due, and the clock waits until a has handled one.
    for _ in range(4):
        count = len(handled())
        await cluster.advance(max(T, FORK_GRACE_SECS))
        # A timer that hadn't looked yet when the clock moved plans from the
        # new time, so its beacon can need a little more.
        await advance_until(cluster.advance, STEP, lambda count=count: len(handled()) > count)
    assert set(handled()) == {others[0].epoch(gid)}
    assert len(alerts(a)) == 1
    assert not any(alerts(n) for n in others)


async def test_an_anchored_group_that_stays_fresh_still_hears_of_it(cluster: Cluster) -> None:
    """An update leaves the roster as it was relative to the anchor, so the
    forked member stays fresh: only this alert shows the fork."""
    nodes, fleet, gid = await _anchored(cluster)
    s, h, _d1, _d2 = nodes
    await forked(s, gid, s.proxy, committed(s, gid))
    for n in range(3):
        await tick(cluster, nodes, fleet, FORK_GRACE_SECS)
        await says(h, s, gid, f"old {n}")
    assert not stale(s, gid)
    assert len(alerts(s)) == 1


async def test_a_member_the_commit_added_is_not_among_those_awaited(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """A forged `accepted` on an Add: the joiner would be welcomed into the
    new epoch, while the members before it never moved."""
    a = await cluster.node("alice", auto_approve=False)
    b = await cluster.node("bob")
    gid = await a.create_group("Trip", "Plan")
    await a.idle()
    await b.accept_invite((await a.create_invite(gid))["url"], "bob")
    await a.wait(lambda: len(a.approvals()) == 1)
    await a.approve(a.approvals()[0]["request_id"])
    await b.wait(lambda: b.has_group(gid))
    await a.idle()
    d = await cluster.node("dave")
    await d.accept_invite((await a.create_invite(gid))["url"], "dave")
    await a.wait(lambda: len(a.approvals()) == 1)
    request = a.approvals()[0]["request_id"]
    await forked(a, gid, malicious_relay(a), a.approve(request))
    # The joiner, in the new epoch from its Welcome, is no survivor: nothing it
    # sends there could show the others followed. (This relay never took the
    # Add, so it refuses the Welcome; a forking one would pass it on.)
    if not isinstance(a, RustNode):
        assert d.mailbox in a.daemon.forks.others(gid)
        assert watched(a, gid) == [b.mailbox]
    await cluster.advance(FORK_GRACE_SECS)
    await says(b, a, gid, "old one")
    await cluster.advance(FORK_GRACE_SECS)
    await says(b, a, gid, "old two")
    assert [e["identity"] for e in alerts(a)] == [b.me]


async def test_nobody_left_to_follow_raises_nothing(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """The commit removed the only other member: whatever it still says in
    the old epoch is what a removed member says until it learns of it."""
    (a, b), gid = await cluster.group(2)
    await forked(a, gid, malicious_relay(a), a.remove_member(gid, b.me))
    if not isinstance(a, RustNode):
        assert watched(a, gid) is None
    await cluster.advance(FORK_GRACE_SECS)
    await b.send(gid, {"text": "one"})
    await b.idle()
    await a.idle()
    assert not alerts(a)


async def test_the_watch_survives_a_restart_and_what_waited_doesnt_count(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """Whatever waited at the relay while the daemon was down arrives at
    once, late by its clock: none of it counts."""
    (a, b), gid = await cluster.group(2)
    await forked(a, gid, malicious_relay(a), committed(a, gid))
    await a.stop()
    for text in ("one", "two"):
        await cluster.advance(2 * FORK_GRACE_SECS)
        await b.send(gid, {"text": text})
        await b.idle()
    await a.start()
    await a.adapter.wait_for(lambda: "two" in a.adapter.texts(gid))
    await a.connected()
    await a.idle()
    assert not alerts(a)
    for text in ("three", "four"):
        await cluster.advance(FORK_GRACE_SECS)
        await says(b, a, gid, text)
    assert len(alerts(a)) == 1
