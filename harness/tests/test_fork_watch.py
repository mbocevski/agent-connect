"""A commit the group never followed (SPEC 8.3): the relay answers `accepted`
and fans nothing out, so the committer moves on alone. It notices when the
others go on talking in the old epoch, whatever freshness says."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any

import pytest

from agentconnect.runtime.forkwatch import GRACE_SECS, key
from agentconnect.store import GroupRow
from agentconnect_harness.cluster import WAIT, Cluster, Node
from agentconnect_harness.proxy import Frame, RelayProxy

from .test_freshness import T, events, stale, tick, turn_on
from .test_freshness_anchored import _anchored

Proxy = Callable[[Node], RelayProxy]


def alerts(node: Node) -> list[dict[str, Any]]:
    return [
        e["data"]
        for e in events(node, "relay_misbehaviour")
        if e["data"]["reason"] == "commit_not_fanned_out"
    ]


async def forked(node: Node, gid: str, relay: RelayProxy, commit: Callable[[], object]) -> None:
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
    commit()
    await asyncio.wait_for(sent.wait(), WAIT)
    await relay.inject({"t": "accepted", "msg_id": withheld[0]})
    await node.wait(lambda: node.epoch(gid) == epoch + 1)


async def says(sender: Node, receiver: Node, gid: str, text: str) -> None:
    """``sender`` sends, and ``receiver`` has handled it, whatever its policy
    then did with it."""
    msg_id = sender.daemon.send_message(gid, {"text": text})
    mailbox = sender.daemon.mailbox
    await receiver.wait(lambda: receiver.daemon.store.inbox_state(mailbox, msg_id) is not None)


async def test_the_others_still_talking_in_the_old_epoch_raise_one_alert(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """Freshness off. A message past the grace isn't enough alone; a second
    one of the same member, as long after the first, is. Once for the
    epoch."""
    (a, b, c), gid = await cluster.group(3)
    await forked(a, gid, malicious_relay(a), lambda: a.daemon.update(gid))
    epoch = a.epoch(gid)
    await says(b, a, gid, "in flight")  # within the grace: counts for nothing
    await cluster.advance(GRACE_SECS)
    await says(b, a, gid, "late")
    await cluster.advance(GRACE_SECS - 1)
    await says(b, a, gid, "too soon after it")
    await says(c, a, gid, "another member's first")
    assert not alerts(a)
    await cluster.advance(1)
    await says(b, a, gid, "still the old epoch")
    assert alerts(a) == [{"reason": "commit_not_fanned_out", "epoch": epoch, "identity": b.me}]
    await cluster.advance(GRACE_SECS)
    await says(c, a, gid, "and on")
    assert len(alerts(a)) == 1
    assert not alerts(b)
    assert not alerts(c)


async def test_a_commit_that_reaches_everyone_raises_nothing(cluster: Cluster) -> None:
    (a, b), gid = await cluster.group(2)
    epoch = a.epoch(gid)
    a.daemon.update(gid)
    await cluster.settle(gid, epoch + 1)
    for n, text in enumerate(("one", "two", "three")):
        await cluster.advance(2 * GRACE_SECS)
        await says(b, a, gid, text)
        assert a.epoch(gid) == epoch + 1, n
    assert not alerts(a)
    assert a.daemon.store.kv_get(key(gid)) is None  # followed: nothing watched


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
            (env.get("kind") == "commit" and env.get("sender") == a.daemon.mailbox)
            or env.get("sender") == b.daemon.mailbox
        )
    )
    epoch = a.epoch(gid)
    a.daemon.update(gid)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    await says(b, a, gid, "bob followed")
    assert list(json.loads(a.daemon.store.kv_get(key(gid)) or "{}")["survivors"]) == [
        c.daemon.mailbox
    ]
    for text in ("carol, old epoch", "carol, still"):
        await cluster.advance(GRACE_SECS)
        await says(c, a, gid, text)
    assert alerts(a) == [{"reason": "commit_not_fanned_out", "epoch": epoch + 1, "identity": c.me}]


async def test_late_messages_close_together_raise_nothing(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """What a member that did follow can still deliver late: one message
    sealed before, or a few at once."""
    (a, b), gid = await cluster.group(2)
    await forked(a, gid, malicious_relay(a), lambda: a.daemon.update(gid))
    await cluster.advance(10 * GRACE_SECS)
    for text in ("one", "two", "three"):
        await says(b, a, gid, text)
    assert not alerts(a)


async def test_with_interval_freshness_the_old_beacons_raise_it(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nobody says anything: the others' beacons, still in the old epoch, are
    what the forked member hears."""
    nodes, gid = await cluster.group(3)
    a, *others = nodes
    await turn_on(cluster, a, gid, nodes)
    await tick(cluster, nodes, gid, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, gid))
    await forked(a, gid, a.proxy, lambda: a.daemon.update(gid))
    handled: list[int] = []  # the epoch of everything a hears from here on
    heard = a.daemon.forks.heard

    async def hearing(group: GroupRow, mailbox: str, epoch: int, *, replayed: bool = False) -> None:
        await heard(group, mailbox, epoch, replayed=replayed)
        handled.append(epoch)

    monkeypatch.setattr(a.daemon.forks, "heard", hearing)
    # Only the others are waited for: the forked member's own beacons are
    # refused by the relay, which never moved. Each step of an interval makes a
    # beacon of theirs due, and the clock waits until a has handled one.
    for _ in range(4):
        count = len(handled)
        await cluster.advance(max(T, GRACE_SECS))
        await a.wait(lambda count=count: len(handled) > count)
    assert set(handled) == {others[0].epoch(gid)}
    assert len(alerts(a)) == 1
    assert not any(alerts(n) for n in others)


async def test_an_anchored_group_that_stays_fresh_still_hears_of_it(cluster: Cluster) -> None:
    """An update leaves the roster as it was relative to the anchor, so the
    forked member stays fresh: only this alert shows the fork."""
    nodes, fleet, gid = await _anchored(cluster)
    s, h, _d1, _d2 = nodes
    await forked(s, gid, s.proxy, lambda: s.daemon.update(gid))
    for n in range(3):
        await tick(cluster, nodes, fleet, GRACE_SECS)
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
    gid = a.daemon.create_group("Trip", "Plan")
    await a.idle()
    await b.daemon.accept_invite((await a.daemon.create_invite(gid))["url"], "bob")
    await a.wait(lambda: len(a.daemon.approvals()) == 1)
    a.daemon.approve(a.daemon.approvals()[0]["request_id"])
    await b.wait(lambda: b.daemon.store.group(gid) is not None)
    await a.wait(lambda: not a.daemon.store.outbox())
    d = await cluster.node("dave")
    await d.daemon.accept_invite((await a.daemon.create_invite(gid))["url"], "dave")
    await a.wait(lambda: len(a.daemon.approvals()) == 1)
    request = a.daemon.approvals()[0]["request_id"]
    await forked(a, gid, malicious_relay(a), lambda: a.daemon.approve(request))
    # The joiner, in the new epoch from its Welcome, is no survivor: nothing it
    # sends there could show the others followed. (This relay never took the
    # Add, so it refuses the Welcome; a forking one would pass it on.)
    assert d.daemon.mailbox in a.daemon.forks.others(gid)
    watched = json.loads(a.daemon.store.kv_get(key(gid)) or "{}")["survivors"]
    assert list(watched) == [b.daemon.mailbox]
    await cluster.advance(GRACE_SECS)
    await says(b, a, gid, "old one")
    await cluster.advance(GRACE_SECS)
    await says(b, a, gid, "old two")
    assert [e["identity"] for e in alerts(a)] == [b.me]


async def test_nobody_left_to_follow_raises_nothing(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """The commit removed the only other member: whatever it still says in
    the old epoch is what a removed member says until it learns of it."""
    (a, b), gid = await cluster.group(2)
    await forked(a, gid, malicious_relay(a), lambda: a.daemon.groups.remove_member(gid, b.me))
    assert a.daemon.store.kv_get(key(gid)) is None
    await cluster.advance(GRACE_SECS)
    b.daemon.send_message(gid, {"text": "one"})
    await b.wait(lambda: not b.daemon.store.outbox())
    await a.idle()
    assert not alerts(a)


async def test_the_watch_survives_a_restart_and_what_waited_doesnt_count(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """Whatever waited at the relay while the daemon was down arrives at
    once, late by its clock: none of it counts."""
    (a, b), gid = await cluster.group(2)
    await forked(a, gid, malicious_relay(a), lambda: a.daemon.update(gid))
    await a.daemon.stop()
    for text in ("one", "two"):
        await cluster.advance(2 * GRACE_SECS)
        b.daemon.send_message(gid, {"text": text})
        await b.wait(lambda: not b.daemon.store.outbox())
    await a.start()
    await a.adapter.wait_for(lambda: "two" in a.adapter.texts(gid))
    await a.connected()
    await a.idle()
    assert not alerts(a)
    for text in ("three", "four"):
        await cluster.advance(GRACE_SECS)
        await says(b, a, gid, text)
    assert len(alerts(a)) == 1
