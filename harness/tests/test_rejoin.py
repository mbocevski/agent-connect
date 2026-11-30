"""An instance invited back into a group it was removed from, or that it fell
out of sync with, becomes a working member again (SPEC §8: an out-of-sync
member rejoins with a new invite; §9.1: an instance whose leaf was removed
may be added again). Nothing of the old membership carries over, and an
old Welcome can't bring it back."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from agentconnect.backoff import Backoff
from agentconnect.runtime.engine import Postponed
from agentconnect_harness.cluster import WAIT, Cluster, Node


def _status(n: Node, gid: str) -> str | None:
    g = n.daemon.store.group(gid)
    return None if g is None else g.status


def _active(n: Node, gid: str) -> Callable[[], bool]:
    def check() -> bool:
        g = n.daemon.store.group(gid)
        return g is not None and g.status == "active" and not g.out_of_sync

    return check


def _members(n: Node, gid: str) -> dict[str, str]:
    return {m.identity: m.role for m in n.daemon.store.members(gid)}


def _types(n: Node, gid: str) -> list[str]:
    return [e["type"] for e in n.daemon.store.events(limit=1000) if e["group_id"] == gid]


async def _pair(cluster: Cluster) -> tuple[Node, Node, str]:
    a = await cluster.node("alice")
    b = await cluster.node("bob")
    gid = a.daemon.create_group("Ops", "Deploys")
    await a.idle()
    await cluster.invite(a, b, gid)
    return a, b, gid


async def _invite_back(cluster: Cluster, a: Node, b: Node, gid: str) -> None:
    """Alice invites bob's same instance again; it joins."""
    url = (await a.daemon.create_invite(gid))["url"]
    await b.daemon.accept_invite(url)
    await b.wait(_active(b, gid))
    await cluster.settle(gid, a.epoch(gid))


async def _talk(a: Node, b: Node, gid: str, tag: str) -> None:
    """A message each way reaches the other's agent."""
    a.daemon.send_message(gid, {"text": f"from alice {tag}"})
    b.daemon.send_message(gid, {"text": f"from bob {tag}"})
    await b.wait(lambda: f"from alice {tag}" in b.adapter.texts(gid))
    await a.wait(lambda: f"from bob {tag}" in a.adapter.texts(gid))


async def test_a_removed_instance_invited_back_is_a_member_again(cluster: Cluster) -> None:
    a, b, gid = await _pair(cluster)
    await _talk(a, b, gid, "before")
    a.daemon.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == "removed")
    await _invite_back(cluster, a, b, gid)
    seen = [t for t in _types(b, gid) if t in ("joined", "removed")]
    assert seen == ["joined", "removed", "joined"]
    # The same instance, back under the policy as it is now.
    assert _members(b, gid) == _members(a, gid)
    assert b.daemon.groups.leave_state(gid) is None
    await _talk(a, b, gid, "after")


async def test_a_send_queued_for_the_old_membership_isnt_sent_to_the_new_one(
    cluster: Cluster,
) -> None:
    """A message bob's agent queued while he was in the group, still queued
    when he rejoins: it fails (``send_failed``, ``rejoined``) instead of
    going out to the new membership. (The outbox normally fails a row for a
    group it isn't in at once; it is held back here until the rejoin.)"""
    a, b, gid = await _pair(cluster)
    a.daemon.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == "removed")
    msg_id = "old-membership-msg"
    # Queued and held back (postponed far into the clock's future) in one
    # step, so the outbox doesn't fail it before the rejoin.
    seq = b.daemon.store.enqueue(
        "app",
        gid,
        {"msg_id": msg_id, "inner": {"kind": "a2a.message", "body": {"text": "stale"}}},
        b.daemon.now(),
    )
    b.daemon._postponed[seq] = Postponed(b.daemon.now() + 10**9, Backoff(base=1.0, cap=60.0))
    await _invite_back(cluster, a, b, gid)
    failed = [
        e["data"]
        for e in b.daemon.store.events(limit=1000)
        if e["type"] == "send_failed" and e["data"].get("msg_id") == msg_id
    ]
    assert failed == [{"msg_id": msg_id, "code": "rejoined"}]
    assert all(r.seq != seq for r in b.daemon.store.outbox())
    await _talk(a, b, gid, "after")
    assert "stale" not in a.adapter.texts(gid)


async def test_an_out_of_sync_member_rejoins_with_a_new_invite(cluster: Cluster) -> None:
    """Bob never gets the commit that removed him: he holds the group at an
    old epoch, and his daemon marks it out of sync. A new invite brings him
    back, replacing the stale state."""
    a, b, gid = await _pair(cluster)
    dropped: list[dict[str, Any]] = []

    def drop_commits(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "deliver" and (frame.get("env") or {}).get("kind") == "commit":
            dropped.append(frame)
            return []
        return [frame]

    b.proxy.server_filters.append(drop_commits)
    a.daemon.remove_member(gid, b.me)
    await a.wait(lambda: b.me not in _members(a, gid))
    await asyncio.wait_for(_until(lambda: bool(dropped)), WAIT)
    await b.daemon.mark_out_of_sync(gid, "commit_dropped")
    b.proxy.server_filters.remove(drop_commits)
    await _invite_back(cluster, a, b, gid)
    assert "join_failed" not in _types(b, gid)
    assert _members(b, gid) == _members(a, gid)
    assert b.epoch(gid) == a.epoch(gid)
    await _talk(a, b, gid, "after")


async def test_an_old_welcome_replayed_after_removal_brings_nobody_back(
    cluster: Cluster,
) -> None:
    """The relay hands bob his first Welcome again after his removal, with
    no join pending and then with a new one pending: neither rejoins him.
    The Welcome of the new invite does."""
    a = await cluster.node("alice")
    b = await cluster.node("bob")
    gid = a.daemon.create_group("Ops", "Deploys")
    await a.idle()
    welcomes: list[dict[str, Any]] = []
    hold = False

    def keep_welcomes(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if (
            frame.get("t") == "deliver"
            and (frame.get("env") or {}).get("kind") == "welcome_wrapped"
        ):
            welcomes.append(frame)
            return [] if hold else [frame]
        return [frame]

    b.proxy.server_filters.append(keep_welcomes)
    await cluster.invite(a, b, gid)
    old = welcomes[0]
    a.daemon.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == "removed")
    joined = _types(b, gid).count("joined")
    await b.proxy.inject(old)
    await b.idle()
    assert _status(b, gid) == "removed"
    # A new invite, its Welcome held back: the old one arrives first.
    hold = True
    url = (await a.daemon.create_invite(gid))["url"]
    await b.daemon.accept_invite(url)
    await asyncio.wait_for(_until(lambda: len(welcomes) == 2), WAIT)
    await b.proxy.inject(old)
    await b.idle()
    assert _status(b, gid) == "removed"
    assert _types(b, gid).count("joined") == joined
    await b.proxy.inject(welcomes[1])
    await b.wait(_active(b, gid))
    await cluster.settle(gid, a.epoch(gid))
    await _talk(a, b, gid, "after")


async def _until(predicate: Callable[[], bool]) -> None:
    while not predicate():  # noqa: ASYNC110 - a proxy's record has no pulse
        await asyncio.sleep(0.001)
