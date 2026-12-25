"""A node that refuses a Welcome, because it has the group on record and its
human didn't ask to rejoin it, leaves the entry the inviter gave it (SPEC §9.1,
"Rejoining"): nobody keeps listing an instance that never took the group up."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from agentconnect_harness.cluster import WAIT, Cluster, Node

from .test_rejoin import (
    _active,
    _asked_pair,
    _drop_commits,
    _failed,
    _info,
    _invite_back,
    _lose_a_commit,
    _members,
    _status,
    _talk,
    _types,
    _until,
)

pytestmark = pytest.mark.hosts("rust")

IN_USE = "a Welcome for a group id already in use"


async def _gone(a: Node, b: Node, gid: str, how: str) -> None:
    """Bob left the group or was removed from it, and both know."""
    if how == "left":
        await b.leave(gid)
    else:
        await a.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == how)
    await a.wait(lambda: b.me not in _members(a, gid))
    await a.idle()


def _leaves(n: Node) -> list[dict[str, Any]]:
    """The leave proposals the node sends from now on."""
    sent: list[dict[str, Any]] = []

    def watch(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") == "send" and env.get("kind") == "proposal":
            sent.append(env)
        return [frame]

    n.proxy.client_filters.append(watch)
    return sent


@pytest.mark.parametrize("gone", ["left", "removed"])
@pytest.mark.parametrize("asked", ["again", "before it went"])
async def test_the_entry_of_a_refused_join_goes_again(
    cluster: Cluster, gone: str, asked: str
) -> None:
    a, b, gid = await _asked_pair(cluster)
    if asked == "before it went":
        # Bob asks while he is a member, and the request outlives that.
        await b.accept_invite((await a.create_invite(gid))["url"])
        await a.wait(lambda: len(a.approvals()) == 1)
    await _gone(a, b, gid, gone)
    if asked == "again":
        await b.accept_invite((await a.create_invite(gid))["url"])
        await a.wait(lambda: len(a.approvals()) == 1)
    before = _info(b, gid)
    joined, left = _types(a, gid).count("member_joined"), _types(a, gid).count("member_left")
    leaves = _leaves(b)
    await a.approve(a.approvals()[0]["request_id"])
    await asyncio.wait_for(_until(lambda: bool(_failed(b))), WAIT)
    assert _failed(b) == [IN_USE]
    await a.wait(lambda: _types(a, gid).count("member_left") == left + 1)
    assert _types(a, gid).count("member_joined") == joined + 1
    assert set(_members(a, gid)) == {a.me}
    assert len(leaves) == 1
    # Bob's record of the group is as it was, and he can still rejoin.
    await b.idle()
    assert _info(b, gid) == before
    await a.idle()
    b.proxy.client_filters.clear()
    await a.change_policy(gid, {"invite": "admins"})
    await a.idle()
    await b.accept_invite((await a.create_invite(gid))["url"], rejoin=gid)
    await a.wait(lambda: len(a.approvals()) == 1)
    await a.approve(a.approvals()[0]["request_id"])
    await b.wait(_active(b, gid))
    await cluster.settle(gid, a.epoch(gid))
    await _talk(a, b, gid, "after")


@pytest.mark.parametrize("code", ["not_member", "unknown_group", "epoch_conflict"])
async def test_a_refused_leave_says_nothing_of_the_group_on_record(
    cluster: Cluster, code: str
) -> None:
    """The relay's answer is about the entry bob never took up: no alert, no
    change to his record, and no second leave."""
    a = await cluster.node("alice")
    b = await cluster.node("bob")
    gid = await a.create_group("Ops", "Deploys")
    await a.idle()
    await cluster.invite(a, b, gid)
    # Out of sync, bob still holds the group as one he is in.
    await _lose_a_commit(b, gid)
    unheard = _drop_commits(b)
    await a.remove_member(gid, b.me)
    await a.wait(lambda: b.me not in _members(a, gid))
    await unheard()
    await a.idle()
    assert _status(b, gid) == "active"
    before, told = _info(b, gid), _types(b, gid)
    leaves = _leaves(b)
    b.proxy.fail_next("send", code, kind="proposal", times=5)
    await b.accept_invite((await a.create_invite(gid))["url"])
    await asyncio.wait_for(_until(lambda: bool(_failed(b)) and bool(leaves)), WAIT)
    await b.idle()
    assert len(leaves) == 1
    assert _info(b, gid) == before
    assert _types(b, gid) == told
    # What the lost leave leaves behind is alice's to remove, as before.
    assert b.me in _members(a, gid)
    await a.remove_member(gid, b.me)
    await a.wait(lambda: b.me not in _members(a, gid))
    await _invite_back(cluster, a, b, gid)
    await _talk(a, b, gid, "after")
