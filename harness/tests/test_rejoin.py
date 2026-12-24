"""An instance invited back into a group it was removed from, or that it fell
out of sync with, becomes a working member again (SPEC §8: an out-of-sync
member rejoins with a new invite; §9.1: an instance whose leaf was removed
may be added again). Nothing of the old membership carries over, and an
old Welcome can't bring it back."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import WAIT, Cluster, Node, verify
from agentconnect_harness.rust_node import ApiCallError
from agentconnect_harness.stored import stored
from agentconnect_harness.wire import new_msg_id


def _status(n: Node, gid: str) -> str | None:
    g = n.group_info(gid)
    return None if g is None else str(g["status"])


def _active(n: Node, gid: str) -> Callable[[], bool]:
    def check() -> bool:
        g = n.group_info(gid)
        return g is not None and bool(g["status"] == "active" and not g["out_of_sync"])

    return check


def _info(n: Node, gid: str) -> dict[str, Any]:
    g = n.group_info(gid)
    assert g is not None
    return g


def _members(n: Node, gid: str) -> dict[str, str]:
    return {m["identity"]: m["role"] for m in _info(n, gid)["members"]}


def _types(n: Node, gid: str) -> list[str]:
    return [e["type"] for e in n.event_rows(gid)]


async def _lose_a_commit(n: Node, gid: str) -> None:
    """The relay tells the node that it dropped a commit meant for it, which
    leaves the group out of sync."""
    lost = {"t": "queue_overflow", "group_id": gid, "msg_id": new_msg_id()}
    await n.proxy.inject({**lost, "epoch": n.epoch(gid), "lost": "handshake"})
    await n.wait(lambda: bool(_info(n, gid)["out_of_sync"]))


def _drop_commits(n: Node) -> Callable[[], None]:
    """The relay holds back every commit meant for the node, until the
    answer is called."""

    def drop(frame: dict[str, Any]) -> list[dict[str, Any]]:
        commit = frame.get("t") == "deliver" and (frame.get("env") or {}).get("kind") == "commit"
        return [] if commit else [frame]

    n.proxy.server_filters.append(drop)
    return lambda: n.proxy.server_filters.remove(drop)


async def _pair(cluster: Cluster) -> tuple[Node, Node, str]:
    a = await cluster.node("alice")
    b = await cluster.node("bob")
    gid = await a.create_group("Ops", "Deploys")
    await a.idle()
    await cluster.invite(a, b, gid)
    return a, b, gid


async def _invite_back(cluster: Cluster, a: Node, b: Node, gid: str) -> None:
    """Alice invites bob's same instance again; it rejoins the group."""
    url = (await a.create_invite(gid))["url"]
    await b.accept_invite(url, rejoin=gid)
    await b.wait(_active(b, gid))
    await cluster.settle(gid, a.epoch(gid))


async def _talk(a: Node, b: Node, gid: str, tag: str) -> None:
    """A message each way reaches the other's agent."""
    await a.send(gid, {"text": f"from alice {tag}"})
    await b.send(gid, {"text": f"from bob {tag}"})
    await b.wait(lambda: f"from alice {tag}" in b.adapter.texts(gid))
    await a.wait(lambda: f"from bob {tag}" in a.adapter.texts(gid))


async def test_a_removed_instance_invited_back_is_a_member_again(cluster: Cluster) -> None:
    a, b, gid = await _pair(cluster)
    await _talk(a, b, gid, "before")
    await a.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == "removed")
    await _invite_back(cluster, a, b, gid)
    seen = [t for t in _types(b, gid) if t in ("joined", "removed")]
    assert seen == ["joined", "removed", "joined"]
    # The same instance, back under the policy as it is now.
    assert _members(b, gid) == _members(a, gid)
    assert _info(b, gid)["leaving"] is None
    await _talk(a, b, gid, "after")


@pytest.mark.parametrize("state", ["removed", "out_of_sync"])
async def test_a_rejoin_resets_verification_and_tells_the_human_what_changed(
    cluster: Cluster, state: str
) -> None:
    """Bob's human verified alice before. A member of the group could give
    another group its id, creator and members, so after a rejoin alice is
    unverified again, the human hears what changed, and the agent hears it
    rejoined (SPEC §9.1, "Rejoining")."""
    a, b, gid = await _pair(cluster)
    await verify(b, a, gid)
    assert _verified(b, gid, a.me)
    if state == "removed":
        await a.remove_member(gid, b.me)
        await b.wait(lambda: _status(b, gid) == "removed")
    else:
        # Bob never hears of his removal, so his daemon still holds the old
        # membership, alice verified, when he rejoins.
        restore = _drop_commits(b)
        await _lose_a_commit(b, gid)
        await a.remove_member(gid, b.me)
        await a.wait(lambda: b.me not in _members(a, gid))
        await b.idle()
        restore()
        assert _status(b, gid) == "active"
        assert _verified(b, gid, a.me)
    await _invite_back(cluster, a, b, gid)
    assert not _verified(b, gid, a.me)
    events = b.event_rows(gid)
    told = [e for e in events if e["type"] == "group_rejoined"]
    assert len(told) == 1
    assert told[0]["data"] == {
        "inviter": a.me,
        "inviter_name": "alice",
        "owner_before": a.me,
        "owner_after": a.me,
        "members_added": [],
        "members_gone": [],
        "verification": "reset",
    }
    types = [e["type"] for e in events]
    last = len(types) - 1 - types[::-1].index("joined")
    assert types[last : last + 3] == ["joined", "group_rejoined", "rejoined"]
    # The human's event is for the human: the agent's token doesn't see it.
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("rejoined")))
    assert not b.adapter.of_type("group_rejoined")
    await _talk(a, b, gid, "after")


async def test_the_human_hears_who_invited_by_identity_not_by_a_claimed_name(
    cluster: Cluster,
) -> None:
    """Carol, a member, invites bob back under the name "alice". The human's
    ``group_rejoined`` names carol by the identity that sent the Welcome;
    the name is only what she claimed."""
    a, b, gid = await _pair(cluster)
    c = await cluster.node("carol")
    await cluster.invite(a, c, gid)
    await a.change_policy(gid, {"invite": "members"})
    await cluster.settle(gid, a.epoch(gid) + 1)
    await a.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == "removed")
    await a.wait(lambda: b.me not in _members(a, gid))
    url = (await c.create_invite(gid, inviter_name="alice"))["url"]
    await b.accept_invite(url, rejoin=gid)
    await b.wait(_active(b, gid))
    told = b.human_events(gid, "group_rejoined")
    assert len(told) == 1
    assert (told[0]["inviter"], told[0]["inviter_name"]) == (c.me, "alice")


async def test_the_agent_token_cant_rejoin(cluster: Cluster) -> None:
    """A rejoin replaces what bob's node holds of a group: through the
    local API, the agent token is refused and nothing is joined."""
    a = await cluster.node("alice")
    b = await cluster.node("bob")
    gid = await a.create_group("Ops", "Deploys")
    await a.idle()
    await cluster.invite(a, b, gid)
    await a.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == "removed")
    url = (await a.create_invite(gid))["url"]
    with pytest.raises(ApiCallError) as refused:
        await b.api("POST", "/v0/invites/accept", {"url": url, "rejoin": gid}, scope="agent")
    assert (refused.value.status, refused.value.code) == (403, "human_only")
    assert _status(b, gid) == "removed"
    joins = (await stored(b, "joins"))["joins"]
    assert [j for j in joins if j["status"] == "pending"] == []


def _verified(n: Node, gid: str, identity: str) -> bool:
    return any(m["identity"] == identity and m["verified"] for m in _info(n, gid)["members"])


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
    await a.remove_member(gid, b.me)
    await a.wait(lambda: b.me not in _members(a, gid))
    await asyncio.wait_for(_until(lambda: bool(dropped)), WAIT)
    await _lose_a_commit(b, gid)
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
    gid = await a.create_group("Ops", "Deploys")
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

    acked: list[str] = []

    def keep_acks(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "ack":
            acked.append(str(frame["msg_id"]))
        return [frame]

    async def replay(frame: dict[str, Any]) -> None:
        """Hand bob the frame, and wait until he has dealt with it."""
        before = len(acked)
        await b.proxy.inject(frame)
        await b.wait(lambda: str(frame["env"]["msg_id"]) in acked[before:])

    b.proxy.server_filters.append(keep_welcomes)
    b.proxy.client_filters.append(keep_acks)
    await cluster.invite(a, b, gid)
    old = welcomes[0]
    await a.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == "removed")
    joined = _types(b, gid).count("joined")
    await replay(old)
    assert _status(b, gid) == "removed"
    # A new invite, its Welcome held back: the old one arrives first.
    hold = True
    url = (await a.create_invite(gid))["url"]
    await b.accept_invite(url, rejoin=gid)
    await asyncio.wait_for(_until(lambda: len(welcomes) == 2), WAIT)
    await replay(old)
    assert _status(b, gid) == "removed"
    assert _types(b, gid).count("joined") == joined
    await b.proxy.inject(welcomes[1])
    await b.wait(_active(b, gid))
    await cluster.settle(gid, a.epoch(gid))
    await _talk(a, b, gid, "after")


async def _until(predicate: Callable[[], bool]) -> None:
    while not predicate():  # noqa: ASYNC110 - a proxy's record has no pulse
        await asyncio.sleep(0.001)


def _failed(n: Node) -> list[str]:
    return [str(e.data.get("reason")) for e in n.adapter.unique_events() if e.type == "join_failed"]


async def test_an_invite_to_a_group_bob_was_in_is_refused_unless_he_rejoins_it(
    cluster: Cluster,
) -> None:
    """A plain invite whose Welcome is for a group bob already has a record
    of (here the real group: he didn't ask to rejoin it) creates nothing:
    it fails, and his record of the group is as it was. Rejoining works."""
    a, b, gid = await _pair(cluster)
    await a.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == "removed")
    events = len(_types(b, gid))
    url = (await a.create_invite(gid))["url"]
    await b.accept_invite(url)
    await asyncio.wait_for(_until(lambda: bool(_failed(b))), WAIT)
    assert _failed(b) == ["a Welcome for a group id already in use"]
    assert _status(b, gid) == "removed"
    assert _members(b, gid) == {}
    assert "joined" not in _types(b, gid)[events:]
    # Alice's Add went through on her side: bob's leaf is in her tree but
    # he never took it up. As for any unresponsive instance (SPEC §8), she
    # removes it, and bob rejoins.
    await a.wait(lambda: b.me in _members(a, gid))
    await a.remove_member(gid, b.me)
    await a.wait(lambda: b.me not in _members(a, gid))
    await _invite_back(cluster, a, b, gid)
    await _talk(a, b, gid, "after")


# -- a pinned peer the human revoked from a group (ADR-007 Decision 4) -------------
