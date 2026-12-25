"""An instance invited back into a group it was removed from, or that it fell
out of sync with, becomes a working member again (SPEC §8: an out-of-sync
member rejoins with a new invite; §9.1: an instance whose leaf was removed
may be added again). Nothing of the old membership carries over, and an
old Welcome can't bring it back."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import WAIT, Cluster, Held, Node, advance_until, verify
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


def _drop_commits(n: Node) -> Callable[[], Awaitable[None]]:
    """The relay loses every commit meant for the node, until the answer is
    awaited, which waits for the first of them: it could come only after that."""
    dropped: list[dict[str, Any]] = []

    def drop(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "deliver" and (frame.get("env") or {}).get("kind") == "commit":
            dropped.append(frame)
            return []
        return [frame]

    async def restore() -> None:
        await asyncio.wait_for(_until(lambda: bool(dropped)), WAIT)
        n.proxy.server_filters.remove(drop)

    n.proxy.server_filters.append(drop)
    return restore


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
        await restore()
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
        "roles": [],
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


@pytest.mark.parametrize("had", ["removed", "out_of_sync"])
async def test_what_the_group_sends_before_a_rejoins_welcome_isnt_lost(
    cluster: Cluster, had: str
) -> None:
    """The relay took the commit that adds bob again, and alice hasn't heard so
    yet: her Welcome isn't sent when carol writes, and bob gets the message
    first. It waits for the Welcome."""
    a, b, gid = await _pair(cluster)
    c = await cluster.node("carol")
    await cluster.invite(a, c, gid)
    await cluster.settle(gid, a.epoch(gid))
    if had == "removed":
        await a.remove_member(gid, b.me)
        await b.wait(lambda: _status(b, gid) == "removed")
    else:
        restore = _drop_commits(b)
        await a.remove_member(gid, b.me)
        await restore()
        await _lose_a_commit(b, gid)
    await c.wait(lambda: b.me not in _members(c, gid))
    held: list[Held] = []

    def hold_the_answer(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if not held and (frame.get("env") or {}).get("kind") == "commit":
            held.append(Held(a))
        return [frame]

    early: list[str] = []

    def note_early(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "deliver" and frame["env"]["kind"] == "application":
            early.append(frame["env"]["msg_id"])
        return [frame]

    acked: list[str] = []

    def keep_acks(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "ack":
            acked.append(str(frame["msg_id"]))
        return [frame]

    b.proxy.server_filters.append(note_early)
    b.proxy.client_filters.append(keep_acks)
    url = (await a.create_invite(gid))["url"]
    a.proxy.client_filters.append(hold_the_answer)
    await b.accept_invite(url, rejoin=gid)
    await c.wait(lambda: b.me in _members(c, gid))
    await c.send(gid, {"text": "before the Welcome"}, to=["*"])
    await asyncio.wait_for(_until(lambda: bool(early)), WAIT)
    await b.idle()
    assert not set(early) & set(acked), "acked before the Welcome"
    await held[0].release()
    await b.wait(_active(b, gid))
    await b.wait(lambda: "before the Welcome" in b.adapter.texts(gid))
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


# -- the join requests of an instance that joined, left or is still listed ----------


async def _asks_again(a: Node, b: Node, gid: str) -> tuple[str, str]:
    """Bob accepts two invites to alice's group: the requests, oldest first."""
    asked: list[str] = []
    for n in (1, 2):
        await b.accept_invite((await a.create_invite(gid))["url"])
        await a.wait(lambda n=n: len(a.approvals()) == n)
        now = [str(r["request_id"]) for r in a.approvals()]
        asked.extend(request_id for request_id in now if request_id not in asked)
    first, second = asked
    return first, second


def _hold_next_commit(n: Node) -> tuple[list[str], Callable[[], Awaitable[None]]]:
    """The relay takes the node's next commit, but the node hears of it only once
    the returned function is awaited: until then the commit is on its way. The
    list holds the commit's id as soon as it is sent."""
    sent: list[str] = []
    held: list[dict[str, Any]] = []
    released = False

    def client(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if not sent and frame.get("t") == "send" and frame["env"].get("kind") == "commit":
            sent.append(frame["env"]["msg_id"])
        return [frame]

    def server(frame: dict[str, Any]) -> list[dict[str, Any]]:
        about = frame.get("msg_id") or (frame.get("env") or {}).get("msg_id")
        if released or about not in sent:
            return [frame]
        held.append(frame)
        return []

    n.proxy.client_filters.append(client)
    n.proxy.server_filters.append(server)

    async def release() -> None:
        nonlocal released
        while held:  # in order: a frame that comes meanwhile waits its turn
            await n.proxy.inject(held.pop(0))
        released = True

    return sent, release


@pytest.mark.hosts("rust")
@pytest.mark.parametrize("gone", ["left", "removed"])
@pytest.mark.parametrize("approved", ["after", "with the first"])
async def test_a_request_from_before_a_join_doesnt_list_the_instance_again(
    cluster: Cluster, gone: str, approved: str
) -> None:
    """Bob asked twice, joined with one request, and went. The other request
    can't bring him back, since his node takes no Welcome for a group it
    knows: it ended with the join, and a new invite works at once."""
    a = await cluster.node("alice", auto_approve=False)
    b = await cluster.node("bob")
    gid = await a.create_group("Ops", "Deploys")
    await a.idle()
    first, second = await _asks_again(a, b, gid)
    if approved == "with the first":
        # Both approvals are in before the first one's Add lands.
        sent, release = _hold_next_commit(a)
        await a.approve(first)
        await a.wait(lambda: bool(sent))
        await a.approve(second)
        assert b.me not in _members(a, gid)
        await release()
    else:
        await a.approve(first)
    await b.wait(_active(b, gid))
    await a.idle()
    assert a.approvals() == []
    # Approved in time, the second request had its own Add in the queue, which the
    # core refuses once bob is in; not approved, it ended with the join.
    failed = [(e["intent"], e["code"]) for e in a.human_events(gid, "commit_failed")]
    assert failed == ([("add", "not_built")] if approved == "with the first" else [])
    if gone == "left":
        await b.leave(gid)
    else:
        await a.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == gone)
    await a.wait(lambda: b.me not in _members(a, gid))
    with pytest.raises(ApiCallError) as e:
        await a.approve(second)
    assert e.value.code == "not_found"
    await a.idle()
    assert set(_members(a, gid)) == {a.me}

    await b.accept_invite((await a.create_invite(gid))["url"], rejoin=gid)
    await a.wait(lambda: len(a.approvals()) == 1)
    await a.approve(a.approvals()[0]["request_id"])
    await b.wait(_active(b, gid))
    await cluster.settle(gid, a.epoch(gid))
    await _talk(a, b, gid, "after")


@pytest.mark.hosts("rust")
@pytest.mark.parametrize("auto_approve", [False, True])
async def test_a_request_of_an_instance_still_listed_waits_for_its_removal(
    cluster: Cluster, auto_approve: bool
) -> None:
    """Bob lost sync and asks to rejoin while alice's group still lists him:
    the approval says what to do, and the request is good once it's done."""
    a, b, gid = await _pair(cluster) if auto_approve else await _asked_pair(cluster)
    await _lose_a_commit(b, gid)
    epoch = a.epoch(gid)
    await b.accept_invite((await a.create_invite(gid))["url"], rejoin=gid)
    await a.wait(lambda: len(a.approvals()) == 1)
    (asked,) = a.approvals()
    with pytest.raises(ApiCallError) as e:
        await a.approve(asked["request_id"])
    assert e.value.code == "already_member"
    assert [r["request_id"] for r in a.approvals()] == [asked["request_id"]]
    await a.idle()
    assert a.epoch(gid) == epoch
    assert a.human_events(gid, "commit_failed") == []
    await a.remove_member(gid, b.me)
    await a.wait(lambda: b.me not in _members(a, gid))
    await a.approve(asked["request_id"])
    await b.wait(_active(b, gid))
    await cluster.settle(gid, a.epoch(gid))
    await _talk(a, b, gid, "after")


@pytest.mark.hosts("rust")
async def test_a_join_ends_the_instances_requests_to_others_and_no_one_elses(
    cluster: Cluster,
) -> None:
    """Bob asked carol too, and so did another instance of his and dave:
    once alice's Add of bob lands, only his own request at carol's ends."""
    a = await cluster.node("alice", auto_approve=False)
    c = await cluster.node("carol", auto_approve=False)
    b = await cluster.node("bob")
    b2 = await cluster.node("bob2", identity_of=b)
    d = await cluster.node("dave")
    gid = await a.create_group("Ops", "Deploys")
    await a.idle()
    assert await a.change_policy(gid, {"invite": "members"}) == "committing"
    await a.idle()
    await c.accept_invite((await a.create_invite(gid))["url"])
    await a.wait(lambda: len(a.approvals()) == 1)
    await a.approve(a.approvals()[0]["request_id"])
    await c.wait(_active(c, gid))
    await a.idle()
    for n, joiner in enumerate((b, b2, d), 1):
        await joiner.accept_invite((await c.create_invite(gid))["url"])
        await c.wait(lambda n=n: len(c.approvals()) == n)
    (bobs, *others) = (r["request_id"] for r in c.approvals())

    await b.accept_invite((await a.create_invite(gid))["url"])
    await a.wait(lambda: len(a.approvals()) == 1)
    await a.approve(a.approvals()[0]["request_id"])
    await c.wait(lambda: b.me in _members(c, gid))
    assert [r["request_id"] for r in c.approvals()] == others
    with pytest.raises(ApiCallError) as e:
        await c.approve(bobs)
    assert e.value.code == "not_found"


@pytest.mark.hosts("rust")
async def test_a_request_ends_only_once_the_other_ones_add_has_landed(cluster: Cluster) -> None:
    """While the relay refuses the first request's Add, the other request is
    still there; it ends when the Add is taken."""
    a = await cluster.node("alice", auto_approve=False)
    b = await cluster.node("bob")
    gid = await a.create_group("Ops", "Deploys")
    await a.idle()
    first, second = await _asks_again(a, b, gid)
    epoch = a.epoch(gid)
    refused: list[str] = []
    rebuilt: list[list[str]] = []  # the requests open as the next Add is sent

    def refuse(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") != "send" or frame["env"].get("kind") != "commit":
            return [frame]
        if refused:
            rebuilt.append([r["request_id"] for r in a.approvals()])
            return [frame]
        refused.append(frame["env"]["msg_id"])
        return []

    a.proxy.client_filters.append(refuse)
    await a.approve(first)
    await a.wait(lambda: len(refused) == 1)
    assert [r["request_id"] for r in a.approvals()] == [second]
    answer = {"t": "error", "code": "epoch_conflict", "msg_id": refused[0]}
    await a.proxy.inject({**answer, "detail": "forged", "current_epoch": epoch + 1})
    await advance_until(cluster.advance, 11, _active(b, gid))
    assert rebuilt == [[second]]
    await a.idle()
    assert a.approvals() == []


@pytest.mark.hosts("rust")
async def test_an_instance_whose_welcome_was_lost_gets_in_with_a_new_invite(
    cluster: Cluster,
) -> None:
    """Bob asked twice, and the Welcome for the first request never reached
    him. The other request ended all the same; removed and invited again, he
    joins."""
    a = await cluster.node("alice", auto_approve=False)
    b = await cluster.node("bob")
    gid = await a.create_group("Ops", "Deploys")
    await a.idle()
    first, _ = await _asks_again(a, b, gid)
    lost: list[str] = []

    def lose(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") != "deliver" or frame["env"].get("kind") != "welcome_wrapped":
            return [frame]
        lost.append(frame["env"]["msg_id"])
        return [] if lost[-1] == lost[0] else [frame]

    b.proxy.server_filters.append(lose)
    await a.approve(first)
    await b.wait(lambda: bool(lost))
    await a.idle()
    assert b.me in _members(a, gid)
    assert a.approvals() == []
    assert not b.has_group(gid)

    url = (await a.create_invite(gid))["url"]
    with pytest.raises(ApiCallError) as e:
        await b.accept_invite(url, rejoin=gid)
    assert e.value.code == "not_rejoinable"  # he never had it: a plain accept
    await b.accept_invite(url)
    await a.wait(lambda: len(a.approvals()) == 1)
    (asked,) = a.approvals()
    with pytest.raises(ApiCallError) as e:
        await a.approve(asked["request_id"])
    assert e.value.code == "already_member"
    await a.remove_member(gid, b.me)
    await a.wait(lambda: b.me not in _members(a, gid))
    await a.approve(asked["request_id"])
    await b.wait(_active(b, gid))
    await cluster.settle(gid, a.epoch(gid))
    await _talk(a, b, gid, "after")


@pytest.mark.hosts("rust")
@pytest.mark.parametrize("offline", ["inviter", "owner"])
async def test_a_rejoin_asked_for_before_the_leave_is_committed_isnt_lost(
    cluster: Cluster, offline: str
) -> None:
    """Bob leaves at once over a mismatch, and asks to rejoin. The request
    reaches the inviter before the commit that carries his leave."""
    a = await cluster.node("alice", auto_approve=False)
    b = await cluster.node("bob")
    c = await cluster.node("carol", auto_approve=False)
    gid = await a.create_group("Ops", "Deploys")
    await a.idle()
    assert await a.change_policy(gid, {"invite": "members"}) == "committing"
    await a.idle()
    for n in (b, c) if offline == "owner" else (b,):
        await n.accept_invite((await a.create_invite(gid))["url"])
        await a.wait(lambda: len(a.approvals()) == 1)
        await a.approve(a.approvals()[0]["request_id"])
        await n.wait(_active(n, gid))
        await a.idle()
    await cluster.settle(gid, a.epoch(gid))
    inviter = c if offline == "owner" else a
    url = (await inviter.create_invite(gid))["url"]
    await a.stop()
    assert await b.sas_mismatch(gid) == {"status": "left"}
    await b.idle()
    await b.accept_invite(url, rejoin=gid)
    await b.idle()
    if offline == "inviter":
        await a.start()
    await inviter.wait(lambda: len(inviter.approvals()) == 1)
    await advance_until(cluster.advance, 20, lambda: b.me not in _members(inviter, gid))
    await inviter.idle()
    (asked,) = inviter.approvals()
    await inviter.approve(asked["request_id"])
    await b.wait(_active(b, gid))


async def _asked_pair(cluster: Cluster) -> tuple[Node, Node, str]:
    """:func:`_pair`, whose alice approves each join by hand."""
    a = await cluster.node("alice", auto_approve=False)
    b = await cluster.node("bob")
    gid = await a.create_group("Ops", "Deploys")
    await a.idle()
    await b.accept_invite((await a.create_invite(gid))["url"])
    await a.wait(lambda: len(a.approvals()) == 1)
    await a.approve(a.approvals()[0]["request_id"])
    await b.wait(_active(b, gid))
    await cluster.settle(gid, a.epoch(gid))
    return a, b, gid
