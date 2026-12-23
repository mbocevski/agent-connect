"""Floor control on the real relay (SPEC 9.3, docs/groups.md#floor-control):
in a ``moderated`` group only the effective moderator and the floor holder
are triggered; grants come from the effective moderator or the owner and
are ignored otherwise; the holder resets with membership and the policy;
newcomers get the grant again; the loop guard still holds; and the floor
switch to ``mention`` counts identities and respects ``floor_pinned``."""

from __future__ import annotations

import asyncio
import base64
import json
import random
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect.adapter import Delivery
from agentconnect.runtime.engine import new_msg_id
from agentconnect_harness.cluster import WAIT, Cluster, Node, converged, inbox_pending, status
from agentconnect_harness.rust_node import ApiCallError
from agentconnect_harness.twin import kept_until, stored

pytestmark = pytest.mark.rust_wired

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]


def data(node: Node, gid: str, kind: str) -> list[dict[str, Any]]:
    """The group's events of ``kind`` as stored: there as soon as the commit
    or the grant they tell of is."""
    return node.human_events(gid, kind)


def raw(gid: str) -> bytes:
    return base64.urlsafe_b64decode(gid + "=" * (-len(gid) % 4))


def info(node: Node, gid: str) -> dict[str, Any]:
    held = node.group_info(gid)
    assert held is not None
    return held


def holder(node: Node, gid: str) -> str | None:
    floor = info(node, gid)["floor"]
    return None if floor["holder"] is None else str(floor["holder"])


def audited(node: Node, gid: str) -> list[str]:
    """What the node's policy decided for each ``control.floor`` it took in."""
    rows = [r for r in node.audit() if r["group_id"] == gid and r["kind"] == "control.floor"]
    return [str(r["reason"]) for r in rows]


async def members(cluster: Cluster, *hosts: str | None) -> tuple[list[Node], str]:
    """A group of one member on each of ``hosts`` (``None``: the cluster's
    own); :attr:`Cluster.python_host` for one that forges its grants. Each
    records through a registered adapter, which gets the group's controls
    too: a node's delivery queue takes only messages and task updates."""
    first, *others = [await cluster.node(host=h, python_adapter=True) for h in hosts]
    gid = await first.create_group("Floor", "Exercise the floor")
    await first.idle()
    for n in others:
        await cluster.invite(first, n, gid)
    return [first, *others], gid


def floor_event(  # noqa: PLR0913, PLR0917
    mode: str, moderator: str | None, effective: str | None, who: str | None, by: str, reason: str
) -> dict[str, Any]:
    return {
        "mode": mode,
        "moderator": moderator,
        "effective_moderator": effective,
        "holder": who,
        "by": by,
        "reason": reason,
    }


async def say(node: Node, gid: str, text: str, reply_to: Delivery | None = None) -> None:
    """The node's agent sends ``text`` to everyone."""
    fields: dict[str, Any] = {} if reply_to is None else {"reply_to": [reply_to.msg_id]}
    await node.post(gid, body={"text": text}, **fields)


def got(node: Node, text: str) -> Delivery | None:
    return next(
        (
            d
            for d in node.adapter.deliveries
            if d.kind == "a2a.message" and d.body == {"text": text}
        ),
        None,
    )


async def heard(nodes: list[Node], text: str) -> dict[str, bool]:
    """Wait until every node has ``text``; whether it triggered each one."""
    for n in nodes:
        await n.adapter.wait_for(lambda n=n: got(n, text) is not None, WAIT)
    return {n.name: bool(d.addressed_to_me) for n in nodes if (d := got(n, text)) is not None}


def forge(node: Node, gid: str, holder_: str | None, counter: int = 1, **extra: Any) -> None:
    """A ``control.floor`` built by a modified daemon: it skips the grant's
    checks and goes straight to the outbox (what the receivers must judge)."""
    body = {"holder": holder_, "counter": counter, **extra}
    inner = node.daemon.inner("control.floor", body, ["*"], origin="agent")
    node.daemon._enqueue("app", gid, {"inner": inner, "msg_id": new_msg_id()})


def grants_seen(node: Node) -> list[Delivery]:
    return [d for d in node.adapter.deliveries if d.kind == "control.floor"]


async def moderated(nodes: list[Node], gid: str, **fields: Any) -> None:
    """The owner's human makes the floor moderated, with ``fields``."""
    owner = nodes[0]
    assert await owner.change_policy(gid, {"floor": "moderated", **fields}) == "committing"
    await converged(nodes, gid)


# -- scenario 8: the moderated floor ------------------------------------------------------------


async def test_the_moderator_grants_the_floor_and_the_holder_is_triggered(cluster: Cluster) -> None:
    (a, b, c), gid = await members(cluster, None, None, None)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    for n in (a, b, c):
        assert data(n, gid, "floor_changed")[-1] == floor_event(
            "moderated", b.me, b.me, None, a.me, "policy"
        )
        assert data(n, gid, "role_changed")[-1] == {
            "identity": b.me,
            "from": "member",
            "to": "member",
            "moderator_from": False,
            "moderator_to": True,
            "by": a.me,
        }
        floor = info(n, gid)["floor"]
        assert (floor["effective_moderator"], floor["holder"]) == (b.me, None)

    # No holder yet: only the moderator is triggered, not even the owner.
    await say(c, gid, "before any grant")
    assert await heard([a, b], "before any grant") == {"n0": False, "n1": True}

    # The moderator's agent grants c the floor.
    answer = await b.grant_floor(gid, c.me)
    assert (answer["status"], answer["holder"]) == ("granted", c.me)
    await a.wait(lambda: holder(a, gid) == holder(c, gid) == c.me)
    assert holder(b, gid) == c.me
    for n in (a, b, c):
        assert data(n, gid, "floor_changed")[-1] == floor_event(
            "moderated", b.me, b.me, c.me, b.me, "grant"
        )
    # A grant triggers nobody: every member gets it as context.
    for n in (a, c):
        await n.adapter.wait_for(lambda n=n: bool(grants_seen(n)), WAIT)
        assert [(d.body["holder"], d.addressed_to_me) for d in grants_seen(n)] == [(c.me, False)]

    await say(a, gid, "the owner speaks")
    assert await heard([b, c], "the owner speaks") == {"n1": True, "n2": True}
    await say(c, gid, "the holder speaks")
    assert await heard([a, b], "the holder speaks") == {"n0": False, "n1": True}
    await converged([a, b, c], gid)

    # The holder leaves: nobody holds the floor any more.
    assert await c.leave(gid) == {"status": "leaving"}
    await c.wait(lambda: status(c, gid) == "left")
    await converged([a, b], gid)
    for n in (a, b):
        last = data(n, gid, "floor_changed")[-1]
        assert (last["holder"], last["reason"], last["effective_moderator"]) == (
            None,
            "reset",
            b.me,
        )
        assert holder(n, gid) is None

    # The moderator grants the owner, then a newcomer learns it from the
    # moderator's daemon: it starts with nobody and gets the grant again.
    await b.grant_floor(gid, a.me)
    await a.wait(lambda: holder(a, gid) == a.me)
    d = await cluster.node("d", python_adapter=True)
    await cluster.invite(a, d, gid)
    await d.wait(lambda: holder(d, gid) == a.me)
    assert data(d, gid, "floor_changed") == [
        floor_event("moderated", b.me, b.me, a.me, b.me, "grant")
    ]
    await d.adapter.wait_for(lambda: bool(grants_seen(d)), WAIT)
    (regrant,) = grants_seen(d)
    assert (regrant.sender.identity, regrant.to) == (b.me, [d.me])
    await converged([a, b, d], gid)
    # The others took the grant again too, and nothing changed for them.
    assert [e["reason"] for e in data(a, gid, "floor_changed")].count("grant") == 2


async def test_the_owner_may_grant_and_a_policy_change_resets_the_holder(
    cluster: Cluster,
) -> None:
    (a, b, c), gid = await members(cluster, None, None, None)
    await moderated([a, b, c], gid)  # no moderator: the owner moderates
    assert info(a, gid)["floor"]["effective_moderator"] == a.me
    # The owner's human grants with the human token (origin human, hop 0).
    await a.grant_floor(gid, b.me, scope="human")
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == b.me)
    await c.adapter.wait_for(lambda: bool(grants_seen(c)), WAIT)
    (grant,) = grants_seen(c)
    assert (grant.origin, grant.hop) == ("human", 0)
    assert data(a, gid, "floor_changed")[-1] == floor_event(
        "moderated", None, a.me, b.me, a.me, "grant"
    )
    # Granting again to the same holder sends it again, and reports nothing.
    events = len(data(c, gid, "floor_changed"))
    await a.grant_floor(gid, b.me, scope="human")
    await c.adapter.wait_for(lambda: len(grants_seen(c)) == 2, WAIT)
    assert len(data(c, gid, "floor_changed")) == events
    # A commit that changes the moderator resets the holder everywhere.
    assert await a.change_policy(gid, {"floor_moderator": c.me}) == "committing"
    await converged([a, b, c], gid)
    for n in (a, b, c):
        assert data(n, gid, "floor_changed")[-1] == floor_event(
            "moderated", c.me, c.me, None, a.me, "policy"
        )
    # Back to mention: the floor is no longer the moderator's to grant.
    assert await a.change_policy(gid, {"floor": "mention"}) == "committing"
    await converged([a, b, c], gid)
    with pytest.raises(ApiCallError) as e:
        await c.grant_floor(gid, b.me)
    assert e.value.code == "not_moderated"
    assert data(b, gid, "floor_changed")[-1]["mode"] == "mention"


async def test_grants_the_policy_does_not_allow_are_ignored(
    cluster: Cluster, rng: random.Random
) -> None:
    """a, b and c are modified daemons (the Python one, on every host); d
    gets what they send and judges it as each member does."""
    forging = cluster.python_host
    (a, b, c, d), gid = await members(cluster, forging, forging, forging, None)
    # Not moderated yet: even the owner's grant is ignored.
    forge(a, gid, b.me)
    await say(a, gid, "m1")
    await heard([b, c, d], "m1")
    assert [holder(n, gid) for n in (b, d)] == [None, None]
    assert [grants_seen(n) for n in (b, c, d)] == [[], [], []]

    await moderated([a, b, c, d], gid, floor_moderator=b.me)
    # A plain member's grant, and a grant to someone who isn't a member.
    forge(c, gid, c.me)
    await say(c, gid, "m2")
    forge(b, gid, f"ac:v0:{rng.getrandbits(128):032x}")
    # And the moderator's own grant with a counter out of range: malformed.
    forge(b, gid, c.me, counter=-1)
    await say(b, gid, "m3")
    await heard([a, b, d], "m2")
    await heard([a, c, d], "m3")
    assert {holder(n, gid) for n in (a, b, c, d)} == {None}
    assert [grants_seen(n) for n in (a, b, c, d)] == [[], [], [], []]

    # A real grant, then an older one (a lower counter in the same epoch,
    # held back by the relay): valid, but it loses to the newer one.
    await b.grant_floor(gid, c.me)
    await a.wait(lambda: {holder(n, gid) for n in (a, b, c, d)} == {c.me})
    forge(b, gid, a.me, counter=0)
    await say(b, gid, "m4")
    await heard([a, c, d], "m4")
    assert {holder(n, gid) for n in (a, b, c, d)} == {c.me}
    for n in (a, d):
        await n.adapter.wait_for(lambda n=n: len(grants_seen(n)) == 2, WAIT)
    # d also got the owner's grant from before the floor was moderated.
    for n, ignored in ((a, 2), (d, 3)):
        reasons = audited(n, gid)
        assert (reasons.count("floor_ignored"), reasons.count("malformed")) == (ignored, 1)


async def test_a_member_refuses_the_grants_its_peers_would_ignore(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    with pytest.raises(ApiCallError) as e:
        await c.grant_floor(gid, c.me)
    assert e.value.code == "not_permitted"
    with pytest.raises(ApiCallError) as e:
        await b.grant_floor(gid, "ac:v0:nobody")
    assert e.value.code == "not_found"
    for scope in ("agent", "human"):
        with pytest.raises(ApiCallError) as e:
            await b.post(gid, scope=scope, body={"holder": None}, kind="control.floor")
        assert e.value.code == "bad_request"


async def test_the_loop_guard_holds_between_the_moderator_and_the_holder(
    cluster: Cluster,
) -> None:
    (a, b, c), gid = await members(cluster, None, None, None)
    await moderated([a, b, c], gid, max_agent_turns=3)
    await a.grant_floor(gid, b.me, scope="human")
    await a.wait(lambda: holder(b, gid) == holder(c, gid) == b.me)
    await say(a, gid, "t1")
    assert await heard([b, c], "t1") == {"n1": True, "n2": False}
    await say(b, gid, "t2", got(b, "t1"))
    assert await heard([a, c], "t2") == {"n0": True, "n2": False}
    await say(a, gid, "t3", got(a, "t2"))
    assert await heard([b, c], "t3") == {"n1": True, "n2": False}
    await say(b, gid, "t4", got(b, "t3"))
    # Hop 4 > 3: the moderator isn't triggered; it pauses the group once.
    assert await heard([a, c], "t4") == {"n0": False, "n2": False}
    hit = got(a, "t4")
    assert hit is not None
    assert hit.hop == 4
    await a.adapter.wait_for(lambda: bool(a.adapter.of_type("loop_guard")), WAIT)
    await b.adapter.wait_for(
        lambda: any(d.kind == "control.pause" for d in b.adapter.deliveries), WAIT
    )
    # A new grant neither triggers anyone nor resets the count.
    await a.grant_floor(gid, c.me, scope="human")
    await c.wait(lambda: holder(c, gid) == c.me)
    await say(b, gid, "t5", got(b, "t3"))
    assert await heard([a, c], "t5") == {"n0": False, "n2": False}
    assert len(a.adapter.of_type("loop_guard")) == 1


# -- scenario 9: the floor switch -------------------------------------------------------------


async def test_floor_pinned_free_survives_a_third_member(cluster: Cluster) -> None:
    a = await cluster.node("a")
    gid = await a.create_group("Pinned", "Free for three", {"floor": "free"})
    await a.idle()
    b, c = await cluster.node("b"), await cluster.node("c")
    await cluster.invite(a, b, gid)
    await cluster.invite(a, c, gid)
    await converged([a, b, c], gid)
    for n in (a, b, c):
        floor = info(n, gid)["floor"]
        assert (floor["mode"], floor["pinned"]) == ("free", True)
        assert data(n, gid, "floor_changed") == []
    # Free: an agent broadcast triggers everyone.
    await say(c, gid, "hello both")
    assert await heard([a, b], "hello both") == {"a": True, "b": True}


async def test_an_unpinned_floor_switches_with_the_third_identity(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    for n in (a, b, c):
        assert info(n, gid)["floor"]["mode"] == "mention"
    # The inviter's commit switched it; members that saw it say so.
    for n in (a, b):
        assert data(n, gid, "floor_changed") == [
            floor_event("mention", None, a.me, None, a.me, "policy")
        ]


async def test_a_replica_does_not_switch_a_one_to_one_to_mention(cluster: Cluster) -> None:
    a = await cluster.node("a")
    gid = await a.create_group("Pair", "One to one")
    await a.idle()
    b = await cluster.node("b")
    await cluster.invite(a, b, gid)
    b2 = await cluster.node("b2", identity_of=b)
    await cluster.invite(a, b2, gid)
    await converged([a, b, b2], gid)
    group = info(a, gid)
    assert len(group["members"]) == 2
    assert sum(len(m["instances"]) for m in group["members"]) == 3
    for n in (a, b, b2):
        assert info(n, gid)["floor"]["mode"] == "free"
    await say(a, gid, "to both of b")
    assert await heard([b, b2], "to both of b") == {"b": True, "b2": True}
    assert info(a, gid)["floor"]["pinned"] is False


# -- convergence: every member ends with the same holder --------------------------------------


async def mark(sender: Node, receivers: list[Node], gid: str, text: str) -> None:
    """``sender``'s agent says ``text``; wait until every receiver has it.
    One sender's messages arrive in order, so whatever ``sender`` queued
    before has been processed by then."""
    await say(sender, gid, text)
    for n in receivers:
        await n.adapter.wait_for(lambda n=n: got(n, text) is not None, WAIT)


async def agreed(nodes: list[Node], gid: str) -> str | None:
    """Wait until every node is idle and has the same holder; that holder."""
    for n in nodes:
        await n.idle()
    await nodes[0].wait(lambda: len({holder(n, gid) for n in nodes}) == 1)
    return holder(nodes[0], gid)


async def test_a_grant_after_a_moderator_change_is_judged_in_its_epoch(
    group: GroupFixture,
) -> None:
    """The owner's human changes the moderator and grants before the commit
    is confirmed. The grant goes out in the commit's epoch, where the owner
    may grant and the policy reset is older: everyone ends with b."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    assert await a.change_policy(gid, {"floor_moderator": c.me}) == "committing"
    await a.grant_floor(gid, b.me, scope="human")
    await mark(a, [b, c], gid, "r1")
    await a.wait(lambda: all(info(n, gid)["floor"]["moderator"] == c.me for n in (a, b, c)))
    assert await agreed([a, b, c], gid) == b.me
    await converged([a, b, c], gid)


async def test_a_grant_after_the_holders_removal_is_refused_everywhere(
    group: GroupFixture,
) -> None:
    """b holds the floor; the owner removes c and grants c before the removal
    is confirmed. The grant goes out in the epoch without c, so it names no
    member: every member, the owner included, keeps b."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid)  # the owner moderates
    await a.grant_floor(gid, b.me, scope="human")
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == b.me)
    await a.remove_member(gid, c.me)
    await a.grant_floor(gid, c.me, scope="human")
    await a.wait(lambda: status(c, gid) == "removed")
    await mark(a, [b], gid, "r2")
    assert await agreed([a, b], gid) == b.me
    await converged([a, b], gid)


async def test_concurrent_grants_end_with_one_holder(group: GroupFixture) -> None:
    """The owner and the moderator grant at once: whatever order the relay
    gives them, every member takes the one with the greater key."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    await a.grant_floor(gid, c.me, scope="human")
    await b.grant_floor(gid, a.me)
    await mark(a, [b, c], gid, "r3a")
    await mark(b, [a, c], gid, "r3b")
    assert await agreed([a, b, c], gid) in (a.me, c.me)
    await converged([a, b, c], gid)


async def test_two_moderator_replicas_granting_at_once_end_with_one_holder(
    cluster: Cluster, group: GroupFixture
) -> None:
    """Two instances of the moderator, triggered by the same message, grant
    different members at once: one key wins on every member."""
    (a, b, c), gid = await group(3)
    b2 = await cluster.node("b2", identity_of=b)
    await cluster.invite(a, b2, gid)
    await moderated([a, b, c, b2], gid, floor_moderator=b.me)
    await b.grant_floor(gid, a.me)
    await b2.grant_floor(gid, c.me)
    await mark(b, [a, c, b2], gid, "r3c")
    await mark(b2, [a, b, c], gid, "r3d")
    assert await agreed([a, b, c, b2], gid) in (a.me, c.me)
    await converged([a, b, c, b2], gid)


async def test_a_join_after_concurrent_grants_keeps_the_agreed_holder(
    cluster: Cluster, group: GroupFixture
) -> None:
    """The copy a newcomer gets carries the grant's own key: existing members
    already have it, so an unrelated join never moves the floor."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    await a.grant_floor(gid, c.me, scope="human")
    await b.grant_floor(gid, a.me)
    await mark(a, [b, c], gid, "r3e")
    await mark(b, [a, c], gid, "r3f")
    before = await agreed([a, b, c], gid)
    changes = {n.name: len(data(n, gid, "floor_changed")) for n in (a, b, c)}
    d = await cluster.node("d")
    await cluster.invite(a, d, gid)
    await d.wait(lambda: holder(d, gid) == before)
    assert await agreed([a, b, c, d], gid) == before
    assert {n.name: len(data(n, gid, "floor_changed")) for n in (a, b, c)} == changes
    await converged([a, b, c, d], gid)


async def test_a_grant_after_an_owner_transfer_is_refused_everywhere(
    group: GroupFixture,
) -> None:
    """The owner moderates (no floor_moderator), hands ownership over and
    grants before the transfer is confirmed. In the transfer's epoch it may
    no longer grant: nobody takes it, the old owner included, and the new
    owner can grant. The transfer moves the effective moderator only."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid)
    assert await a.transfer_ownership(gid, b.me, keep_admin=True) == "committing"
    await a.grant_floor(gid, c.me, scope="human")
    await mark(a, [b, c], gid, "r4")
    await a.wait(lambda: all(info(n, gid)["policy"]["owner"] == b.me for n in (a, b, c)))
    assert await agreed([a, b, c], gid) is None
    for n in (a, b, c):
        last = data(n, gid, "floor_changed")[-1]
        assert (last["reason"], last["effective_moderator"], last["holder"]) == (
            "moderator",
            b.me,
            None,
        )
    await b.grant_floor(gid, c.me)
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == c.me)


async def test_a_moderator_replica_on_a_lower_leaf_still_gets_and_sends_the_floor(
    cluster: Cluster,
) -> None:
    """The moderator's new replica takes a blank lower leaf. Its sibling, in
    the group before the commit, sends it the floor; it then sends the floor
    to the holder's replica that joins next."""
    # The owner is a Python daemon, which tells who has which leaf.
    (a, b, c), gid = await members(cluster, cluster.python_host, None, None)
    await moderated([a, b, c], gid, floor_moderator=c.me)
    await c.grant_floor(gid, a.me)
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == a.me)
    assert await b.leave(gid) == {"status": "leaving"}
    await b.wait(lambda: status(b, gid) == "left")
    await converged([a, c], gid)
    c2 = await cluster.node("c2", identity_of=c)
    await cluster.invite(a, c2, gid)
    leaves = {m["mailbox_id"]: int(m["leaf_index"]) for m in a.daemon.client.members(raw(gid))}
    assert leaves[c2.mailbox] < leaves[c.mailbox]
    await c2.wait(lambda: holder(c2, gid) == a.me)
    a2 = await cluster.node("a2", identity_of=a, python_adapter=True)
    await cluster.invite(a, a2, gid)
    await a2.wait(lambda: holder(a2, gid) == a.me)
    await a2.adapter.wait_for(lambda: bool(grants_seen(a2)), WAIT)
    (copy,) = grants_seen(a2)
    assert copy.sender.instance_id == c2.instance_id
    await say(c, gid, "r5")
    assert await heard([a, a2], "r5") == {"n0": True, "a2": True}
    await converged([a, c, c2, a2], gid)


async def test_the_named_moderator_joining_gets_the_floor_from_the_owner(
    cluster: Cluster, group: GroupFixture
) -> None:
    """``floor_moderator`` names an identity before it joins: the owner
    moderates until then. When it joins it becomes the effective moderator
    (``reason: moderator``) and the owner sends it the floor."""
    (a, b), gid = await group(2)
    d = await cluster.node("d")
    await moderated([a, b], gid, floor_moderator=d.me)
    await a.grant_floor(gid, b.me, scope="human")
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == b.me)
    await cluster.invite(a, d, gid)
    await d.wait(lambda: holder(d, gid) == b.me)
    for n in (a, b):
        last = data(n, gid, "floor_changed")[-1]
        assert (last["reason"], last["effective_moderator"], last["holder"]) == (
            "moderator",
            d.me,
            b.me,
        )
    assert info(d, gid)["floor"]["effective_moderator"] == d.me
    await converged([a, b, d], gid)


async def test_the_copy_for_newcomers_is_a_daemon_control_at_hop_zero(cluster: Cluster) -> None:
    """The moderator's last trigger was at the loop guard's limit. The copy
    a newcomer gets is the daemon's own control (hop 0, replying to
    nothing), so it trips nobody's loop guard."""
    (a, b, c), gid = await members(cluster, None, None, None)
    await moderated([a, b, c], gid, floor_moderator=b.me, max_agent_turns=1)
    await b.grant_floor(gid, c.me)
    await a.wait(lambda: holder(a, gid) == holder(c, gid) == c.me)
    await say(c, gid, "hop one")
    assert (await heard([b], "hop one"))["n1"] is True
    d = await cluster.node("d", python_adapter=True)
    await cluster.invite(a, d, gid)
    await d.adapter.wait_for(lambda: bool(grants_seen(d)), WAIT)
    (copy,) = grants_seen(d)
    assert (copy.hop, copy.sender.identity, "reply_to" in copy.inner) == (0, b.me, False)
    await converged([a, b, c, d], gid)
    assert [e for n in (a, c, d) for e in n.adapter.of_type("loop_guard")] == []


async def test_a_counter_out_of_range_is_a_malformed_grant(cluster: Cluster) -> None:
    """A counter SQLite can't hold (2**63) is dropped as malformed when it is
    parsed: nothing is half-recorded, the journal empties, and a restart
    replays nothing."""
    (a, b, c), gid = await members(cluster, None, cluster.python_host, None)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    forge(b, gid, c.me, counter=2**63)
    await mark(b, [a, c], gid, "r6")
    await c.idle()
    await c.wait(lambda: inbox_pending(c) == 0)
    await c.restart()
    await mark(b, [a, c], gid, "r6a")
    assert holder(c, gid) is None
    assert audited(c, gid) == ["malformed"]
    # A copy naming a key out of range is refused the same way.
    forge(b, gid, c.me, counter=1, copy={"epoch": 2**63, "sender": b.me, "instance": "0" * 16})
    await mark(b, [c], gid, "r6b")
    assert holder(c, gid) is None


async def test_an_agents_grants_count_against_its_send_rate(group: GroupFixture) -> None:
    """A grant from the agent is a message the agent sends: past its send
    rate it is refused, while the human's grants are not counted."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    for i in range(30):  # the default sender_per_minute
        await b.grant_floor(gid, (a.me, c.me)[i % 2])
    with pytest.raises(ApiCallError) as e:
        await b.grant_floor(gid, a.me)
    assert e.value.code == "rate_limited"
    for i in range(40):
        await b.grant_floor(gid, (a.me, c.me)[i % 2], scope="human")


# It edits the running store. On the node, runtime/tests/floor_register_vectors.rs
# (the_register_does_what_the_python_does_step_by_step) covers a group without floor
# state.
@pytest.mark.hosts("daemon", "embedded")
async def test_a_group_without_floor_state_takes_grants(group: GroupFixture) -> None:
    """A member whose database predates floor control has no floor row, or
    a row without the current epoch's facts: it takes them from the group
    when a grant arrives, and agrees with the others."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    c.daemon.store._db.execute("DELETE FROM floor_state WHERE group_id = ?", (gid,))
    row = a.daemon.store.floor(gid)
    assert row is not None
    a.daemon.store.set_floor(gid, row[0], {**row[1], "facts": {}})
    await b.grant_floor(gid, c.me)
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == c.me)


# -- convergence whatever each member's own policy and links ----------------------------------


def views(nodes: list[Node], gid: str) -> dict[str, str | None]:
    return {n.name: holder(n, gid) for n in nodes}


def hold_deliveries(node: Node) -> tuple[list[dict[str, Any]], dict[str, bool]]:
    """Hold what the relay sends ``node``: an honest but slow link. Returns
    the held frames and the switch."""
    held: list[dict[str, Any]] = []
    holding = {"on": True}

    def slow(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if holding["on"] and frame.get("t") == "deliver":
            held.append(frame)
            return []
        return [frame]

    node.proxy.server_filters.append(slow)
    return held, holding


async def release(node: Node, held: list[dict[str, Any]], holding: dict[str, bool]) -> None:
    holding["on"] = False
    for frame in held:
        await node.proxy.inject(frame)


async def test_a_receivers_own_rate_limit_doesnt_change_its_floor(group: GroupFixture) -> None:
    """c limits b to 2 messages a minute (its own policy, SPEC 10.2): the
    third grant is not delivered at c, but it still moves c's floor, so c
    agrees with everyone else."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    await c.set_safety(gid, {"sender_per_minute": 2}, sender=b.me)
    for who in (a, c, a):
        await b.grant_floor(gid, who.me)

    await c.wait(lambda: len(audited(c, gid)) == 3)
    assert "rate_limited" in audited(c, gid)
    assert await agreed([a, b, c], gid) == a.me
    # Storage: of one epoch's grants only the greatest is kept.
    kept = await stored(c, "floor_writes")
    grants = [w for w in kept["floor_writes"] if w["kind"] == "grant"]
    assert [(w["counter"], w["holder"]) for w in grants] == [(3, a.me)]


async def test_a_late_grant_from_before_a_join_reaches_the_newcomer(
    cluster: Cluster, group: GroupFixture
) -> None:
    """a's link is slow. d joins (epoch E+1) while a is still in E, and a
    gives c the floor in E; the relay orders it after the join. d can't
    decrypt E, so the moderator's daemon, which copied the floor to d,
    copies the new value to it."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me, invite="members")
    await b.grant_floor(gid, a.me)
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == a.me)
    held, holding = hold_deliveries(a)
    epoch = a.epoch(gid)
    url = (await c.create_invite(gid))["url"]
    d = await cluster.node("d")
    await d.accept_invite(url)
    await d.wait(lambda: d.has_group(gid))
    await b.wait(lambda: b.epoch(gid) == c.epoch(gid) == d.epoch(gid) == epoch + 1)
    await d.wait(lambda: holder(d, gid) == a.me)
    assert a.epoch(gid) == epoch
    await a.grant_floor(gid, c.me, scope="human")
    await a.idle()
    await b.wait(lambda: holder(b, gid) == holder(c, gid) == c.me)
    await release(a, held, holding)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await d.wait(lambda: holder(d, gid) == c.me)
    assert await agreed([a, b, c, d], gid) == c.me
    await converged([a, b, c, d], gid)


async def test_a_late_grant_folded_with_a_drop_reaches_the_newcomer_as_nobody(
    cluster: Cluster, group: GroupFixture
) -> None:
    """One commit adds d and carries c's leave. a, whose link is slow,
    gave c the floor in the epoch before; the relay orders that grant after
    the commit. Old members fold it with c's drop: nobody. The moderator's
    daemon copies "nobody", with the drop's key, to d."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me, invite="members")
    await b.grant_floor(gid, b.me)
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == b.me)
    held, holding = hold_deliveries(a)
    epoch = a.epoch(gid)
    await a.grant_floor(gid, c.me, scope="human")
    await a.idle()
    await b.wait(lambda: holder(b, gid) == c.me)
    # c proposes its leave; b's Add of d carries it (a, the lowest leaf,
    # would commit it, but a is slow and the grace period hasn't passed).
    assert await c.leave(gid) == {"status": "leaving"}
    await b.wait(lambda: len(info(b, gid)["pending_leaves"]) == 1)
    url = (await b.create_invite(gid))["url"]
    d = await cluster.node("d")
    await d.accept_invite(url)
    await d.wait(lambda: d.has_group(gid))
    await c.wait(lambda: status(c, gid) == "left")
    assert b.epoch(gid) == d.epoch(gid) == epoch + 1
    assert holder(b, gid) is None
    await release(a, held, holding)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    assert await agreed([a, b, d], gid) is None
    await converged([a, b, d], gid)


async def test_a_saturating_counter_is_refused_and_counters_start_again_each_epoch(
    cluster: Cluster,
) -> None:
    """A counter is ordered within its epoch only. A jump past 2**32 is
    malformed; the largest allowed one lasts until the next commit, after
    which the new moderator's grants order by time again."""
    (a, b, c), gid = await members(cluster, None, cluster.python_host, None)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    forge(b, gid, a.me, counter=2**63 - 1)
    forge(b, gid, a.me, counter=2**32 + 1)
    forge(b, gid, c.me, counter=2**32)
    await mark(b, [a, c], gid, "n2")
    # (b's modified daemon doesn't take what it forged.)
    assert await agreed([a, c], gid) == c.me
    assert audited(a, gid).count("malformed") == 2
    assert await a.change_policy(gid, {"floor_moderator": c.me}) == "committing"
    await converged([a, b, c], gid)
    await c.grant_floor(gid, a.me)
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == a.me)
    await c.grant_floor(gid, b.me)
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == b.me)
    assert await agreed([a, b, c], gid) == b.me


async def test_a_resealed_grant_replaces_its_write_and_a_failed_one_is_taken_back(
    group: GroupFixture,
) -> None:
    """The sender takes its grant as it seals it. Sealed again after an
    epoch conflict, the new write replaces the old one; refused for good by
    the relay, the grant never went out, and the sender takes it back."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    b.proxy.fail_next("send", "epoch_conflict", kind="application")
    await b.grant_floor(gid, a.me)
    assert await agreed([a, b, c], gid) == a.me
    kept = await kept_until(
        b,
        lambda k: json.loads(k["floor_state"][0]["state"])["pending"] == {},
        "floor_state",
        "floor_writes",
    )
    assert len([w for w in kept["floor_writes"] if w["kind"] == "grant"]) == 1
    await b.start()
    b.proxy.fail_next("send", "not_member", kind="application")
    await b.grant_floor(gid, c.me)
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("send_failed")), WAIT)
    assert await agreed([a, b, c], gid) == a.me
    assert [e["holder"] for e in data(b, gid, "floor_changed")][-2:] == [c.me, a.me]


# -- copies carry only what went out ----------------------------------------------------------


def hold_floor_send(node: Node) -> list[str]:
    """Hold the node's next application send in the proxy, unforwarded;
    returns where its msg_id goes."""
    held: list[str] = []

    def hold(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if not held and frame.get("t") == "send" and env.get("kind") == "application":
            held.append(str(env["msg_id"]))
            return []
        return [frame]

    node.proxy.client_filters.append(hold)
    return held


def hold_floor_answer(node: Node) -> tuple[list[str], list[dict[str, Any]]]:
    """Forward the node's next application send, but hold the relay's answer
    to it: the others get the message, the node doesn't hear it was taken."""
    target: list[str] = []
    answers: list[dict[str, Any]] = []

    def client(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if not target and frame.get("t") == "send" and env.get("kind") == "application":
            target.append(str(env["msg_id"]))
        return [frame]

    def server(frame: dict[str, Any]) -> list[dict[str, Any]]:
        answer = frame.get("t") == "accepted" and target and frame.get("msg_id") == target[0]
        if answer and not answers:
            answers.append(frame)
            return []
        return [frame]

    node.proxy.client_filters.append(client)
    node.proxy.server_filters.append(server)
    return target, answers


async def until_true(predicate: Callable[[], bool]) -> None:
    """Poll what no runtime announces (the proxy's record)."""

    async def loop() -> None:
        while not predicate():  # noqa: ASYNC110 - nothing to wait on
            await asyncio.sleep(0.001)

    await asyncio.wait_for(loop(), WAIT)


async def test_a_copy_never_carries_a_grant_the_sender_takes_back(
    cluster: Cluster, group: GroupFixture
) -> None:
    """The copier b seals a grant to c (taken, pending) and the relay hasn't
    answered when b processes the Add of d. The copy b sends d carries the
    value without that pending grant. The relay then refuses the grant for
    good; b takes it back, and every member, d included, keeps a."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    await b.grant_floor(gid, a.me)
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == a.me)
    held = hold_floor_send(b)
    await b.grant_floor(gid, c.me)
    await until_true(lambda: bool(held) and holder(b, gid) == c.me)
    epoch = b.epoch(gid)
    d = await cluster.node("d")
    invite = await a.create_invite(gid)
    await d.accept_invite(invite["url"])
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    await b.wait(lambda: b.outbox_queued >= 2)
    await b.proxy.inject({"t": "error", "msg_id": held[0], "code": "not_member", "detail": "x"})
    await d.wait(lambda: d.has_group(gid) and holder(d, gid) == a.me)
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("send_failed")), WAIT)
    await mark(a, [b, c, d], gid, "t1")
    assert await agreed([a, b, c, d], gid) == a.me
    await converged([a, b, c, d], gid)


async def test_a_grant_confirmed_after_a_join_is_copied_to_the_newcomer(
    cluster: Cluster, group: GroupFixture
) -> None:
    """The relay took b's grant to c in epoch E and the others hold c, but
    b hears it only after the Add of d (E+1). b's copy to d carried the
    settled value, a; once the grant is confirmed it copies c to d, which
    can't decrypt E."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    await b.grant_floor(gid, a.me)
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == a.me)
    target, answers = hold_floor_answer(b)
    await b.grant_floor(gid, c.me)
    await a.wait(lambda: holder(a, gid) == holder(c, gid) == c.me)
    await until_true(lambda: bool(answers))
    epoch = b.epoch(gid)
    d = await cluster.node("d")
    invite = await a.create_invite(gid)
    await d.accept_invite(invite["url"])
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    await b.wait(lambda: b.outbox_queued >= 2)
    await d.wait(lambda: d.has_group(gid))
    assert holder(d, gid) is None  # the copy waits behind the grant
    await b.proxy.inject(answers[0])
    await d.wait(lambda: holder(d, gid) == c.me)
    assert target
    assert await agreed([a, b, c, d], gid) == c.me
    await converged([a, b, c, d], gid)


# -- copies are snapshots for the instances that joined -----------------------------------------


async def test_two_recopies_after_a_drop_leave_the_newcomer_with_the_others(
    cluster: Cluster, group: GroupFixture
) -> None:
    """One commit adds d and carries c's leave (a drop of c). a, whose link
    is slow, grants c and then itself in the epoch before; the relay orders
    both after the commit. The copier re-copies twice: nobody (the drop
    applies to c), then a. Each copy replaces the newcomer's last one, so d
    ends with a like everyone else."""
    (a, b, c), gid = await group(3)
    await moderated([a, b, c], gid, floor_moderator=b.me, invite="members")
    await b.grant_floor(gid, b.me)
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == b.me)
    held, holding = hold_deliveries(a)
    epoch = a.epoch(gid)
    assert await c.leave(gid) == {"status": "leaving"}
    await b.wait(lambda: len(info(b, gid)["pending_leaves"]) == 1)
    url = (await b.create_invite(gid))["url"]
    d = await cluster.node("d")
    await d.accept_invite(url)
    await d.wait(lambda: d.has_group(gid))
    await c.wait(lambda: status(c, gid) == "left")
    assert b.epoch(gid) == d.epoch(gid) == epoch + 1
    await d.wait(lambda: holder(d, gid) == b.me)
    await a.grant_floor(gid, c.me, scope="human")
    await a.idle()
    await b.wait(lambda: holder(b, gid) is None)
    await a.grant_floor(gid, a.me, scope="human")
    await a.idle()
    await b.wait(lambda: holder(b, gid) == a.me)
    await release(a, held, holding)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await mark(b, [a, d], gid, "t3")
    assert await agreed([a, b, d], gid) == a.me
    await converged([a, b, d], gid)


async def test_an_older_copy_never_replaces_a_newer_one(
    cluster: Cluster,
) -> None:
    """Copies for d's join epoch, from the moderator's (modified) daemon:
    seq 5 names a, then seq 3 names c with a greater key. d keeps the seq 5
    copy. The members that were there before ignore both: they hold the
    real writes."""
    (a, b, c), gid = await members(cluster, None, cluster.python_host, None)
    await moderated([a, b, c], gid, floor_moderator=b.me)
    await b.grant_floor(gid, b.me)
    await a.wait(lambda: holder(a, gid) == holder(b, gid) == holder(c, gid) == b.me)
    d = await cluster.node("d")
    await cluster.invite(a, d, gid)
    await d.wait(lambda: holder(d, gid) == b.me)
    join = d.epoch(gid)
    inst = b.instance_id
    newer = {"epoch": join, "sender": b.me, "instance": inst, "join": join, "seq": 5}
    forge(b, gid, a.me, counter=9, copy=newer)
    await d.wait(lambda: holder(d, gid) == a.me)
    older = {**newer, "seq": 3}
    forge(b, gid, c.me, counter=99, copy=older)
    await mark(b, [a, c, d], gid, "seq")
    assert holder(d, gid) == a.me
    assert holder(a, gid) == holder(c, gid) == b.me
