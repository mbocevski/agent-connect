"""Which devices count as verified, on the real relay (SPEC 11.5): only the
one compared, those a verified one of the same identity let in, and only
until that one is removed; what `require_verified` holds because of one that
isn't, and what becomes of a message whose device is gone."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import (
    Cluster,
    Node,
    converged,
    inbox_pending,
    status,
    verify,
)
from agentconnect_harness.crash import arm, cut_off
from agentconnect_harness.limits import SAS_RUN_TIMEOUT_SECS

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]


def instances(node: Node, gid: str, identity: str) -> list[dict[str, Any]]:
    info = node.group_info(gid)
    assert info is not None
    return [i for m in info["members"] if m["identity"] == identity for i in m["instances"]]


def seen(node: Node, gid: str, *peers: Node) -> list[bool]:
    """Whether ``node`` counts each of ``peers`` as verified."""
    by_id = {i["instance_id"]: i["verified"] for p in peers for i in instances(node, gid, p.me)}
    return [by_id[p.instance_id] for p in peers]


def texts(node: Node, gid: str) -> list[str]:
    return node.adapter.texts(gid)


async def say(node: Node, gid: str, text: str) -> None:
    await node.send(gid, {"parts": [{"text": text}]})
    await node.idle()


async def gate(owner: Node, nodes: list[Node], gid: str) -> None:
    """``require_verified``, in force for everyone."""
    await owner.change_policy(gid, {"require_verified": True})
    await converged(nodes, gid)


async def _two_devices(cluster: Cluster) -> tuple[Node, Node, Node, str]:
    """Bob's group with Alice, who compared codes with his device; that one
    let in a second."""
    bob = await cluster.node("bob")
    gid = await bob.create_group("Phones")
    await bob.idle()
    alice = await cluster.node("alice")
    await cluster.invite(bob, alice, gid)
    await verify(alice, bob, gid)
    phone = await cluster.node("phone", identity_of=bob)
    await cluster.invite(bob, phone, gid)
    await converged([alice, bob, phone], gid)
    return alice, bob, phone, gid


async def test_a_device_counts_while_the_one_that_let_it_in_does(cluster: Cluster) -> None:
    """A verified device adds another, which then removes it: the new one
    isn't verified any more, and the human hears why."""
    alice, bob, phone, gid = await _two_devices(cluster)
    assert seen(alice, gid, bob, phone) == [True, True]
    (added,) = [i for i in instances(alice, gid, bob.me) if i["instance_id"] == phone.instance_id]
    assert added["added_by"] == {"identity": bob.me, "instance_id": bob.instance_id}
    assert alice.human_events(gid, "devices_unverified") == []
    await phone.remove_instances(gid, bob.me, [bob.instance_id])
    await bob.wait(lambda: status(bob, gid) == "removed")
    await converged([alice, phone], gid)
    assert seen(alice, gid, phone) == [False]
    (told,) = alice.human_events(gid, "devices_unverified")
    assert (told["by"], told["returned"]) == (bob.me, [])
    assert told["devices"] == [{"identity": bob.me, "instance_id": phone.instance_id}]
    assert told["removed"] == [{"identity": bob.me, "instance_id": bob.instance_id}]
    # The agent hears nothing of it.
    assert "devices_unverified" not in [e.type for e in alice.adapter.unique_events()]
    await verify(alice, phone, gid)
    assert seen(alice, gid, phone) == [True]


async def test_a_device_still_counts_when_the_one_that_let_it_in_leaves(cluster: Cluster) -> None:
    alice, bob, phone, gid = await _two_devices(cluster)
    await bob.leave(gid)
    await bob.wait(lambda: status(bob, gid) == "left")
    await converged([alice, phone], gid)
    assert seen(alice, gid, phone) == [True]
    assert alice.human_events(gid, "devices_unverified") == []


async def test_a_copied_identity_let_in_by_another_member_counts_nowhere(
    cluster: Cluster, group: GroupFixture, advance: Advance
) -> None:
    """Whoever copied Bob's key gets in by Carol's `auto_approve`: nobody
    takes it for the Bob they compared with, Bob's own device included, and
    comparing with him again changes nothing."""
    (carol, alice, bob), gid = await group(3)
    await verify(alice, bob, gid)
    await verify(carol, bob, gid)
    copy = await cluster.node("copy", identity_of=bob)
    await cluster.invite(carol, copy, gid)
    await converged([alice, bob, carol, copy], gid)
    for node in (alice, carol):
        assert seen(node, gid, bob, copy) == [True, False]
    assert seen(bob, gid, copy) == [False]
    await verify(alice, bob, gid)
    assert seen(alice, gid, bob, copy) == [True, False]
    # Another device of an identity can compare 600 s after the first (SPEC 11.3).
    await advance(SAS_RUN_TIMEOUT_SECS + 1)
    await verify(alice, copy, gid)
    assert seen(alice, gid, bob, copy) == [True, True]


@pytest.mark.parametrize("own", [False, True], ids=["a contact's", "one's own"])
async def test_one_unverified_device_holds_everybodys_messages(
    cluster: Cluster, group: GroupFixture, own: bool
) -> None:
    """With `require_verified`, a device nobody confirmed holds the messages
    and task updates of all, until it is gone or compared."""
    (carol, alice, bob), gid = await group(3)
    await verify(alice, bob, gid)
    await verify(alice, carol, gid)
    await gate(carol, [alice, bob, carol], gid)
    await say(bob, gid, "before")
    assert await alice.wait_texts(gid, 1) == ["before"]
    copy = await cluster.node("copy", identity_of=alice if own else bob)
    await cluster.invite(carol, copy, gid)
    await converged([alice, bob, carol, copy], gid)
    await say(bob, gid, "from bob")
    await say(carol, gid, "from carol")
    status_update = {"taskId": "t1", "contextId": gid, "status": {"state": "TASK_STATE_WORKING"}}
    await bob.post(gid, body=status_update, kind="a2a.task_status", addressee=[alice.me])
    await bob.idle()

    await alice.wait(lambda: inbox_pending(alice) >= 3)
    assert texts(alice, gid) == ["before"]
    if own:
        await carol.remove_instances(gid, alice.me, [copy.instance_id])
    else:
        await verify(alice, copy, gid)
    await alice.adapter.wait_for(lambda: len(alice.adapter.deliveries) == 4)
    await alice.wait(lambda: inbox_pending(alice) == 0)
    assert alice.held_messages() == []
    assert texts(alice, gid)[:3] == ["before", "from bob", "from carol"]
    assert alice.adapter.deliveries[-1].kind == "a2a.task_status"


@pytest.mark.parametrize("leaves", [True, False], ids=["left", "removed"])
async def test_what_a_device_that_is_gone_had_sent_waits_for_the_human(
    group: GroupFixture, leaves: bool
) -> None:
    """A verified device sends and is gone before the group opens: the
    message behind it goes out, and its own becomes a held one."""
    (alice, bob, carol, dave), gid = await group(4)
    await verify(alice, bob, gid)
    await verify(alice, carol, gid)
    await gate(alice, [alice, bob, carol, dave], gid)
    await say(carol, gid, "from a device that goes")
    if leaves:
        await carol.leave(gid)
    else:
        await alice.remove_instances(gid, carol.me, [carol.instance_id])
    await carol.wait(lambda: status(carol, gid) in ("left", "removed"))
    await converged([alice, bob, dave], gid)
    await say(bob, gid, "behind it")
    assert texts(alice, gid) == []
    assert alice.held_messages() == []
    await verify(alice, dave, gid)
    assert await alice.wait_texts(gid, 1) == ["behind it"]
    (held,) = alice.held_messages()
    assert (held["sender"], held["reason"]) == (carol.me, "device_gone")
    (told,) = alice.human_events(gid, "message_held")
    assert (told["hold_id"], told["reason"]) == (held["hold_id"], "device_gone")
    await alice.approve_message(held["hold_id"])
    assert await alice.wait_texts(gid, 2) == ["behind it", "from a device that goes"]
    assert alice.adapter.deliveries[-1].sender.verified is False
    assert alice.held_messages() == []


@pytest.mark.parametrize("point", ["after_core", "in_tx", "after_tx"])
async def test_a_crash_around_the_commit_keeps_who_counts(cluster: Cluster, point: str) -> None:
    """The commit's step is cut off, also between the core's transaction and
    the runtime's: after the restart the device isn't verified, and the human
    heard it once."""
    alice, bob, phone, gid = await _two_devices(cluster)
    arm(alice, f"receive.{point}", "crash")
    await phone.remove_instances(gid, bob.me, [bob.instance_id])
    await cut_off(alice, f"receive.{point}")
    await converged([alice, phone], gid)
    assert seen(alice, gid, phone) == [False]
    assert len(alice.human_events(gid, "devices_unverified")) == 1


def devices(node: Node, gid: str, identity: str) -> dict[str, dict[str, Any]]:
    """What ``node``'s human sees of a member's devices, by their ids."""
    answer = node.api_now("GET", f"/v0/groups/{gid}/members/{identity}/devices")
    assert answer is not None
    return {d["instance_id"]: d for d in answer["devices"]}


async def confirm(node: Node, gid: str, route: str, device: dict[str, Any]) -> None:
    shown = {k: device[k] for k in ("device_key", "joined_epoch")}
    answer = await node.api("POST", f"/v0/groups/{gid}/{route}", shown)
    assert answer == {"verified": True}


async def test_further_devices_are_confirmed_by_hand(cluster: Cluster, group: GroupFixture) -> None:
    """Somebody else let in Bob's phone, so it counts nowhere. Alice confirms
    it right after she compared with Bob, who sees the same device on his
    list, and Bob confirms it by the key that it shows itself. Only then does
    the group open for the agents of the two."""
    (carol, alice, bob), gid = await group(3)
    for a, b in ((alice, carol), (bob, alice), (bob, carol)):
        await verify(a, b, gid)
    phone = await cluster.node("phone", identity_of=bob)
    await cluster.invite(carol, phone, gid)
    await gate(carol, [alice, bob, carol, phone], gid)
    await say(carol, gid, "who is there?")
    run = await verify(alice, bob, gid)
    assert seen(alice, gid, bob, phone) == [True, False]
    theirs, own = devices(alice, gid, bob.me), devices(bob, gid, bob.me)
    assert set(theirs) == set(own) == {bob.instance_id, phone.instance_id}
    mine = own[phone.instance_id]
    assert (mine["self"], mine["added_here"], mine["verified"]) == (False, False, False)
    assert mine["added_by"] == {"identity": carol.me, "instance_id": carol.instance_id}
    assert own[bob.instance_id]["self"]
    # The key is the one that the phone shows.
    assert mine["device_key"] == theirs[phone.instance_id]["device_key"]
    status = phone.api_now("GET", "/v0/status")
    assert status is not None
    assert mine["device_key"] == status["device_key"]

    assert texts(alice, gid) == texts(bob, gid) == []
    await confirm(alice, gid, f"sas/runs/{run['run']}/devices", theirs[phone.instance_id])
    assert await alice.wait_texts(gid, 1) == ["who is there?"]
    assert seen(alice, gid, bob, phone) == [True, True]
    # It holds at Alice's device only.
    assert seen(bob, gid, phone) == [False]
    await confirm(bob, gid, "own-devices", mine)
    assert await bob.wait_texts(gid, 1) == ["who is there?"]
    assert seen(bob, gid, phone) == [True]


@pytest.mark.parametrize("how", ["left", "removed"])
async def test_a_message_still_waits_for_the_human_after_the_group_ended(
    group: GroupFixture, how: str
) -> None:
    """Bob's agent leaves, or Bob is removed, while a message waits because
    he compared codes with nobody. His agent gets it once he approves it, not
    before, a restart included."""
    (alice, bob), gid = await group(2)
    await gate(alice, [alice, bob], gid)
    await say(alice, gid, "for bob to decide")
    await bob.wait(lambda: inbox_pending(bob) == 1)
    if how == "left":
        await bob.leave(gid, scope="agent")
    else:
        await alice.remove_member(gid, bob.me)
    await bob.wait(lambda: status(bob, gid) == how)
    (held,) = bob.held_messages()
    assert (held["sender"], held["group_ended"]) == (alice.me, True)
    (told,) = bob.human_events(gid, "message_held")
    assert told["hold_id"] == held["hold_id"]
    await bob.stop()
    await bob.start()
    await bob.idle()
    assert texts(bob, gid) == []
    await bob.approve_message(held["hold_id"])
    assert await bob.wait_texts(gid, 1) == ["for bob to decide"]
    assert bob.held_messages() == []
