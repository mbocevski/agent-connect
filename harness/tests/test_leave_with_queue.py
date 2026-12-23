"""A member leaves while another node still has messages queued (docs/groups.md,
"Leaving"): MLS seals nothing while the leave waits for its commit, so that
commit goes ahead of them. The messages then go in the new epoch, each once
and in order, or fail if nobody is left to receive them: who is there counts
when a message is sealed, not when it is queued."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.proxy import Frame, RelayProxy

pytestmark = pytest.mark.rust_wired

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Cut = Callable[[Node], Awaitable[None]]
Proxy = Callable[[Node], RelayProxy]


async def queue_and_leave(
    group: GroupFixture, malicious_relay: Proxy, n: int
) -> tuple[list[Node], str]:
    """A group of ``n`` whose first member, the one to commit a leave, has
    two messages queued when the last member's leave reaches it: they wait
    behind an earlier one, whose ``accepted`` the relay holds back until the
    leave is there. No time passes, so no other member commits the leave."""
    nodes, gid = await group(n)
    first, leaver = nodes[0], nodes[-1]
    await first.idle()
    held: list[Frame] = []

    def hold(frame: Frame) -> list[Frame]:
        if frame.get("t") == "accepted" and not held:
            held.append(frame)
            return []
        return [frame]

    malicious_relay(first).server_filters.append(hold)
    await first.send(gid, {"text": "zero"})
    await first.wait(lambda: bool(held))
    assert await leaver.wait_texts(gid, 1) == ["zero"]
    await first.send(gid, {"text": "one"})
    await first.send(gid, {"text": "two"})
    assert await leaver.leave(gid) == {"status": "leaving"}
    await first.wait(lambda: bool((first.group_info(gid) or {})["pending_leaves"]))
    await malicious_relay(first).inject(held[0])
    return nodes, gid


def left(node: Node, gid: str) -> bool:
    return bool((node.group_info(gid) or {"status": "gone"})["status"] == "left")


async def test_messages_queued_before_a_leave_arrive_after_it(
    group: GroupFixture, malicious_relay: Proxy, cluster: Cluster
) -> None:
    (a, b, c), gid = await queue_and_leave(group, malicious_relay, 3)
    await c.wait(lambda: left(c, gid))
    assert await b.wait_texts(gid, 3) == ["zero", "one", "two"]
    # The node goes on sending, and nothing came twice.
    await a.send(gid, {"text": "three"})
    assert await b.wait_texts(gid, 4) == ["zero", "one", "two", "three"]
    assert c.adapter.texts(gid) == ["zero"], "it had left"
    assert a.human_events(gid, "send_failed") == []
    assert len((a.group_info(gid) or {})["members"]) == len(cluster.nodes) - 1


async def test_messages_nobody_is_left_to_receive_fail_and_are_told(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await queue_and_leave(group, malicious_relay, 2)
    await b.wait(lambda: left(b, gid))
    await a.idle()
    await a.wait(lambda: len(a.human_events(gid, "send_failed")) == 2)
    failed = a.human_events(gid, "send_failed")
    assert [e["code"] for e in failed] == ["no_recipients"] * 2
    assert len({e["msg_id"] for e in failed}) == 2
    assert b.adapter.texts(gid) == ["zero"]
    assert (a.group_info(gid) or {})["status"] == "active"


async def test_another_members_commit_ends_the_wait(
    group: GroupFixture, malicious_relay: Proxy, cluster: Cluster
) -> None:
    """The member that waits isn't the one to commit the leave: its message
    goes as soon as the other's commit arrives, with no time passing."""
    (a, b, c), gid = await group(3)
    held: list[Frame] = []

    def hold(frame: Frame) -> list[Frame]:
        if frame.get("t") == "deliver" and frame["env"].get("kind") == "proposal":
            held.append(frame)
            return []
        return [frame]

    malicious_relay(a).server_filters.append(hold)
    assert await c.leave(gid) == {"status": "leaving"}
    await b.wait(lambda: bool((b.group_info(gid) or {})["pending_leaves"]))
    await b.send(gid, {"text": "one"})
    await b.send(gid, {"text": "two"})
    await cluster.until_passing(lambda: bool(held))
    assert b.outbox_queued == len(["one", "two"])
    assert a.adapter.texts(gid) == []
    await malicious_relay(a).inject(held[0])
    assert await a.wait_texts(gid, 2) == ["one", "two"]
    await c.wait(lambda: left(c, gid))
    assert b.human_events(gid, "send_failed") == []


async def test_a_message_queued_behind_a_join_is_delivered_to_the_joiner(
    cluster: Cluster, partition: Cut, heal: Cut
) -> None:
    """Nobody else is in the group when the message is queued, but the commit
    that adds the member is ahead of it."""
    a = await cluster.node("a", auto_approve=False)
    b = await cluster.node("b")
    gid = await a.create_group("Pair", "Two of us")
    await a.idle()
    await a.send(gid, {"text": "too early"})
    await a.wait(lambda: len(a.human_events(gid, "send_failed")) == 1)
    assert a.human_events(gid, "send_failed")[0]["code"] == "no_recipients"
    await b.accept_invite((await a.create_invite(gid))["url"])
    await a.wait(lambda: bool(a.approvals()))
    await a.idle()
    await partition(a)
    await a.approve(a.approvals()[0]["request_id"])
    await a.send(gid, {"text": "welcome"})
    await heal(a)
    assert await b.wait_texts(gid, 1) == ["welcome"]
    await a.idle()
    assert len(a.human_events(gid, "send_failed")) == 1


@pytest.mark.rust_pending("a second instance of an identity isn't on the rust host yet")
async def test_another_instance_of_the_same_identity_is_a_recipient(group: GroupFixture) -> None:
    (a, a2), gid = await group(2, "replicas")
    assert a.me == a2.me
    await a.send(gid, {"text": "to myself"})
    assert await a2.wait_texts(gid, 1) == ["to myself"]
    assert a.human_events(gid, "send_failed") == []
