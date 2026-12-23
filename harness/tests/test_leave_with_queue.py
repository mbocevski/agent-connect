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


async def queue_offline_and_leave(
    group: GroupFixture, partition: Cut, heal: Cut, n: int
) -> tuple[list[Node], str]:
    """A group of ``n`` whose first member, the one to commit a leave, queues
    two messages while it is cut off; the last member leaves meanwhile, so
    the leave finds the messages queued once the first is back. Any member
    between them stays cut off: it would commit the leave in the first one's
    place once that one's time for it is over."""
    nodes, gid = await group(n)
    first, leaver = nodes[0], nodes[-1]
    for node in nodes[:-1]:
        await partition(node)
    await first.send(gid, {"text": "one"})
    await first.send(gid, {"text": "two"})
    assert await leaver.leave(gid) == {"status": "leaving"}
    await leaver.idle()
    await heal(first)
    return nodes, gid


def left(node: Node, gid: str) -> bool:
    return bool((node.group_info(gid) or {"status": "gone"})["status"] == "left")


async def test_messages_queued_before_a_leave_arrive_after_it(
    group: GroupFixture, partition: Cut, heal: Cut, cluster: Cluster
) -> None:
    (a, b, c), gid = await queue_offline_and_leave(group, partition, heal, 3)
    await c.wait(lambda: left(c, gid))
    await a.idle()
    await heal(b)
    assert await b.wait_texts(gid, 2) == ["one", "two"]
    # The node goes on sending, and nothing came twice.
    await a.send(gid, {"text": "three"})
    assert await b.wait_texts(gid, 3) == ["one", "two", "three"]
    assert c.adapter.texts(gid) == [], "it had left"
    assert a.human_events(gid, "send_failed") == []
    assert len((a.group_info(gid) or {})["members"]) == len(cluster.nodes) - 1


async def test_messages_nobody_is_left_to_receive_fail_and_are_told(
    group: GroupFixture, partition: Cut, heal: Cut
) -> None:
    (a, b), gid = await queue_offline_and_leave(group, partition, heal, 2)
    await b.wait(lambda: left(b, gid))
    await a.idle()
    await a.wait(lambda: len(a.human_events(gid, "send_failed")) == 2)
    failed = a.human_events(gid, "send_failed")
    assert [e["code"] for e in failed] == ["no_recipients"] * 2
    assert len({e["msg_id"] for e in failed}) == 2
    assert b.adapter.texts(gid) == []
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
