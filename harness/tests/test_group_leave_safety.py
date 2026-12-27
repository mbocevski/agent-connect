"""Leaves under a stale view, an out-of-sync group, racing commits and
removals (docs/groups.md): the leave timeout never deletes the owner's only
instance, acts only once the runtime has caught up with the relay, and every
member, the leaver included, reports what the commit says."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import WAIT, Cluster, Node, advance_until, converged, status
from agentconnect_harness.limits import (
    LEAVE_COMMIT_GRACE_SECS,
    UPDATE_AFTER_SECS,
)
from agentconnect_harness.proxy import Frame, RelayProxy
from agentconnect_harness.rust_node import ApiCallError

Advance = Callable[[float], Awaitable[None]]
Cut = Callable[[Node], Awaitable[None]]
Proxy = Callable[[Node], RelayProxy]

LEAVE_TIMEOUT = 3600  # the lowest groups.leave_timeout_secs


async def until(predicate: Callable[[], bool]) -> None:
    """Poll what no runtime announces (a proxy filter's record), yielding
    to the loop: a node's wait wakes only on the runtimes' change pulses."""

    async def loop() -> None:
        while not predicate():  # noqa: ASYNC110 - nothing to wait on
            await asyncio.sleep(0.001)

    await asyncio.wait_for(loop(), WAIT)


def data(node: Node, kind: str) -> list[dict[str, Any]]:
    return [e.data for e in node.adapter.unique_events() if e.type == kind]


def view(node: Node, gid: str) -> dict[str, Any]:
    """The group as ``node`` holds it: it must hold it."""
    info = node.group_info(gid)
    assert info is not None
    return info


def owner(node: Node, gid: str) -> str:
    return str(view(node, gid)["policy"]["owner"])


def instance_of(node: Node, gid: str) -> str:
    """``node``'s own instance id, as its view of the group names it."""
    return next(
        str(i["instance_id"])
        for m in view(node, gid)["members"]
        for i in m["instances"]
        if i["self"]
    )


def proposal(env: dict[str, Any]) -> bool:
    return bool(env.get("kind") == "proposal")


def sent(proxy: RelayProxy, kind: str) -> list[str]:
    """The ``msg_id`` of each envelope of ``kind`` the node sends from now on,
    once each however often it is sent."""
    ids: list[str] = []

    def record(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") == "send" and env.get("kind") == kind and env["msg_id"] not in ids:
            ids.append(str(env["msg_id"]))
        return [frame]

    proxy.client_filters.insert(0, record)
    return ids


def hold_first_proposal(held: list[Frame]) -> Callable[[Frame], list[Frame]]:
    def hold(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") == "deliver" and proposal(env) and not held:
            held.append(frame)
            return []
        return [frame]

    return hold


async def build(cluster: Cluster, n: int, **overrides: Any) -> tuple[list[Node], str]:
    first = await cluster.node(**overrides)
    gid = await first.create_group("Leaves", "Leaves under a stale view")
    await first.idle()
    nodes = [first]
    for _ in range(n - 1):
        joiner = await cluster.node(**overrides)
        await cluster.invite(first, joiner, gid)
        nodes.append(joiner)
    return nodes, gid


def texts(node: Node) -> list[str]:
    return [d.body["text"] for d in node.adapter.deliveries if d.kind == "a2a.message"]


async def test_a_leavers_agent_has_nothing_more_to_do_with_the_group(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """Nobody commits b's leave, so it stays a member for days: its agent gets
    no more messages, none is reported as lost, and its sends are refused."""
    (a, b, c), gid = await build(cluster, 3)
    for n in (a, c):  # they don't learn of the leave
        malicious_relay(n).drop_deliveries(proposal)
    await a.send(gid, {"text": "before"})
    await b.wait(lambda: texts(b) == ["before"])
    assert (await b.leave(gid))["status"] == "leaving"
    await b.idle()
    before = [e.type for e in b.adapter.unique_events()]
    await a.send(gid, {"text": "after"})
    await c.wait(lambda: texts(c)[-1:] == ["after"])
    await b.idle()
    assert texts(b) == ["before"]
    assert [e.type for e in b.adapter.unique_events()] == before
    with pytest.raises(ApiCallError) as refused:
        await b.send(gid, {"text": "from the leaver"})
    assert (refused.value.status, refused.value.code) == (409, "leaving")


async def test_an_offline_leaver_handed_ownership_keeps_its_state(
    cluster: Cluster, advance: Advance, malicious_relay: Proxy, partition: Cut, heal: Cut
) -> None:
    """Its laptop sleeps through the leave timeout while the owner hands it
    the group: it wakes up past the deadline, catches up, finds itself the
    owner, and keeps its state."""
    (a, b, c), gid = await build(cluster, 3, groups_leave_timeout_secs=LEAVE_TIMEOUT)
    for n in (a, c):  # nobody stores b's leave, so the owner may hand b the group
        malicious_relay(n).drop_deliveries(proposal)
    assert (await b.leave(gid))["status"] == "leaving"
    await b.idle()
    await partition(b)
    await a.transfer_ownership(gid, b.me, keep_admin=False)
    await c.wait(lambda: owner(c, gid) == b.me)
    await advance(LEAVE_TIMEOUT + 60)  # past the deadline, still asleep
    assert status(b, gid) == "active"
    await heal(b)
    await b.wait(lambda: owner(b, gid) == b.me)
    await b.wait(lambda: any(d["timed_out"] for d in data(b, "leave_blocked")))
    assert status(b, gid) == "active"
    assert data(b, "left") == []
    await converged([a, b, c], gid)


async def test_an_offline_kept_owner_instance_never_times_out(
    cluster: Cluster, advance: Advance, malicious_relay: Proxy, partition: Cut, heal: Cut
) -> None:
    """The lowest owner instance leaves and sleeps; its sibling's leave is
    committed meanwhile, so it is the owner's only instance. It never saw
    that, but as an instance of the owner its leave never times out."""
    a1 = await cluster.node("owner", groups_leave_timeout_secs=LEAVE_TIMEOUT)
    gid = await a1.create_group("Owners", "Kept owner instance offline")
    await a1.idle()
    a2 = await cluster.node(
        "replica",
        identity_of=a1,
        groups_leave_timeout_secs=LEAVE_TIMEOUT,
    )
    await cluster.invite(a1, a2, gid)
    b = await cluster.node("member", groups_leave_timeout_secs=LEAVE_TIMEOUT)
    await cluster.invite(a1, b, gid)
    held: list[Frame] = []
    malicious_relay(a2).drop_deliveries(proposal)  # a2 never sees a1's leave
    malicious_relay(b).server_filters.append(hold_first_proposal(held))
    assert (await a1.leave(gid))["status"] == "leaving"
    await a1.idle()
    await until(lambda: bool(held))
    await partition(a1)
    assert (await a2.leave(gid))["status"] == "leaving"
    await b.wait(lambda: len(view(b, gid)["pending_leaves"]) == 1)
    await malicious_relay(b).inject(held[0])
    # Handled before the clock moves: the leaves' grace starts again with it.
    await b.wait(lambda: len(data(b, "member_leaving")) == 2)
    await b.idle()
    pending = [m["instance_id"] for m in view(b, gid)["pending_leaves"]]
    assert pending == [instance_of(a2, gid)]  # b stored both and keeps a1
    await advance(LEAVE_COMMIT_GRACE_SECS)
    await a2.wait(lambda: status(a2, gid) == "left")
    await b.idle()  # an hour's jump would cut the commit's confirmation short
    await advance(LEAVE_TIMEOUT)
    await a1.wait(lambda: any(d["timed_out"] for d in data(a1, "leave_blocked")))
    assert status(a1, gid) == "active"
    await heal(a1)
    await converged([a1, b], gid)
    assert data(a1, "left") == []
    assert view(a1, gid)["leaving"]["blocked"] is True


async def test_a_sleeping_leaver_times_out_only_once_it_caught_up(
    cluster: Cluster, advance: Advance, malicious_relay: Proxy, partition: Cut, heal: Cut
) -> None:
    (a, b, c), gid = await build(cluster, 3, groups_leave_timeout_secs=LEAVE_TIMEOUT)
    for n in (a, b):
        malicious_relay(n).drop_deliveries(proposal)
    await c.leave(gid)
    await c.idle()
    await partition(c)
    await advance(LEAVE_TIMEOUT + 60)
    assert status(c, gid) == "active"  # offline: its view may be stale
    await heal(c)
    await c.wait(lambda: status(c, gid) == "left")
    assert data(c, "left") == [{"confirmed": False}]


async def test_an_out_of_sync_group_does_not_retry_a_leave_commit(
    cluster: Cluster, advance: Advance, malicious_relay: Proxy
) -> None:
    (a, b, c), gid = await cluster.group(3)
    malicious_relay(b).drop_deliveries(proposal)
    # The relay says it dropped control messages of a's.
    await malicious_relay(a).inject(
        {"t": "queue_overflow", "group_id": gid, "msg_id": "A" * 22, "epoch": a.epoch(gid)}
    )
    await a.wait(lambda: view(a, gid)["out_of_sync"])
    commits = sent(malicious_relay(a), "commit")
    await c.leave(gid)
    await a.wait(lambda: len(view(a, gid)["pending_leaves"]) == 1)
    await a.idle()
    for _ in range(5):
        await advance(LEAVE_COMMIT_GRACE_SECS)
        await a.idle()
    assert data(a, "commit_failed") == []
    assert commits == []


async def test_a_leave_goes_before_a_due_update(
    cluster: Cluster, advance: Advance, malicious_relay: Proxy
) -> None:
    """The leaver's key is due to be renewed with its next message, the
    notice: it leaves without that, and every member reports the leave once."""
    (a, b, c), gid = await cluster.group(3)
    c.advance_alone(UPDATE_AFTER_SECS)
    epoch = c.epoch(gid)
    commits, proposals = sent(malicious_relay(c), "commit"), sent(malicious_relay(c), "proposal")
    await c.leave(gid)
    await c.wait(lambda: status(c, gid) == "left")
    await converged([a, b], gid)
    assert (len(commits), len(proposals)) == (0, 1)
    assert a.epoch(gid) == epoch + 1, "the leave alone"
    for n in (a, b):
        assert len(data(n, "member_leaving")) == 1


async def test_a_leave_proposes_once_behind_an_update_that_was_sent(
    cluster: Cluster, advance: Advance, malicious_relay: Proxy
) -> None:
    """The leaver's Update is with the relay, and unanswered, when it asks to
    leave: the leave waits for it and is proposed once, in the new epoch."""
    (a, b, c), gid = await cluster.group(3)
    c.advance_alone(UPDATE_AFTER_SECS)  # c's next send renews its leaf first
    epoch = c.epoch(gid)
    relay = malicious_relay(c)
    commits, proposals = sent(relay, "commit"), sent(relay, "proposal")
    relay.drop_deliveries(lambda env: env.get("kind") == "commit" and env["msg_id"] in commits)
    answer = relay.refuse_next_delivered_commit("accepted")
    await c.send(gid, {"text": "one more thing"})
    await until(lambda: bool(commits))
    await c.leave(gid)
    assert (c.epoch(gid), proposals) == (epoch, []), "it waits for the answer"
    await answer()
    await c.wait(lambda: status(c, gid) == "left")
    await converged([a, b], gid)
    assert (len(commits), len(proposals)) == (1, 1)
    assert a.epoch(gid) == epoch + 2, "the Update, then the leave"
    for n in (a, b):
        assert len(data(n, "member_leaving")) == 1


async def test_a_leave_proposes_once_when_a_commit_lands_first(
    cluster: Cluster, advance: Advance, malicious_relay: Proxy
) -> None:
    (a, b, c), gid = await cluster.group(3)
    # The notice can't go out yet, so the proposal row waits behind it.
    malicious_relay(c).fail_next("send", "rate_limited", kind="application")
    notices = sent(malicious_relay(c), "application")
    proposals = sent(malicious_relay(c), "proposal")
    epoch = c.epoch(gid)
    await c.leave(gid)
    await until(lambda: bool(notices))
    assert await a.change_policy(gid, {"max_agent_turns": 7}) == "committing"
    await c.wait(lambda: c.epoch(gid) == epoch + 1)
    assert proposals == [], "it waits behind the notice"
    await advance_until(advance, 1, lambda: status(c, gid) == "left")
    await converged([a, b], gid)
    assert len(proposals) == 1
    for n in (a, b):
        assert len(data(n, "member_leaving")) == 1


async def test_a_removal_racing_a_leave_is_a_removal_for_the_leaver_too(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    (a, b, c), gid = await cluster.group(3)
    for n in (a, b):
        malicious_relay(n).drop_deliveries(proposal)
    await c.leave(gid)
    await c.idle()
    await a.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    assert data(c, "removed") == [{"by": a.me}]
    assert data(c, "left") == []
    await b.wait(lambda: bool(data(b, "member_removed")))
    assert data(b, "member_left") == []


async def test_a_leaver_is_never_the_one_to_commit_leaves(
    cluster: Cluster, advance: Advance, malicious_relay: Proxy
) -> None:
    """The lowest leaf has just asked to leave when another member's leave
    arrives: it doesn't build a commit the core would refuse."""
    a = await cluster.node("owner")
    gid = await a.create_group("Leaves", "The lowest leaf leaves")
    await a.idle()
    a2 = await cluster.node("replica", identity_of=a)
    await cluster.invite(a, a2, gid)
    c = await cluster.node("member")
    await cluster.invite(a, c, gid)
    held: list[Frame] = []
    malicious_relay(a).server_filters.append(hold_first_proposal(held))
    await c.leave(gid)
    await until(lambda: bool(held))
    await a.leave(gid)
    await malicious_relay(a).inject(held[0])
    await a.idle()
    await advance(LEAVE_COMMIT_GRACE_SECS)
    # The replica commits, and may hear of a leave after the clock has moved:
    # move it until both are out.
    await advance_until(
        advance,
        LEAVE_COMMIT_GRACE_SECS,
        lambda: status(a, gid) == "left" and status(c, gid) == "left",
    )
    assert data(a, "commit_failed") == []
    # a's replica hears of the leave from the relay, on its own connection.
    await a2.wait(lambda: {"identity": c.me, "by": a.me} in data(a2, "member_left"))


async def test_a_commit_during_the_proposal_send_still_ends_the_leave(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """A commit lands while the leave proposal waits for the relay's
    `accepted`: that proposal is for the epoch that ended, so the leaver
    proposes again in the new one, and the leave completes with no other
    commit and no timeout."""
    (a, b, c), gid = await cluster.group(3)
    dropped = {"a": 0, "b": 0}
    for name, n in (("a", a), ("b", b)):

        def drop_first(frame: Frame, name: str = name) -> list[Frame]:
            env = frame.get("env") or {}
            if frame.get("t") == "deliver" and proposal(env) and not dropped[name]:
                dropped[name] += 1  # it arrives after the commit: stale
                return []
            return [frame]

        malicious_relay(n).server_filters.append(drop_first)
    sent: list[str] = []
    held: list[Frame] = []

    def watch(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") == "send" and proposal(env):
            sent.append(str(env["msg_id"]))
        return [frame]

    def hold_accept(frame: Frame) -> list[Frame]:
        if frame.get("t") == "accepted" and frame.get("msg_id") in sent and not held:
            held.append(frame)
            return []
        return [frame]

    malicious_relay(c).client_filters.append(watch)
    malicious_relay(c).server_filters.append(hold_accept)
    await c.leave(gid)
    await until(lambda: bool(held))
    epoch = c.epoch(gid)
    assert await a.change_policy(gid, {"max_agent_turns": 7}) == "committing"
    await c.wait(lambda: c.epoch(gid) == epoch + 1)
    await malicious_relay(c).inject(held[0])
    await c.wait(lambda: status(c, gid) == "left")
    await converged([a, b], gid)
    assert len(sent) == 2  # one proposal per epoch
    for n in (a, b):
        assert data(n, "member_left") == [{"identity": c.me, "by": a.me}]
        assert len(data(n, "member_leaving")) == 1  # the first one was dropped
