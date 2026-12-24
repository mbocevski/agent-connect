"""End-to-end scenarios: real relay, in-process daemons, recording adapters."""

from __future__ import annotations

import asyncio
import copy
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect.runtime.engine import REBUILD_WAIT_SECS
from agentconnect_harness.cluster import WAIT, Cluster, Node, advance_until
from agentconnect_harness.ids import named_id
from agentconnect_harness.proxy import RelayProxy

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Cut = Callable[[Node], Awaitable[None]]
Proxy = Callable[[Node], RelayProxy]
Frame = dict[str, Any]

pytestmark = pytest.mark.rust_wired


def _info(node: Node, gid: str) -> dict[str, Any]:
    """The group as ``node`` holds it."""
    info = node.group_info(gid)
    assert info is not None
    return info


async def _commit(node: Node, gid: str) -> None:
    """Have the human of ``node``, the owner or an admin, queue a commit: the
    floor pinned, or no longer pinned."""
    pinned = _info(node, gid)["policy"]["floor_pinned"]
    assert await node.change_policy(gid, {"floor_pinned": not pinned}) == "committing"


async def cluster_settle(*nodes: Node, gid: str, epoch: int) -> None:
    for n in nodes:
        await n.wait(lambda n=n: n.epoch(gid) >= epoch)
        await n.idle()


async def test_one_to_one_lifecycle(cluster: Cluster) -> None:
    a = await cluster.node("alice", auto_approve=False)
    b = await cluster.node("bob", serve_api=True)
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    invite = await a.create_invite(gid)
    meta = await b.api("POST", "/v0/invites/inspect", {"url": invite["url"]})
    assert meta["meta"]["group_name"] == "Trip"
    await b.accept_invite(invite["url"], "bob")
    await a.wait(lambda: len(a.approvals()) == 1)
    (pending,) = a.approvals()
    assert pending["display_name"] == "bob"
    await a.approve(pending["request_id"])
    await b.wait(lambda: b.has_group(gid))
    await cluster.settle(gid, 1)
    assert a.state(gid) == b.state(gid)

    await a.send(gid, {"text": "hi bob"})
    assert await b.wait_texts(gid, 1) == ["hi bob"]
    await b.send(gid, {"text": "hi alice"})
    assert await a.wait_texts(gid, 1) == ["hi alice"]
    (d,) = b.adapter.deliveries
    assert d.untrusted
    assert d.scope == "Plan the offsite"
    assert d.addressed_to_me
    assert d.sender.identity == a.me
    assert d.trust_state["members"] == 2

    assert await b.leave(gid) == {"status": "leaving"}
    await b.wait(lambda: _info(b, gid)["status"] == "left")
    await a.wait(lambda: len(_info(a, gid)["members"]) == 1)
    assert a.adapter.of_type("member_left")


async def test_five_member_group_exchanges_messages(group: GroupFixture) -> None:
    nodes, gid = await group(5)
    assert len({n.state(gid) for n in nodes}) == 1
    assert _info(nodes[0], gid)["policy"]["floor"] == "mention"
    for i, n in enumerate(nodes):
        await n.send(gid, {"text": f"from {i}"}, to=[nodes[(i + 1) % 5].me])
    for i, n in enumerate(nodes):
        texts = await n.wait_texts(gid, 4)
        assert sorted(texts) == sorted(f"from {j}" for j in range(5) if j != i)
        addressed = [d for d in n.adapter.deliveries if d.addressed_to_me]
        assert [d.body["text"] for d in addressed] == [f"from {(i - 1) % 5}"]


async def test_replicas_of_one_identity(group: GroupFixture) -> None:
    nodes, gid = await group(3, "replicas")
    info = _info(nodes[0], gid)
    assert len(info["members"]) == 1
    assert len(info["members"][0]["instances"]) == 3
    await nodes[1].send(gid, {"text": "replica"})
    assert await nodes[2].wait_texts(gid, 1) == ["replica"]


async def test_restart_mid_conversation_loses_nothing(
    group: GroupFixture, partition: Cut, heal: Cut
) -> None:
    (a, b), gid = await group(2)
    await a.send(gid, {"text": "one"})
    await b.wait_texts(gid, 1)
    await b.stop()
    for text in ("two", "three"):
        await a.send(gid, {"text": text})
    await a.idle()
    await b.start()
    assert await b.wait_texts(gid, 3) == ["one", "two", "three"]
    # Queued while cut off, then killed before it could send: the outbox
    # survives the restart.
    await partition(b)
    await b.send(gid, {"text": "queued"})
    await b.stop()
    b.proxy.heal()
    await b.start()
    assert await a.wait_texts(gid, 1) == ["queued"]
    assert a.state(gid) == b.state(gid)
    assert _info(b, gid)["status"] == "active"


async def test_epoch_conflict_resolves(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    await _make_admin(a, b, gid)
    await c.wait(lambda: c.epoch(gid) == a.epoch(gid))
    epoch = a.epoch(gid)
    # Both commit at the same epoch; the relay orders them and the loser
    # discards, processes the winner and rebuilds.
    assert await a.change_policy(gid, {"max_agent_turns": 7}) == "committing"
    await _commit(b, gid)
    await cluster_settle(a, b, c, gid=gid, epoch=epoch + 2)
    assert len({n.state(gid) for n in (a, b, c)}) == 1
    await c.send(gid, {"text": "after"}, to=["*"])
    assert await a.wait_texts(gid, 1) == ["after"]
    policy = _info(c, gid)["policy"]  # neither change was lost
    assert (policy["loop_guard"]["max_agent_turns"], policy["floor_pinned"]) == (7, True)


async def test_partition_and_heal_drains_in_order(
    group: GroupFixture, partition: Cut, heal: Cut
) -> None:
    (a, b), gid = await group(2)
    await partition(b)
    for i in range(5):
        await a.send(gid, {"text": f"in {i}"})
        await b.send(gid, {"text": f"out {i}"})
    await a.idle()
    assert b.adapter.texts(gid) == []
    await heal(b)
    assert await b.wait_texts(gid, 5) == [f"in {i}" for i in range(5)]
    assert await a.wait_texts(gid, 5) == [f"out {i}" for i in range(5)]


async def test_queue_overflow_marks_out_of_sync(cluster: Cluster, malicious_relay: Proxy) -> None:
    a, b = await cluster.node(), await cluster.node(serve_api=True)
    gid = await a.create_group("Harness", "Exercise the daemon")
    await cluster.invite(a, b, gid)
    await malicious_relay(b).inject(
        {"t": "queue_overflow", "group_id": gid, "msg_id": "AAAAAAAAAAAAAAAAAAAAAA", "epoch": 1}
    )
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("out_of_sync")))
    info = _info(b, gid)
    assert info["out_of_sync"]
    assert info["out_of_sync_reason"] == "queue_overflow"
    assert (await b.status())["out_of_sync"] == [gid]
    # Processing continues.
    await a.send(gid, {"text": "still here"})
    assert await b.wait_texts(gid, 1) == ["still here"]


async def test_routing_hint_mismatch_raises_relay_misbehaviour(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)
    malicious_relay(b).rewrite_routing(add=[a.mailbox])
    epoch = a.epoch(gid)
    await _commit(a, gid)
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    (alert,) = b.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "routing_mismatch"
    assert not a.adapter.of_type("relay_misbehaviour")


async def test_replayed_frames_are_ignored(group: GroupFixture, malicious_relay: Proxy) -> None:
    (a, b), gid = await group(2)
    await a.send(gid, {"text": "once"})
    await b.wait_texts(gid, 1)
    proxy = malicious_relay(b)
    acked: list[str] = []

    def acks(f: dict[str, Any]) -> list[dict[str, Any]]:
        if f.get("t") == "ack":
            acked.append(f["msg_id"])
        return [f]

    proxy.client_filters.append(acks)
    frame = proxy.last_delivered("application")
    await proxy.replay(frame)  # same msg_id: deduplicated
    renamed = {**frame, "env": {**frame["env"], "msg_id": named_id("renamed")}}
    await proxy.replay(renamed)  # new msg_id, same ciphertext: MLS rejects it
    await b.wait(lambda: named_id("renamed") in acked)
    # Refused, so its sender is unchecked: no row takes the key (SPEC 7.1).
    assert b.inbox_state(a.mailbox, named_id("renamed")) is None
    await a.send(gid, {"text": "twice"})
    assert await b.wait_texts(gid, 2) == ["once", "twice"]


async def test_fork_shows_as_differing_sas(group: GroupFixture, malicious_relay: Proxy) -> None:
    (a, b, c), gid = await group(3)
    malicious_relay(a).fork_own_commits()
    epoch = a.epoch(gid)
    await _commit(a, gid)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    assert b.epoch(gid) == c.epoch(gid) == epoch
    assert b.state(gid) == c.state(gid) != a.state(gid)


async def _make_admin(owner: Node, member: Node, gid: str) -> None:
    """The owner makes ``member`` an admin, whose human may commit too."""
    epoch = owner.epoch(gid)
    assert await owner.set_role(gid, member.me, "admin") == "committing"
    for n in (owner, member):
        await n.wait(lambda n=n: n.epoch(gid) == epoch + 1)
    await owner.idle()


def _built_again(node: Node) -> Callable[[], bool]:
    """Whether the node sent a second commit: the one before it was refused
    and discarded, and no winning commit came while the node waited for it."""
    sent: set[str] = set()

    def commits(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") == "send" and env.get("kind") == "commit":
            sent.add(env["msg_id"])
        return [frame]

    node.proxy.client_filters.append(commits)
    return lambda: len(sent) > 1


async def test_own_commit_lost_after_rebuild_marks_out_of_sync(
    cluster: Cluster, group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)
    built_again = _built_again(a)
    deliver_copy = malicious_relay(a).lose_next_commit_confirmation()
    await _commit(a, gid)
    await advance_until(cluster.advance, REBUILD_WAIT_SECS, built_again)
    await deliver_copy()
    await a.adapter.wait_for(lambda: bool(a.adapter.of_type("out_of_sync")))
    info = _info(a, gid)
    assert info["out_of_sync_reason"] == "own_commit_lost"
    # The relay really accepted the commit: b moved on.
    await b.wait(lambda: b.epoch(gid) == info["epoch"] + 1)


@pytest.mark.parametrize(
    ("code", "reported"),
    [("epoch_conflict", True), ("quota_exceeded", True), ("internal", False)],
)
async def test_an_own_commit_refused_after_its_delivery_is_finished(
    group: GroupFixture, malicious_relay: Proxy, code: str, reported: bool
) -> None:
    (a, b), gid = await group(2)
    epoch = a.epoch(gid)
    refuse = malicious_relay(a).refuse_next_delivered_commit(code)
    await _commit(a, gid)
    # The order under test: the fan-out copy merges the commit, then the refusal.
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await refuse()
    await a.idle()
    alerts = a.adapter.of_type("relay_misbehaviour")
    assert [(e.data["reason"], e.data["code"]) for e in alerts] == (
        [("refused_delivered_commit", code)] if reported else []
    )
    assert not a.adapter.of_type("commit_failed")
    assert _info(a, gid)["out_of_sync_reason"] is None
    # Nothing was built again, and the group still works both ways.
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    assert a.epoch(gid) == epoch + 1
    await a.send(gid, {"text": "from a"})
    assert await b.wait_texts(gid, 1) == ["from a"]
    await b.send(gid, {"text": "from b"})
    assert await a.wait_texts(gid, 1) == ["from b"]


async def test_a_late_accepted_for_a_delivered_commit_finishes_it_after_a_later_one(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """An honest order: the copy of an approval's Add, then another member's
    commit, and only then ``accepted``. The Add is still known to be merged."""
    a, b, d, gid, request_id = await _second_pending_join(cluster)
    await _make_admin(a, b, gid)
    epoch = a.epoch(gid)
    accept = malicious_relay(a).refuse_next_delivered_commit("accepted")
    await a.approve(request_id)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    await _commit(b, gid)
    await a.wait(lambda: a.epoch(gid) == epoch + 2)
    await accept()
    await d.wait(lambda: d.has_group(gid))
    await a.idle()
    assert _info(a, gid)["out_of_sync_reason"] is None
    assert not a.adapter.of_type("commit_failed")
    assert not a.adapter.of_type("relay_misbehaviour")
    await d.wait(lambda: d.epoch(gid) == epoch + 2)
    assert a.state(gid) == d.state(gid)


async def _pending_join(cluster: Cluster) -> tuple[Node, Node, str, str]:
    a = await cluster.node("alice", auto_approve=False)
    c = await cluster.node("carol")
    gid = await a.create_group("Trip", "Plan the offsite")
    await a.idle()
    invite = await a.create_invite(gid)
    await c.accept_invite(invite["url"], "carol")
    await a.wait(lambda: len(a.approvals()) == 1)
    (pending,) = a.approvals()
    return a, c, gid, str(pending["request_id"])


async def test_an_approved_join_refused_after_its_delivery_still_gets_its_welcome(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    a, c, gid, request_id = await _pending_join(cluster)
    epoch = a.epoch(gid)
    refuse = malicious_relay(a).refuse_next_delivered_commit()
    await a.approve(request_id)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await refuse()
    await c.wait(lambda: c.has_group(gid))
    await a.idle()
    (alert,) = a.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "refused_delivered_commit"
    assert not a.adapter.of_type("commit_failed")
    assert a.state(gid) == c.state(gid)
    await a.send(gid, {"text": "welcome"})
    assert await c.wait_texts(gid, 1) == ["welcome"]


async def test_an_approved_join_refused_before_its_delivery_marks_out_of_sync(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    a, c, gid, request_id = await _pending_join(cluster)
    built_again = _built_again(a)
    deliver_copy = malicious_relay(a).lose_next_commit_confirmation()
    await a.approve(request_id)
    await advance_until(cluster.advance, REBUILD_WAIT_SECS, built_again)
    await deliver_copy()
    await a.adapter.wait_for(lambda: bool(a.adapter.of_type("commit_failed")))
    assert _info(a, gid)["out_of_sync_reason"] == "own_commit_lost"
    assert not a.adapter.of_type("relay_misbehaviour")
    assert not c.has_group(gid)


class _DropsTheAdd:
    """A relay that withholds ``bob``'s next message of ``kind`` from the
    daemon and never lets the daemon's next commit reach the relay."""

    def __init__(self, relay: RelayProxy, bob: Node, kind: str) -> None:
        self.relay, self.bob, self.kind = relay, bob.mailbox, kind
        self.withheld: list[Frame] = []
        self.sends: list[Frame] = []  # of that commit
        self.welcomes: list[Frame] = []
        self.held, self.sent, self.resent = asyncio.Event(), asyncio.Event(), asyncio.Event()
        relay.server_filters.append(self._from_relay)

    def _from_relay(self, frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        theirs = frame.get("t") == "deliver" and env.get("sender") == self.bob
        if theirs and env.get("kind") == self.kind and not self.withheld:
            self.withheld.append(copy.deepcopy(frame))
            self.held.set()
            return []
        return [frame]

    def _to_relay(self, frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") != "send":
            return [frame]
        if env.get("kind") == "welcome_wrapped":
            self.welcomes.append(frame)
        first = not self.sends or env.get("msg_id") == self.sends[0]["msg_id"]
        if env.get("kind") == "commit" and first:
            self.sends.append(env)
            (self.resent if len(self.sends) > 1 else self.sent).set()
            return []
        return [frame]

    def drop_sends(self) -> None:
        self.relay.client_filters.append(self._to_relay)

    async def relabel(self, mailbox: str) -> str:
        """Deliver the withheld message as the dropped commit's: its msg_id."""
        msg_id = str(self.sends[0]["msg_id"])
        frame = self.withheld[0]
        frame["env"] = {**frame["env"], "sender": mailbox, "msg_id": msg_id}
        await self.relay.inject(frame)
        return msg_id


async def _second_pending_join(cluster: Cluster) -> tuple[Node, Node, Node, str, str]:
    """alice and bob in a group, and dave waiting for alice's approval."""
    a, b, gid, request_id = await _pending_join(cluster)
    await a.approve(request_id)
    await b.wait(lambda: b.has_group(gid))
    await a.idle()
    d = await cluster.node("dave")
    invite = await a.create_invite(gid)
    await d.accept_invite(invite["url"], "dave")
    await a.wait(lambda: len(a.approvals()) == 1)
    return a, b, d, gid, str(a.approvals()[0]["request_id"])


@pytest.mark.parametrize("answer", ["rate_limited", "quota_exceeded", "accepted"])
@pytest.mark.parametrize("relabelled", ["application", "commit"])
async def test_a_message_relabelled_as_the_pending_commit_doesnt_confirm_it(
    cluster: Cluster,
    malicious_relay: Proxy,
    relabelled: str,
    answer: str,
) -> None:
    """The relay drops an approval's Add, delivers another member's genuine
    message under the daemon's mailbox and the Add's ``msg_id``, then refuses
    the Add or claims to have accepted it. The relabelled message is refused
    (SPEC 7.1) and takes no key; after a refusal the Add never merged and no
    Welcome goes out."""
    a, b, d, gid, request_id = await _second_pending_join(cluster)
    await _make_admin(a, b, gid)
    relay = _DropsTheAdd(malicious_relay(a), b, relabelled)
    if relabelled == "commit":
        await _commit(b, gid)
    else:
        await b.send(gid, {"text": "from bob"})
    await asyncio.wait_for(relay.held.wait(), WAIT)
    relay.drop_sends()
    await a.approve(request_id)
    await asyncio.wait_for(relay.sent.wait(), WAIT)
    msg_id = await relay.relabel(a.mailbox)
    # Refused (SPEC 7.1): the core checked its sender, so the key the
    # dropped commit's own copy would be recorded under stays free.
    await a.adapter.wait_for(
        lambda: any(
            e.data.get("reason") == "sender_mismatch"
            for e in a.adapter.of_type("relay_misbehaviour")
        )
    )
    assert a.inbox_state(a.mailbox, msg_id) is None
    if answer == "accepted":
        # With the relabel refused, what is left is a relay that says
        # `accepted` for a commit it withheld: this member merges it and the
        # others never see it. That is a fork, which freshness (ADR-009) and
        # SAS detect; nothing here prevents it.
        await relay.relay.inject({"t": "accepted", "msg_id": msg_id})
        await a.wait(lambda: a.inbox_state(a.mailbox, msg_id) == "done")
        return
    error = {"t": "error", "msg_id": msg_id, "code": answer, "detail": "forged"}
    await relay.relay.inject(error)

    if answer == "rate_limited":
        # The retry path: the same bytes again, not "it landed".
        await advance_until(cluster.advance, 120, relay.resent.is_set)
        assert not a.adapter.of_type("commit_failed")
    else:
        await a.adapter.wait_for(lambda: bool(a.adapter.of_type("commit_failed")))
        if relabelled == "application":  # else bob's commit is missing here
            # Its commit is gone from the core too, which now builds another.
            epoch = a.epoch(gid)
            await _commit(a, gid)
            await a.wait(lambda: a.epoch(gid) == epoch + 1)
    assert not relay.welcomes
    assert not d.has_group(gid)
    reasons = [e.data["reason"] for e in a.adapter.of_type("relay_misbehaviour")]
    assert "refused_delivered_commit" not in reasons
