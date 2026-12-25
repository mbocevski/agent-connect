"""Crash consistency (ADR-004): a failure or a crash at every step boundary
of a received message, an own commit's confirmation, a Welcome and an
invite's registration, in the core and in the runtime, loses nothing and
does nothing twice, and the group converges.

``raise`` fails the step, which the node retries; ``crash`` cuts the node
off there, and it is started again (``agentconnect_harness.crash``). A
message can reach the agent again after a crash, under the same id: it
counts once."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest

import agentconnect_core as ac
from agentconnect.keystore import FileKeystore
from agentconnect_harness.cluster import (
    WAIT,
    Cluster,
    Node,
    advance_until,
    converged,
    core_of,
    status,
)
from agentconnect_harness.crash import (
    Advance,
    arm,
    confirmed_by_the_answer_only,
    cut_off,
    data,
    fired,
    holder,
    info,
    members,
    moderated_by,
    nothing_left,
    retried,
    started,
    until,
)
from agentconnect_harness.limits import APP_HOLD_SECS
from agentconnect_harness.proxy import Frame, RelayProxy, UnrevokableRest
from agentconnect_harness.stored import dump

Proxy = Callable[[Node], RelayProxy]
Cut = Callable[[Node], Awaitable[None]]

STEPS = ("before_core", "after_core", "in_tx", "after_tx", "after_consume")
MODES = ("raise", "crash")


def points(path: str, *core: str) -> list[tuple[str, str]]:
    """Every step of ``path`` and these points of the core, each failing and
    crashing."""
    names = [f"{path}.{s}" for s in STEPS] + [f"core.{p}" for p in core]
    return [(name, mode) for name in names for mode in MODES]


async def recovered(
    node: Node, advance: Advance, point: str, mode: str, done: Callable[[], bool]
) -> None:
    """``node`` failed or crashed at ``point``: its retry, or a new start,
    gets it to ``done``."""
    if mode == "crash":
        await cut_off(node, point)
        await node.wait(done)
        return
    await until(lambda: fired(node, point))
    # Done, and nothing of it waits for another retry.
    await retried(node, advance, lambda: done() and not node.outbox_queued)


def texts(node: Node, gid: str) -> list[str]:
    """What the agent was handed in the group, each message once."""
    first = {d.msg_id: d for d in reversed(node.adapter.deliveries)}
    seen = [d for d in node.adapter.deliveries if first[d.msg_id] is d]
    return [str(d.body["text"]) for d in seen if d.kind == "a2a.message" and d.group_id == gid]


async def exactly(node: Node, gid: str, expected: list[str]) -> None:
    await node.adapter.wait_for(lambda: len(texts(node, gid)) >= len(expected), WAIT)
    await node.idle()
    assert texts(node, gid) == expected


async def commit(node: Node, gid: str, turns: int) -> None:
    """A commit of ``node``, the owner, that changes nothing here."""
    assert await node.change_policy(gid, {"max_agent_turns": turns}) == "committing"


@pytest.mark.parametrize(
    ("point", "mode"),
    points(
        "receive",
        "process.before_mls",
        "process.after_mls",
        "process.before_commit",
        "consume.before_commit",
    ),
)
async def test_an_application_message_is_delivered_exactly_once(
    cluster: Cluster, advance: Advance, point: str, mode: str
) -> None:
    (a, b), gid = await members(cluster, 2)
    arm(b, point, mode)
    await a.send(gid, {"text": "one"})
    await recovered(b, advance, point, mode, lambda: "one" in texts(b, gid))
    # The next one is read after the retry of the first is through.
    await a.send(gid, {"text": "two"})
    await retried(b, advance, lambda: "two" in texts(b, gid))
    await exactly(b, gid, ["one", "two"])
    await converged([a, b], gid)
    await nothing_left(b)
    inbox = [r for r in dump(b.data_dir, ["inbox"])["inbox"] if r["group_id"] == gid]
    assert [r for r in inbox if r["state"] == "pending"] == []


async def test_a_recorded_message_is_retried_until_its_entry_is_consumed(
    cluster: Cluster, advance: Advance
) -> None:
    """The retry finds the message recorded, so only its journal entry is
    left to consume: when that fails too, there is another retry."""
    (a, b), gid = await members(cluster, 2)
    arm(b, "receive.after_tx", "raise")
    arm(b, "core.consume.before_commit", "raise")
    await a.send(gid, {"text": "one"})
    await until(lambda: fired(b, "receive.after_tx"))
    await retried(b, advance, lambda: fired(b, "core.consume.before_commit"))
    # Read after the first is through, whichever way it went.
    await a.send(gid, {"text": "two"})
    await retried(b, advance, lambda: "two" in texts(b, gid))
    await exactly(b, gid, ["one", "two"])
    await nothing_left(b)


@pytest.mark.parametrize("then", ["reconnect", "restart"])
async def test_an_entry_that_cant_be_consumed_holds_up_nobody_for_good(
    cluster: Cluster, advance: Advance, then: str
) -> None:
    """Every try to consume a message's entry fails, as on a full disk: the
    message is given up for now, unacked, the human is told, and the message
    after it goes on. A reconnect or a restart consumes the entry."""
    tries, point = 8, "core.consume.before_commit"
    (a, b), gid = await members(cluster, 2)
    acked: list[str] = []

    def acks(frame: Frame) -> list[Frame]:
        if frame.get("t") == "ack":
            acked.append(frame["msg_id"])
        return [frame]

    b.proxy.client_filters.append(acks)

    def failures() -> int:
        return started(b)._node_failpoints_fired_for_testing().count(point)

    def failed() -> list[dict[str, Any]]:
        page = b.api_now("GET", "/v0/events?after=0") or {"events": []}
        return [e for e in page["events"] if e["type"] == "processing_failed"]

    arm(b, point, "raise")
    one = await a.send(gid, {"text": "one"})
    await a.send(gid, {"text": "two"})
    for n in range(1, tries + 1):
        await until(lambda n=n: failures() == n)
        assert one not in acked
        if n < tries:
            arm(b, point, "raise")  # for the next try, which waits for the clock
            async with asyncio.timeout(WAIT):
                while failures() == n:
                    wake = started(b)._next_wake_for_testing()
                    if wake is not None:
                        await advance(wake + 0.001)
                    await asyncio.sleep(0.005)
    # Given up. The next message is handled on the same connection.
    await b.wait(lambda: "two" in texts(b, gid))
    await until(lambda: [e["data"]["reason"] for e in failed()] == ["StorageError"])
    assert one not in acked
    if then == "restart":
        await b.restart()
        await until(lambda: one in acked)
    else:
        await retried(b, advance, lambda: one in acked)
    await exactly(b, gid, ["one", "two"])
    await nothing_left(b)


@pytest.mark.parametrize(
    ("point", "mode"),
    [(f"receive.{s}", "crash") for s in STEPS]
    + [
        ("receive.in_tx", "raise"),
        ("core.process.after_merge", "raise"),
        ("core.process.after_merge", "crash"),
    ],
)
async def test_another_members_commit_is_merged_and_recorded_once(
    cluster: Cluster, advance: Advance, point: str, mode: str
) -> None:
    (a, b, c), gid = await members(cluster, 3)
    epoch = b.epoch(gid)
    arm(b, point, mode)
    await commit(a, gid, 10)
    await a.idle()  # its commit is answered: b's retry moves the clock
    await recovered(
        b,
        advance,
        point,
        mode,
        lambda: epoch + 1 in [e["epoch"] for e in data(b, gid, "epoch_changed")],
    )
    await converged([a, b, c], gid)
    assert b.epoch(gid) == epoch + 1
    assert [e["epoch"] for e in data(b, gid, "epoch_changed")].count(epoch + 1) == 1
    await a.send(gid, {"text": "after"})
    await exactly(b, gid, ["after"])
    await nothing_left(b)


@pytest.mark.parametrize(
    ("point", "mode"),
    points("confirm") + [(f"core.confirm.{p}", "crash") for p in ("after_merge", "before_commit")],
)
async def test_an_own_commit_is_confirmed_once(
    cluster: Cluster, advance: Advance, point: str, mode: str
) -> None:
    (a, b), gid = await members(cluster, 2)
    epoch = a.epoch(gid)
    confirmed_by_the_answer_only(a)
    arm(a, point, mode)
    await commit(a, gid, 10)
    await recovered(a, advance, point, mode, lambda: a.epoch(gid) == epoch + 1)
    await converged([a, b], gid)
    assert a.epoch(gid) == epoch + 1
    assert [e["epoch"] for e in data(a, gid, "epoch_changed")].count(epoch + 1) == 1
    assert data(a, gid, "commit_failed") == []
    await b.send(gid, {"text": "still here"})
    await retried(a, advance, lambda: bool(texts(a, gid)))
    await exactly(a, gid, ["still here"])
    await nothing_left(a)


@pytest.mark.parametrize(
    ("point", "mode"),
    points("welcome", "join.after_stage", "join.before_commit", "consume.before_commit"),
)
async def test_a_welcome_joins_once(
    cluster: Cluster, advance: Advance, point: str, mode: str
) -> None:
    (a,), gid = await members(cluster, 1)
    c = await cluster.node("c", python_adapter=True)
    arm(c, point, mode)
    invite = await a.create_invite(gid)
    await c.accept_invite(invite["url"])
    await recovered(c, advance, point, mode, lambda: status(c, gid) == "active")
    await converged([a, c], gid)
    assert len(data(c, gid, "joined")) == 1
    await a.send(gid, {"text": "welcome"})
    await retried(c, advance, lambda: bool(texts(c, gid)))
    await exactly(c, gid, ["welcome"])
    await nothing_left(c)
    # The invite's secret goes with the join.
    assert FileKeystore(c.data_dir / "keys").get(f"join/{invite['invite_id']}") is None
    (join,) = dump(c.data_dir, ["joins"])["joins"]
    assert (join["status"], join["group_id"]) == ("joined", gid)


@pytest.mark.parametrize(("point", "times"), [("after_record", 1), ("after_notify", 2)])
async def test_a_security_alert_survives_a_crash_around_notifying(
    cluster: Cluster, malicious_relay: Proxy, point: str, times: int
) -> None:
    """An event is recorded before the agent hears of it: a crash before it
    did, or before the node marked that, tells it again under the same id."""
    (a, b), gid = await members(cluster, 2)
    epoch = b.epoch(gid)
    # The relay lies about the routing of the next commit b receives: the
    # alert is the first event the commit causes.
    malicious_relay(b).rewrite_routing(add=[a.mailbox])
    arm(b, f"event.{point}")
    await commit(a, gid, 10)
    await until(lambda: fired(b, f"event.{point}"))
    await b.restart()
    await converged([a, b], gid)

    def changed() -> list[Any]:
        return [
            e
            for e in b.adapter.unique_events()
            if e.type == "epoch_changed" and e.data["epoch"] == epoch + 1
        ]

    await b.adapter.wait_for(lambda: bool(changed()), WAIT)
    alerts = b.adapter.of_type("relay_misbehaviour")
    assert len(alerts) == times
    assert len({e.event_id for e in alerts}) == 1
    assert alerts[0].data["reason"] == "routing_mismatch"
    assert len(changed()) == 1
    # The local API's event log has the same id.
    await b.stop()
    logged = [
        e["event_id"]
        for e in dump(b.data_dir, ["events"])["events"]
        if e["type"] == "relay_misbehaviour"
    ]
    assert logged == [alerts[0].event_id]


async def test_a_failing_adapter_hears_about_events_again(
    cluster: Cluster, partition: Cut, heal: Cut
) -> None:
    (a, b), gid = await members(cluster, 2)
    epoch, refused = b.epoch(gid), []
    hear = b.adapter.on_event

    async def down(_group: Any, event: Any) -> None:
        refused.append(event.event_id)
        raise RuntimeError("the agent is down")

    b.adapter.on_event = down  # ty: ignore[invalid-assignment]
    await commit(a, gid, 10)
    await until(lambda: bool(refused))
    await until(lambda: b.epoch(gid) == epoch + 1)
    b.adapter.on_event = hear
    await partition(b)
    await heal(b)
    await b.adapter.wait_for(lambda: refused[0] in {e.event_id for e in b.adapter.events}, WAIT)
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("epoch_changed")), WAIT)


async def test_a_removal_survives_a_crash_before_the_core_state_goes(cluster: Cluster) -> None:
    (a, b, c), gid = await members(cluster, 3)
    arm(c, "receive.after_tx")
    await a.remove_member(gid, c.me)
    await cut_off(c, "receive.after_tx")
    await c.wait(lambda: status(c, gid) == "removed")
    assert len(data(c, gid, "removed")) == 1
    await converged([a, b], gid)
    # The removal was recorded; the start after the crash deleted the MLS state.
    await nothing_left(c)
    with pytest.raises(ac.AgentConnectError, match="unknown group"):
        core_of(c).epoch(base64.urlsafe_b64decode(gid + "=="))


# -- invites -------------------------------------------------------------------


async def registration_fails(node: Node, gid: str, mode: str) -> None:
    """The node fails or crashes just after the relay took an invite."""
    arm(node, "invite.after_register", mode)
    with pytest.raises(Exception):  # noqa: B017, PT011 - whichever way it was cut off
        await node.create_invite(gid)
    await until(lambda: fired(node, "invite.after_register"))


def invites(node: Node) -> list[dict[str, Any]]:
    """The invites a stopped node keeps."""
    return dump(node.data_dir, ["invites"])["invites"]


async def at_the_relay(cluster: Cluster, invite_id: str) -> str:
    async with httpx.AsyncClient(base_url=cluster.relay.http_url, trust_env=False) as http:
        return str((await http.get(f"/v0/invites/{invite_id}")).json()["status"])


async def revoked_at_the_next_start(cluster: Cluster, node: Node) -> None:
    """The stopped node holds one invite the relay took and nobody got a
    link of: it is revoked once the node is back."""
    (row,) = invites(node)
    invite_id = str(row["invite_id"])
    assert row["status"] == "registering"
    keys = FileKeystore(node.data_dir / "keys")
    assert keys.get(f"invite/{invite_id}") is not None
    assert await at_the_relay(cluster, invite_id) == "open"
    await node.start()
    await node.connected()
    await until(lambda: keys.get(f"invite/{invite_id}") is None)
    assert await at_the_relay(cluster, invite_id) == "revoked"
    await node.stop()
    assert [r["status"] for r in invites(node)] == ["revoked"]


async def test_an_invite_whose_registration_crashed_is_revoked(cluster: Cluster) -> None:
    (a,), gid = await members(cluster, 1)
    await registration_fails(a, gid, "crash")
    await a.stop()
    await revoked_at_the_next_start(cluster, a)


async def test_a_failed_registration_leaves_nothing(cluster: Cluster) -> None:
    """Locally or at the relay: a registration that fails after the relay
    took it is revoked there, so no link works."""
    rest = UnrevokableRest(cluster.relay.port)
    rest.down = False
    await rest.start()
    try:
        cluster.rest_url = rest.url
        (a,), gid = await members(cluster, 1)
        await registration_fails(a, gid, "raise")
        await a.stop()
    finally:
        await rest.stop()
    (invite_id,) = rest.revokes
    assert invites(a) == []
    assert FileKeystore(a.data_dir / "keys").get(f"invite/{invite_id}") is None
    assert await at_the_relay(cluster, invite_id) == "revoked"


async def test_a_failed_registration_the_relay_cant_revoke_is_revoked_later(
    cluster: Cluster,
) -> None:
    """The revoke fails too: the invite stays "registering" with its
    secret, so the next connect revokes it and drops the secret."""
    rest = UnrevokableRest(cluster.relay.port)
    await rest.start()
    try:
        cluster.rest_url = rest.url
        (a,), gid = await members(cluster, 1)
        await registration_fails(a, gid, "raise")
        await a.stop()
        rest.down = False
        await revoked_at_the_next_start(cluster, a)
    finally:
        await rest.stop()


# -- floor control (docs/groups.md#floor-control) ------------------------------


async def test_the_floor_holder_survives_a_restart(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """The holder is stored, so an older grant still loses to the one a
    restarted member took."""
    (a, b, c), gid = await members(cluster, 3)
    await moderated_by([a, b, c], gid, b)
    held: list[Frame] = []

    def hold(frame: Frame) -> list[Frame]:
        if not held and frame.get("t") == "deliver" and frame["env"].get("kind") == "application":
            held.append(frame)
            return []
        return [frame]

    malicious_relay(a).server_filters.append(hold)
    await b.grant_floor(gid, a.me)
    await c.wait(lambda: holder(c, gid) == a.me)
    await b.grant_floor(gid, c.me)
    await a.wait(lambda: holder(a, gid) == holder(c, gid) == c.me)
    await a.restart()
    assert holder(a, gid) == c.me
    # The older grant comes only now.
    await malicious_relay(a).inject(held[0])
    await b.send(gid, {"text": "marker"})
    await exactly(a, gid, ["marker"])
    assert holder(a, gid) == c.me
    await converged([a, b, c], gid)


async def test_an_own_grant_survives_a_crash_after_the_relay_took_it(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """The grant is taken when it is sealed, in the same transaction as the
    envelope. The node dies after the relay took it and before it knows;
    the group moves on two epochs meanwhile. After the restart the resend is
    a duplicate the relay takes in its old epoch: every floor agrees."""
    (a, b, c), gid = await members(cluster, 3)
    await moderated_by([a, b, c], gid, b)
    unheard: list[Frame] = []

    def hold(frame: Frame) -> list[Frame]:
        if frame.get("t") == "accepted":
            unheard.append(frame)
            return []
        return [frame]

    malicious_relay(b).server_filters.append(hold)
    await b.grant_floor(gid, a.me)
    await a.wait(lambda: holder(a, gid) == holder(c, gid) == a.me)
    await until(lambda: bool(unheard))
    await b.stop()
    malicious_relay(b).server_filters.remove(hold)
    for turns in (10, 11):
        await commit(a, gid, turns)
        await converged([a, c], gid)
    await b.start()
    await converged([a, b, c], gid)
    assert {holder(n, gid) for n in (a, b, c)} == {a.me}
    await b.stop()
    (state,) = dump(b.data_dir, ["floor_state"])["floor_state"]
    assert '"pending":{}' in state["state"].replace(" ", "")


# -- an own commit and the frames around it ------------------------------------


async def test_a_message_waiting_in_the_queue_is_read_before_an_own_commit_is_merged(
    cluster: Cluster, advance: Advance
) -> None:
    """ADR-004, changes after acceptance: the relay's answer to a send
    reaches the sender at once, but the frames it delivered before that
    answer are in the inbound queue. Merging the own commits first moves the
    member two epochs on, past what a message in that queue can be read in."""
    (a, b, c), gid = await members(cluster, 3)
    # a's inbound worker waits to retry the message, with the rest behind it.
    arm(a, "receive.before_core", "raise")
    await b.send(gid, {"text": "m"})
    await until(lambda: fired(a, "receive.before_core"))
    for turns in (10, 11):
        await commit(a, gid, turns)
    await c.wait(lambda: bool(texts(c, gid)))
    # The clock moves until a's commits are through as well: one that waited
    # too long for the queue is tried again by a timer of its own.
    await retried(a, advance, lambda: bool(texts(a, gid)) and not a.outbox_queued)
    await converged([a, b, c], gid)
    assert info(a, gid)["policy"]["loop_guard"]["max_agent_turns"] == 11
    await exactly(a, gid, ["m"])
    await exactly(c, gid, ["m"])
    assert data(a, gid, "commit_failed") == []


@pytest.mark.parametrize("step", STEPS)
async def test_an_add_confirmed_by_its_copy_survives_a_crash_and_a_later_commit(
    cluster: Cluster, malicious_relay: Proxy, advance: Advance, step: str
) -> None:
    """Only the fan-out copy confirms the approval's Add (``accepted`` never
    comes), the node crashes while applying it, and another member commits
    meanwhile. After the restart the Add is still known to be merged: its
    Welcome goes out and the group stays in step."""
    a = await cluster.node("alice", auto_approve=False, python_adapter=True)
    b = await cluster.node("bob", python_adapter=True)
    d = await cluster.node("dave", python_adapter=True)
    gid = await a.create_group("Trip", "Plan")
    await a.idle()

    async def asks(node: Node) -> str:
        await node.accept_invite((await a.create_invite(gid))["url"])
        await a.wait(lambda: len(a.approvals()) == 1)
        return str(a.approvals()[0]["request_id"])

    await a.approve(await asks(b))
    await b.wait(lambda: status(b, gid) == "active")
    assert await a.set_role(gid, b.me, "admin") == "committing"
    await converged([a, b], gid)
    request = await asks(d)
    epoch = a.epoch(gid)
    malicious_relay(a).refuse_next_delivered_commit("accepted")
    arm(a, f"receive.{step}")
    await a.approve(request)
    await until(lambda: fired(a, f"receive.{step}"))
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    assert await b.change_policy(gid, {"floor": "moderated"}) == "committing"
    await b.wait(lambda: b.epoch(gid) == epoch + 2)
    await cut_off(a, f"receive.{step}")
    await d.wait(lambda: status(d, gid) == "active")
    await b.idle()  # its commit is answered: d's retry moves the clock
    # Its first message may wait out a backoff: the later commit can reach it
    # before the Welcome.
    await retried(d, advance, lambda: not d.outbox_queued)
    await converged([a, b, d], gid)
    assert a.epoch(gid) == epoch + 2
    assert data(a, gid, "commit_failed") == []


async def test_messages_queued_across_a_reconnect_are_not_lost_to_members_that_commit(
    cluster: Cluster, partition: Cut, heal: Cut, advance: Advance
) -> None:
    """b is offline and queues a message; a commits, b reconnects, and a
    commits twice more right away. The message is sealed once b has caught
    up, and read by both, whatever a's commits did meanwhile."""
    (a, b, c), gid = await members(cluster, 3)
    await partition(b)
    await b.send(gid, {"text": "from b"})
    await commit(a, gid, 9)
    await a.idle()
    await heal(b)
    for turns in (10, 11):
        await commit(a, gid, turns)
        await a.idle()
    # b has a's commits: a clock that moves on without them uses up the tries
    # of its message.
    await b.wait(lambda: b.epoch(gid) == a.epoch(gid))
    # A commit of a's that lands while b seals has the message tried again,
    # by a timer of b's.
    await retried(b, advance, lambda: not b.outbox_queued)
    await converged([a, b, c], gid)
    await exactly(a, gid, ["from b"])
    await exactly(c, gid, ["from b"])


async def test_a_message_queued_while_offline_waits_for_the_drain_of_the_new_connection(
    cluster: Cluster, partition: Cut, advance: Advance
) -> None:
    """The message waits for the drain of the connection it is sent on: with
    the relay's ``drained`` withheld it stays queued, and goes once the hold
    has run out. The reconnect's backoff is let run a second at a time, so
    it doesn't age the hold."""
    (b, a), gid = await members(cluster, 2)
    back: list[Frame] = []

    def withhold(frame: Frame) -> list[Frame]:
        if frame.get("t") == "drained":
            back.append(frame)
            return []
        return [frame]

    b.proxy.server_filters.append(withhold)
    await partition(b)
    await b.send(gid, {"text": "held"})
    b.proxy.heal()
    await advance_until(advance, 1, lambda: bool(back))
    await b.connected()  # signed in: the step below is longer than a sign-in may take
    with pytest.raises(TimeoutError):
        await a.adapter.wait_for(lambda: bool(texts(a, gid)), 1.0)
    assert b.outbox_queued == 1
    await advance(APP_HOLD_SECS)
    await exactly(a, gid, ["held"])
