"""Members a standing rule connected (ADR-007 Decision 2), between real daemons
on the real relay: they are ``auto`` and not verified, a human's SAS run makes
one ``verified`` and leaves it under its rule, and a forked view still shows
through SAS."""

from __future__ import annotations

import asyncio
import random
from collections.abc import Callable, Mapping
from typing import Any

import httpx
import pytest

import agentconnect_core as ac
from agentconnect.callback import CallbackAdapter
from agentconnect.deliveries import LEASE_SECS, DeliveryQueue
from agentconnect.isolation import PeerGate
from agentconnect.relay import unb64
from agentconnect.runtime.engine import DaemonError, TransientError
from agentconnect.runtime.trust import KINDS, Anchor, Caps, KindSpec, Request
from agentconnect.sockets import bind_path
from agentconnect.sse import SseAdapter
from agentconnect.tokens import API_TOKEN_FILE
from agentconnect_harness.a2a_agents import AgentServer, HelloWorldExecutor, a2a_node, a2a_of
from agentconnect_harness.cluster import (
    WAIT,
    Cluster,
    EmbeddedTap,
    Node,
    advance_until,
    unpaired,
    verify,
)
from agentconnect_harness.directory import DirectoryProcess
from agentconnect_harness.proxy import RelayProxy

from .test_knocks import joined, pending, publish, unique_name

Proxy = Callable[[Node], RelayProxy]


def _pinned(fields: Mapping[str, Any], request: Request) -> Anchor:
    return Anchor.HOLDS if request.identity in fields["identities"] else Anchor.NOT_COVERED


PINNED = KindSpec(
    name="pinned",
    default_caps=Caps(10, 20, 50, None),
    validate=dict,
    narrows=lambda _old, _new: True,
    anchor="pinned",
    match=_pinned,
)


def member(node: Node, gid: str, identity: str) -> dict[str, Any]:
    (m,) = [m for m in node.daemon.group_info(gid)["members"] if m["identity"] == identity]
    return m


async def test_auto_members_verify_by_sas_only_and_a_fork_still_shows(
    cluster: Cluster, malicious_relay: Proxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    a = await cluster.node("alice", auto_approve=False)
    a.daemon.rules.gate = PeerGate(enabled=True, config_locked=True)
    b, c = await cluster.node("bob"), await cluster.node("carol")
    caps = {"new_per_hour": 10, "new_per_day": 20, "open_at_once": 50, "lifetime_secs": None}
    a.daemon.store.put_trust_rule(
        {
            "name": "partners",
            "kind": "pinned",
            "enabled": True,
            "created_at": 0,
            "changed_at": 0,
            "caps": caps,
            "profile": "standard",
            "purpose": None,
            "fields": {"identities": [b.me, c.me]},
        }
    )
    gid = a.daemon.create_group("Rules", "Members a rule connected")
    await a.idle()
    url = (await a.daemon.create_invite(gid, max_uses=2))["url"]
    for joiner in (b, c):
        before = a.epoch(gid)
        await joiner.daemon.accept_invite(url)
        await joiner.wait(lambda j=joiner: j.daemon.store.group(gid) is not None)
        await cluster.settle(gid, before + 1)
    assert a.daemon.join_approvals() == []  # nobody asked the human
    for peer in (b, c):
        m = member(a, gid, peer.me)
        assert (m["verified"], m["trust"], m["anchor"]) == (False, "auto", "pinned")
    trust = a.daemon.group_info(gid)["trust_state"]
    assert (trust["self"], trust["auto_members"]) == ("unverified", 2)

    b.daemon.send_message(gid, {"text": "hi"})
    assert await a.wait_texts(gid, 1) == ["hi"]
    d = [d for d in a.adapter.deliveries if d.sender.identity == b.me][-1]
    assert (d.sender.verified, d.sender.trust, d.sender.anchor) == (False, "auto", "pinned")

    # The human compares codes with bob: verified, and still under its rule.
    rule_row = a.daemon.store.auto_connections(gid)[b.me]
    await verify(a, b, gid)
    m = member(a, gid, b.me)
    assert (m["verified"], m["trust"], m["anchor"]) == (True, "verified", "pinned")
    assert a.daemon.store.auto_connections(gid)[b.me] == rule_row
    assert a.daemon.group_info(gid)["trust_state"]["auto_members"] == 1

    # Carol's view forks: a run with her never pairs, auto or not.
    malicious_relay(c).fork_own_commits()
    c.daemon.update(gid)
    await c.wait(lambda: c.epoch(gid) == a.epoch(gid) + 1)
    await unpaired(a, c, gid)
    assert member(a, gid, c.me)["trust"] == "auto"


async def _connected_by_rule(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch, **alice: Any
) -> tuple[Node, Node, str]:
    """Alice's rule `partners` connected bob to her group (``alice``: more
    options for her node)."""
    monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    a = await cluster.node("alice", auto_approve=False, **alice)
    a.daemon.rules.gate = PeerGate(enabled=True, config_locked=True)
    b = await cluster.node("bob")
    caps = {"new_per_hour": 10, "new_per_day": 20, "open_at_once": 50, "lifetime_secs": None}
    a.daemon.store.put_trust_rule(
        {
            "name": "partners",
            "kind": "pinned",
            "enabled": True,
            "created_at": 0,
            "changed_at": 0,
            "caps": caps,
            "profile": "standard",
            "purpose": None,
            "fields": {"identities": [b.me]},
        }
    )
    gid = a.daemon.create_group("Rules", "Members a rule connected")
    await a.idle()
    url = (await a.daemon.create_invite(gid))["url"]
    await b.daemon.accept_invite(url)
    await b.wait(lambda: b.daemon.store.group(gid) is not None)
    await cluster.settle(gid, 1)
    return a, b, gid


def ended(node: Node) -> list[dict[str, Any]]:
    return [
        e["data"]
        for e in node.daemon.store.events(limit=1000)
        if e["type"] == "auto_connection_ended"
    ]


async def test_a_revoked_connection_stops_both_ways_then_ends(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    out = await a.daemon.rules.revoke(gid)
    assert (out["identity"], out["status"]) == (b.me, "ending")
    assert out["rules_still_matching"] == ["partners"]  # it may knock or join again
    # Delivery stops in that transaction, both ways.
    with pytest.raises(DaemonError) as e:
        a.daemon.send_message(gid, {"text": "to bob"})
    assert e.value.code == "not_sent"
    b.daemon.send_message(gid, {"text": "from bob"})
    # Then the removal lands, and the human hears why.
    await a.wait(lambda: b.me not in {m.identity for m in a.daemon.store.members(gid)})
    assert a.adapter.texts(gid) == []
    assert ended(a) == [
        {"rule": "partners", "group_id": gid, "identity": b.me, "reason": "revoked"}
    ]


async def test_the_kill_switch_ends_every_connection_of_a_rule(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    rule = await a.daemon.rules.disable("partners", end_connections=True)
    assert rule["enabled"] is False
    with pytest.raises(DaemonError) as e:
        a.daemon.send_message(gid, {"text": "to bob"})
    assert e.value.code == "not_sent"
    await a.wait(lambda: b.me not in {m.identity for m in a.daemon.store.members(gid)})
    assert ended(a) == [
        {"rule": "partners", "group_id": gid, "identity": b.me, "reason": "rule_disabled"}
    ]


async def _three(cluster: Cluster, monkeypatch: pytest.MonkeyPatch) -> tuple[Node, Node, Node, str]:
    """Alice's rule `partners` connected bob and carol to her group."""
    monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    a = await cluster.node("alice", auto_approve=False)
    a.daemon.rules.gate = PeerGate(enabled=True, config_locked=True)
    b, c = await cluster.node("bob"), await cluster.node("carol")
    caps = {"new_per_hour": 10, "new_per_day": 20, "open_at_once": 50, "lifetime_secs": None}
    a.daemon.store.put_trust_rule(
        {
            "name": "partners",
            "kind": "pinned",
            "enabled": True,
            "created_at": 0,
            "changed_at": 0,
            "caps": caps,
            "profile": "standard",
            "purpose": None,
            "fields": {"identities": [b.me, c.me]},
        }
    )
    gid = a.daemon.create_group("Rules", "Members a rule connected")
    await a.idle()
    for n, epoch in ((b, 1), (c, 2)):
        url = (await a.daemon.create_invite(gid))["url"]
        await n.daemon.accept_invite(url)
        await n.wait(lambda n=n: n.daemon.store.group(gid) is not None)
        await cluster.settle(gid, epoch)
    return a, b, c, gid


async def test_nothing_is_sent_to_a_group_while_a_connection_in_it_ends(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Carol is still there, but bob would read it until his removal lands."""
    a, b, _c, gid = await _three(cluster, monkeypatch)
    await a.daemon.rules.revoke(gid, b.me)
    with pytest.raises(DaemonError) as e:
        a.daemon.send_message(gid, {"text": "right after the revoke"})
    assert e.value.code == "not_sent"
    await a.wait(lambda: b.me not in {m.identity for m in a.daemon.store.members(gid)})
    a.daemon.send_message(gid, {"text": "once he is gone"})


async def test_a_removal_that_fails_for_good_is_told_and_keeps_sends_held(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b, _c, gid = await _three(cluster, monkeypatch)
    real_build = a.daemon._build

    def build(gid_bytes: bytes, intent: dict[str, Any]) -> dict[str, Any]:
        if intent["type"].startswith("remove"):
            raise DaemonError("not_permitted", "this member may not remove others")
        return real_build(gid_bytes, intent)

    monkeypatch.setattr(a.daemon, "_build", build)
    await a.daemon.rules.revoke(gid, b.me)
    await a.wait(
        lambda: any(
            e["type"] == "auto_connection_end_failed" for e in a.daemon.store.events(limit=1000)
        )
    )
    (failed,) = [
        e["data"]
        for e in a.daemon.store.events(limit=1000)
        if e["type"] == "auto_connection_end_failed"
    ]
    assert (failed["rule"], failed["identity"], failed["group_id"]) == ("partners", b.me, gid)
    with pytest.raises(DaemonError) as e:
        a.daemon.send_message(gid, {"text": "after a failed removal"})
    assert e.value.code == "not_sent"
    # The human acts: revoking again queues the removal again.
    monkeypatch.setattr(a.daemon, "_build", real_build)
    await a.daemon.rules.revoke(gid, b.me)
    await a.wait(lambda: b.me not in {m.identity for m in a.daemon.store.members(gid)})


def _failing_removes(a: Node, monkeypatch: pytest.MonkeyPatch) -> None:
    real_build = a.daemon._build

    def build(gid_bytes: bytes, intent: dict[str, Any]) -> dict[str, Any]:
        if intent["type"] in ("remove", "remove_instances"):
            raise DaemonError("not_permitted", "this member may not remove others")
        return real_build(gid_bytes, intent)

    monkeypatch.setattr(a.daemon, "_build", build)


async def test_leaving_isnt_held_by_a_connection_that_cant_end(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The daemon's own controls (a leave notice) aren't held: the human can
    always leave a group whose ending connection can't be removed."""
    a, b, _c, gid = await _three(cluster, monkeypatch)
    _failing_removes(a, monkeypatch)
    await a.daemon.rules.revoke(gid, b.me)
    await a.idle()
    a.daemon.send_message(gid, {}, kind="control.leave", internal=True)


async def test_a_lifetime_removal_that_fails_is_told_and_stays_listed(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not reported as ended while the peer is still there: the human hears
    the removal failed, and the connection stays in `trust connections`."""
    a, b, _c, gid = await _three(cluster, monkeypatch)
    rule = a.daemon.store.trust_rule("partners")
    assert rule is not None
    a.daemon.store.put_trust_rule({**rule, "caps": {**rule["caps"], "lifetime_secs": 60}})
    _failing_removes(a, monkeypatch)
    await cluster.advance(120)
    a.daemon.rules.end_due()
    await a.wait(
        lambda: any(
            e["type"] == "auto_connection_end_failed" for e in a.daemon.store.events(limit=1000)
        )
    )
    row = a.daemon.store.auto_connections(gid)[b.me]
    assert (row["ending"], row["ended_at"]) == ("lifetime", None)
    assert not [
        e for e in a.daemon.store.events(limit=1000) if e["type"] == "auto_connection_ended"
    ]
    live = [c for c in a.daemon.automatic() if c["state"] != "ended"]
    assert any(c["identity"] == b.me and c["state"] == "ending" for c in live)


async def test_abandoning_cancels_a_removal_still_waiting_to_go(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The relay is down when the human gives up: the removal queued for it
    doesn't land later, and the peer stays as the human was told."""
    a, b, _c, gid = await _three(cluster, monkeypatch)
    gate = asyncio.Event()
    real_build = a.daemon._build

    def build(gid_bytes: bytes, intent: dict[str, Any]) -> dict[str, Any]:
        if intent["type"] in ("remove", "remove_instances") and not gate.is_set():
            raise TransientError(gid, "relay_down")  # waits, tried again later
        return real_build(gid_bytes, intent)

    monkeypatch.setattr(a.daemon, "_build", build)
    await a.daemon.rules.revoke(gid, b.me)
    out = await a.daemon.rules.revoke(gid, b.me, abandon=True)
    assert out["status"] == "abandoned"
    gate.set()
    await cluster.advance(600)
    await a.idle()
    assert b.me in {m.identity for m in a.daemon.store.members(gid)}
    a.daemon.send_message(gid, {"text": "sends resume"})
    await b.wait(lambda: "sends resume" in b.adapter.texts(gid))


async def test_abandoning_during_an_epoch_conflict_wait_sends_no_removal(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The removal met an epoch conflict and waits to be rebuilt; the human
    abandons meanwhile. The worker sees the row is no longer queued and
    neither rebuilds nor sends it."""
    from agentconnect.relay import RelayError  # noqa: PLC0415

    a, b, _c, gid = await _three(cluster, monkeypatch)
    release, waiting = asyncio.Event(), asyncio.Event()
    real_request = a.daemon._request
    sent = {"commits": 0}

    async def request(frame: dict[str, Any], msg_id: str, **kw: Any) -> Any:
        env = frame.get("env") or {}
        if frame.get("t") == "send" and env.get("kind") == "commit":
            sent["commits"] += 1
            if sent["commits"] == 1:
                raise RelayError("epoch_conflict", "conflict")
        return await real_request(frame, msg_id, **kw)

    async def await_epoch(_group_id: str, _built_epoch: int) -> None:
        waiting.set()
        await release.wait()

    monkeypatch.setattr(a.daemon, "_request", request)
    monkeypatch.setattr(a.daemon, "_await_epoch", await_epoch)
    await a.daemon.rules.revoke(gid, b.me)
    await asyncio.wait_for(waiting.wait(), 10)
    assert (await a.daemon.rules.revoke(gid, b.me, abandon=True))["status"] == "abandoned"
    release.set()
    for _ in range(200):  # the worker resumes after the wait, its row failed meanwhile
        await asyncio.sleep(0)
    await a.idle()
    assert sent["commits"] == 1
    assert b.me in {m.identity for m in a.daemon.store.members(gid)}
    assert not [e for e in a.daemon.store.events(limit=1000) if e["type"] == "commit_failed"]


# -- a revoked member's old-epoch messages ------------------------------------------------


class _Held:
    """Bob's application messages, held at alice's relay proxy until
    released: a relay may hand them to alice after her removal commit."""

    def __init__(self, proxy: RelayProxy, mailbox: str) -> None:
        self.proxy, self.frames = proxy, []
        self.caught = asyncio.Event()

        def hold(frame: dict[str, Any]) -> list[dict[str, Any]]:
            env = frame.get("env") or {}
            if (
                frame.get("t") == "deliver"
                and env.get("kind") == "application"
                and env.get("sender") == mailbox
            ):
                self.frames.append(frame)
                self.caught.set()
                return []
            return [frame]

        self._filter = hold
        proxy.server_filters.append(hold)

    async def release(self) -> None:
        self.proxy.server_filters.remove(self._filter)
        for frame in self.frames:
            await self.proxy.inject(frame)


async def _sent_then_held(a: Node, b: Node, gid: str) -> _Held:
    held = _Held(a.proxy, b.daemon.mailbox)
    b.daemon.send_message(gid, {"text": "from bob, before his removal"})
    await b.idle()
    await asyncio.wait_for(held.caught.wait(), 10)
    return held


def _gone(a: Node, b: Node, gid: str) -> Callable[[], bool]:
    return lambda: b.me not in {m.identity for m in a.daemon.store.members(gid)}


@pytest.mark.parametrize("how", ["revoked", "rule_disabled", "lifetime"])
async def test_a_message_from_before_a_rules_removal_isnt_delivered_after_it(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """Bob wrote in the old epoch; the relay hands it to alice only after
    she merged his removal. The connection has ended by then, and its
    message still doesn't reach the agent: delivery stopped when it began
    ending."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    held = await _sent_then_held(a, b, gid)
    if how == "revoked":
        await a.daemon.rules.revoke(gid)
    elif how == "rule_disabled":
        await a.daemon.rules.disable("partners", end_connections=True)
    else:
        rule = a.daemon.store.trust_rule("partners")
        assert rule is not None
        a.daemon.store.put_trust_rule({**rule, "caps": {**rule["caps"], "lifetime_secs": 60}})
        await cluster.advance(120)
        a.daemon.rules.end_due()
    await a.wait(_gone(a, b, gid))
    assert a.daemon.store.auto_connections(gid)[b.me]["ended_at"] is not None
    await held.release()
    # The decision on it, whichever host: the audit row is written when it is
    # processed, before any handler runs (on the embedded host the SDK's
    # handler gets a delivery a few turns later, so the adapter alone would
    # be read too early).
    msg_id = held.frames[-1]["env"]["msg_id"]

    def decided() -> list[tuple[str, str]]:
        rows = a.daemon.store.audit(limit=1000)
        return [(r["decision"], r["reason"]) for r in rows if r["msg_id"] == msg_id]

    await a.wait(lambda: bool(decided()))
    assert decided() == [("drop", "connection_ending")]
    assert a.adapter.texts(gid) == []


async def test_an_abandoned_connections_messages_are_delivered(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The human gave up on the removal: bob stays, an ordinary member,
    and what he sends reaches the agent again."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    _failing_removes(a, monkeypatch)
    held = await _sent_then_held(a, b, gid)
    await a.daemon.rules.revoke(gid)
    await a.wait(
        lambda: any(
            e["type"] == "auto_connection_end_failed" for e in a.daemon.store.events(limit=1000)
        )
    )
    await a.daemon.rules.revoke(gid, b.me, abandon=True)
    await held.release()
    assert await a.wait_texts(gid, 1) == ["from bob, before his removal"]


def _status(n: Node, gid: str) -> str | None:
    g = n.daemon.store.group(gid)
    return None if g is None else g.status


async def test_a_member_re_added_by_the_human_is_heard_again(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Bob's instance, added back by the human after the rule's connection
    ended, is an ordinary member again, and what it sends reaches the
    agent."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    await a.daemon.rules.disable("partners")
    await a.daemon.rules.revoke(gid)
    await a.wait(_gone(a, b, gid))
    await b.wait(lambda: _status(b, gid) == "removed")
    url = (await a.daemon.create_invite(gid))["url"]
    await b.daemon.accept_invite(url, rejoin=gid)
    await a.wait(lambda: len(a.daemon.join_approvals()) == 1)
    a.daemon.approve(a.daemon.join_approvals()[0]["request_id"])
    await b.wait(lambda: _status(b, gid) == "active")
    await cluster.settle(gid, a.epoch(gid))
    b.daemon.send_message(gid, {"text": "bob, back"})
    assert await a.wait_texts(gid, 1) == ["bob, back"]


# -- deliveries still pending when a connection begins ending ---------------------------


async def _pending_from_bob(a: Node, b: Node, gid: str) -> str:
    """Bob's message, received and decided, but not yet taken by alice's
    agent (its adapter answers RETRY): pending in her inbox."""
    a.adapter.retry_next = 1_000_000
    msg_id = b.daemon.send_message(gid, {"text": "from bob, accepted before the end"})
    await a.wait(lambda: a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "pending")
    return msg_id


def _decisions(a: Node, msg_id: str) -> list[tuple[str, str]]:
    return [
        (r["decision"], r["reason"])
        for r in a.daemon.store.audit(limit=1000)
        if r["msg_id"] == msg_id
    ]


async def _end(a: Node, cluster: Cluster, gid: str, how: str) -> None:
    if how == "revoked":
        await a.daemon.rules.revoke(gid)
    elif how == "rule_disabled":
        await a.daemon.rules.disable("partners", end_connections=True)
    else:
        rule = a.daemon.store.trust_rule("partners")
        assert rule is not None
        a.daemon.store.put_trust_rule({**rule, "caps": {**rule["caps"], "lifetime_secs": 60}})
        await cluster.advance(120)
        a.daemon.rules.end_due()


@pytest.mark.parametrize("how", ["revoked", "rule_disabled", "lifetime"])
async def test_a_delivery_still_pending_when_a_connection_ends_never_reaches_the_agent(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """Received before the end, but the agent's adapter wasn't taking it yet
    (a webhook down, an SDK consumer behind): it is dropped in the same step
    that begins ending the connection, and the adapter, recovered, gets
    nothing of it."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    msg_id = await _pending_from_bob(a, b, gid)
    await _end(a, cluster, gid, how)
    assert a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "dropped"
    assert _decisions(a, msg_id)[-1] == ("drop", "connection_ending")
    a.adapter.retry_next = 0
    await a.wait(_gone(a, b, gid))
    await cluster.advance(600)
    await a.idle()
    assert a.adapter.texts(gid) == []


async def test_a_delivery_held_for_verification_is_dropped_when_its_connection_ends(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """require_verified holds deliveries until the human verified everyone:
    one held so from a connection that then ends never goes out, even once
    the gate opens."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    a.daemon.set_policy(gid, require_verified=True)
    await a.idle()
    msg_id = b.daemon.send_message(gid, {"text": "from bob, gated"})
    await a.wait(lambda: a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "pending")
    await a.daemon.rules.revoke(gid)
    assert a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "dropped"
    await a.wait(_gone(a, b, gid))
    a.daemon.set_policy(gid, require_verified=False)
    await a.idle()
    assert a.adapter.texts(gid) == []


@pytest.mark.parametrize("late", [False, True], ids=["", "the-drop-comes-late"])
async def test_a_delivery_that_meets_an_ending_connection_on_its_way_out_is_dropped(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch, late: bool
) -> None:
    """The check on the way to the adapter, for a pending row the end's own
    sweep didn't see: it is dropped there, not handed over.

    The mark lands while the worker backs off from a hand-over the adapter
    refused. The drop signals no change, so the wait for it polls, and lets
    that backoff run. ``late`` holds the worker between its backoff and the
    drop until the wait is already under way, as a slow relay can."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    monkeypatch.setattr(a.daemon.rules, "end_due", lambda: None)  # no sweep of its own
    msg_id = await _pending_from_bob(a, b, gid)
    # Pending is not yet tried: the worker must be past its first hand-over.
    await cluster.until_passing(lambda: a.adapter.retry_next < 1_000_000)
    held, gate = asyncio.Event(), asyncio.Event()
    if late:
        release = a.daemon._release

        async def hold(group_id: str) -> None:
            held.set()
            await gate.wait()
            await release(group_id)

        monkeypatch.setattr(a.daemon, "_release", hold)
    a.daemon.store.set_auto_ending(gid, b.me, "revoked")  # the mark alone, no sweep
    a.adapter.retry_next = 0

    def dropped() -> bool:
        return a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "dropped"

    if late:
        await cluster.until_passing(held.is_set)
    waiting = asyncio.ensure_future(cluster.until_passing(dropped))
    if late:
        for _ in range(20):
            await asyncio.sleep(0)  # the wait has looked, and found it pending
        assert not waiting.done()
        gate.set()
    await waiting
    assert _decisions(a, msg_id)[-1] == ("drop", "connection_ending")
    assert a.adapter.texts(gid) == []


# -- deliveries an adapter kept after taking them ------------------------------------


def _with(adapter: Any) -> Callable[[Any, Any], list[Any]]:
    def make(_cfg: Any, _clock: Any) -> list[Any]:
        return [adapter]

    return make


@pytest.mark.hosts("daemon")
async def test_a_queued_message_isnt_taken_after_its_connection_ends(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The MCP host's queue took bob's message (the engine's row is done)
    and keeps it for the model's next tool call: the end withdraws it, a
    leased one included, so no tool call returns it."""
    queue = DeliveryQueue(cluster.clock)
    a, b, gid = await _connected_by_rule(
        cluster, monkeypatch, default_adapter="mcp", make_adapters=_with(queue)
    )
    first = b.daemon.send_message(gid, {"text": "from bob, taken but not acked"})
    await a.wait(lambda: a.daemon.store.inbox_state(b.daemon.mailbox, first) == "done")
    leased = await queue.take(gid)
    assert len(leased.items) == 1
    second = b.daemon.send_message(gid, {"text": "from bob, queued"})
    await a.wait(lambda: a.daemon.store.inbox_state(b.daemon.mailbox, second) == "done")
    await a.daemon.rules.revoke(gid)
    for msg_id in (first, second):
        assert _decisions(a, msg_id)[-1] == ("drop", "connection_ending")
    await a.wait(_gone(a, b, gid))
    await cluster.advance(LEASE_SECS + 1)  # the lease ran out: it would come back
    assert (await queue.take(gid)).items == []
    assert queue.ack(leased.lease, [t.delivery_id for t in leased.items]) == []


@pytest.mark.hosts("daemon")
async def test_an_attached_session_doesnt_get_a_message_whose_connection_ended(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same queue behind ``GET /v0/deliveries`` (an MCP session attached
    to the daemon): nothing of bob's after the end."""
    queue = DeliveryQueue(cluster.clock)
    a, b, gid = await _connected_by_rule(
        cluster, monkeypatch, default_adapter="mcp", make_adapters=_with(queue), serve_api=True
    )
    msg_id = b.daemon.send_message(gid, {"text": "from bob, queued"})
    await a.wait(lambda: a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "done")
    await a.daemon.rules.revoke(gid)
    await a.wait(_gone(a, b, gid))
    token = (a.config.data_dir / API_TOKEN_FILE).read_text(encoding="ascii").strip()
    transport = httpx.AsyncHTTPTransport(uds=str(bind_path(a.config.socket_path)))
    async with httpx.AsyncClient(
        transport=transport, base_url="http://ac", headers={"authorization": f"Bearer {token}"}
    ) as api:
        resp = await api.get("/v0/deliveries", params={"group": gid, "timeout": 0})
    assert resp.status_code == 200
    assert resp.json()["deliveries"] == []


@pytest.mark.hosts("daemon")
async def test_a_stream_consumer_that_resumes_doesnt_get_a_message_whose_connection_ended(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The SSE feed kept bob's message for consumers that resume with
    Last-Event-ID: the end takes it out of the feed and out of what a
    connected consumer hasn't read yet."""
    hub = SseAdapter(cluster.clock)
    a, b, gid = await _connected_by_rule(
        cluster, monkeypatch, default_adapter="sse", make_adapters=_with(hub)
    )
    live = hub.subscribe(gid, None)
    msg_id = b.daemon.send_message(gid, {"text": "from bob, in the feed"})
    # The adapter refuses a delivery while nobody listens (a message of the
    # join, if it came before the subscription), and the daemon then waits out
    # a backoff on the fake clock, which holds up the messages behind it in the
    # group: move the clock past it, as often as it takes, since the backoff may
    # not be waiting yet when the clock first moves.
    await advance_until(
        cluster.advance,
        300,
        lambda: a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "done",
    )
    await a.daemon.rules.revoke(gid)
    assert _decisions(a, msg_id)[-1] == ("drop", "connection_ending")
    await a.wait(_gone(a, b, gid))
    unread = [live.queue.get_nowait() for _ in range(live.queue.qsize())]
    resumed = hub.subscribe(gid, "0")
    replay = [resumed.queue.get_nowait() for _ in range(resumed.queue.qsize())]
    for item in unread + replay:
        assert item.payload.get("msg_id") != msg_id


# -- a delivery waiting for the embedded SDK to take deliveries -----------------------


async def _parked(a: Node, b: Node, gid: str, park: Callable[[], Any]) -> str:
    """Bob's message, handed to alice's SDK adapter while it takes no
    deliveries (``park``): the delivery waits inside the adapter."""
    tap = a.adapter
    assert isinstance(tap, EmbeddedTap)
    inner = tap.inner
    assert inner is not None
    # Everything of bob's before it first (his capabilities): delivered in order.
    first = b.daemon.send_message(gid, {"text": "from bob, earlier"})
    await a.wait(lambda: a.daemon.store.inbox_state(b.daemon.mailbox, first) == "done")
    await park()
    msg_id = b.daemon.send_message(gid, {"text": "from bob, waiting for the SDK"})
    await a.wait(lambda: a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "pending")

    async def waiting() -> None:
        while not inner.waiting:  # noqa: ASYNC110
            await asyncio.sleep(0.001)

    await asyncio.wait_for(waiting(), WAIT)
    return msg_id


def _handled(a: Node, msg_id: str) -> list[Any]:
    return [m for m in a.handled if getattr(m, "msg_id", None) == msg_id]


@pytest.mark.hosts("embedded")
async def test_a_delivery_waiting_for_a_paused_sdk_isnt_handed_over_after_the_end(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    tap = a.adapter
    assert isinstance(tap, EmbeddedTap)
    inner = tap.inner
    assert inner is not None

    async def pause() -> None:
        inner.pause()

    msg_id = await _parked(a, b, gid, pause)
    await a.daemon.rules.revoke(gid)
    await a.wait(_gone(a, b, gid))
    inner.open()
    await a.idle()
    await a.wait(lambda: not inner.waiting)
    assert _handled(a, msg_id) == []
    assert a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "dropped"
    # Admitted when it was received (that audit row), then dropped by the end.
    assert _decisions(a, msg_id) == [("deliver", ""), ("drop", "connection_ending")]


@pytest.mark.hosts("embedded")
async def test_a_delivery_waiting_for_the_sdk_to_serve_isnt_handed_over_after_the_end(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The runtime is up, but the SDK isn't serving (not yet, or no more)."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    tap = a.adapter
    assert isinstance(tap, EmbeddedTap)
    inner = tap.inner
    assert inner is not None
    msg_id = await _parked(a, b, gid, a._stop_serving)
    await a.daemon.rules.revoke(gid)
    await a.wait(_gone(a, b, gid))
    assert a.sdk is not None
    ready = asyncio.Event()
    a._serving = asyncio.ensure_future(a.sdk.serve(ready=ready))
    await asyncio.wait_for(ready.wait(), WAIT)
    await a.idle()
    await a.wait(lambda: not inner.waiting)
    assert _handled(a, msg_id) == []
    assert a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "dropped"
    # Admitted when it was received (that audit row), then dropped by the end.
    assert _decisions(a, msg_id) == [("deliver", ""), ("drop", "connection_ending")]


@pytest.mark.hosts("daemon")
async def test_a_delivery_parked_in_two_adapters_reaches_neither_after_the_end(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two SDK adapters on the group both hold bob's message, paused. The
    connection ends (its removal fails), one adapter resumes, the human
    abandons the removal, the other resumes: the dropped message reaches
    neither, whatever the order."""
    got: dict[str, list[dict[str, Any]]] = {"sdk": [], "sdk2": []}
    built: dict[str, CallbackAdapter] = {}

    def make(_cfg: Any, clock: Any) -> list[Any]:
        for name in ("sdk", "sdk2"):

            async def on_message(payload: dict[str, Any], name: str = name) -> None:
                got[name].append(payload)

            async def on_event(_payload: dict[str, Any]) -> None:
                return None

            built[name] = CallbackAdapter(on_message, on_event, clock, name=name)
            built[name].open()
        return list(built.values())

    a, b, gid = await _connected_by_rule(
        cluster, monkeypatch, default_adapter="sdk", make_adapters=make
    )
    a.daemon.set_adapters(gid, list(got))
    _failing_removes(a, monkeypatch)
    first = b.daemon.send_message(gid, {"text": "from bob, earlier"})
    await a.wait(lambda: a.daemon.store.inbox_state(b.daemon.mailbox, first) == "done")
    for adapter in built.values():
        adapter.pause()
    msg_id = b.daemon.send_message(gid, {"text": "from bob, parked in two"})

    async def both_waiting() -> None:
        while not all(adapter.waiting for adapter in built.values()):  # noqa: ASYNC110
            await asyncio.sleep(0.001)

    await asyncio.wait_for(both_waiting(), WAIT)
    await a.daemon.rules.revoke(gid)
    await a.wait(
        lambda: any(
            e["type"] == "auto_connection_end_failed" for e in a.daemon.store.events(limit=1000)
        )
    )
    built["sdk"].open()
    await a.wait(lambda: not built["sdk"].waiting)
    await a.daemon.rules.revoke(gid, b.me, abandon=True)
    built["sdk2"].open()
    await a.wait(lambda: not built["sdk2"].waiting)
    await a.idle()
    for name, payloads in got.items():
        assert [p for p in payloads if p.get("msg_id") == msg_id] == [], name
    assert a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "dropped"


@pytest.mark.hosts("daemon")
async def test_a_message_for_the_local_a2a_agent_waiting_on_its_card_isnt_sent_after_the_end(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The A2A adapter loads the local agent's card before its first call:
    bob's message waits there when the connection ends, and isn't sent to
    the agent once the card arrives."""
    executor = HelloWorldExecutor()
    agent = AgentServer(executor, "alice-agent")
    await agent.start()
    try:
        monkeypatch.setitem(KINDS, PINNED.name, PINNED)
        a = await a2a_node(cluster, "alice", agent, auto_approve=False)
        a.daemon.rules.gate = PeerGate(enabled=True, config_locked=True)
        adapter = a2a_of(a)
        gate, waiting = asyncio.Event(), asyncio.Event()
        load = adapter._load_card

        async def slow_load() -> bool:
            waiting.set()
            await gate.wait()  # the local agent's card endpoint, slow
            return await load()

        monkeypatch.setattr(adapter, "_load_card", slow_load)
        adapter._client = None
        b = await cluster.node("bob")
        a.daemon.store.put_trust_rule(
            {
                "name": "partners",
                "kind": "pinned",
                "enabled": True,
                "created_at": 0,
                "changed_at": 0,
                "caps": {
                    "new_per_hour": 10,
                    "new_per_day": 20,
                    "open_at_once": 50,
                    "lifetime_secs": None,
                },
                "profile": "standard",
                "purpose": None,
                "fields": {"identities": [b.me]},
            }
        )
        gid = a.daemon.create_group("Rules", "Members a rule connected")
        await a.idle()
        url = (await a.daemon.create_invite(gid))["url"]
        await b.daemon.accept_invite(url)
        await b.wait(lambda: b.daemon.store.group(gid) is not None)
        await cluster.settle(gid, 1)
        msg_id = b.daemon.send_message(gid, {"text": "for alice's agent"})
        await asyncio.wait_for(waiting.wait(), WAIT)
        await a.daemon.rules.revoke(gid)
        await a.wait(_gone(a, b, gid))
        gate.set()
        await a.wait(lambda: adapter._client is not None)
        await a.idle()
        assert executor.received == []
        assert a.daemon.store.inbox_state(b.daemon.mailbox, msg_id) == "dropped"
    finally:
        await agent.stop()


# -- a rule's instance, and an instance of the same identity the human approved -------


async def _second_instance(cluster: Cluster, a: Node, b: Node, gid: str) -> Node:
    """Another instance of bob's identity, which the human approved into
    alice's group (the rule's connection is bob's first instance only)."""
    b2 = await cluster.node("bob-2", identity_of=b)
    url = (await a.daemon.create_invite(gid))["url"]
    await b2.daemon.accept_invite(url)
    await a.wait(lambda: len(a.daemon.join_approvals()) == 1)
    a.daemon.approve(a.daemon.join_approvals()[0]["request_id"])
    await b2.wait(lambda: b2.daemon.store.group(gid) is not None)
    await cluster.settle(gid, a.epoch(gid))
    return b2


def _instance_gone(a: Node, b: Node, gid: str) -> Callable[[], bool]:
    """Bob's first instance (the rule's) is out of alice's group."""
    instance = b.daemon.instance.instance_id_hex
    return lambda: (
        not any(
            i["instance_id"] == instance
            for m in a.daemon.store.members(gid)
            if m.identity == b.me
            for i in m.instances
        )
    )


def _told(a: Node, kind: str) -> list[dict[str, Any]]:
    return [e for e in a.daemon.store.events(limit=1000) if e["type"] == kind]


async def _heard(a: Node, b2: Node, gid: str, text: str) -> str:
    """``b2`` sends; alice's agent gets it."""
    msg_id = b2.daemon.send_message(gid, {"text": text})
    await a.wait(lambda: a.daemon.store.inbox_state(b2.daemon.mailbox, msg_id) == "done")
    assert _decisions(a, msg_id) == [("deliver", "")]
    return msg_id


@pytest.mark.parametrize("how", ["revoked", "rule_disabled", "lifetime"])
async def test_a_connection_ends_when_its_own_instance_is_gone(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """The rule brought in bob's first instance; the human approved a second
    one. Ending the connection removes the first only: once it is out, the
    connection has ended, alice can send, and the second is heard."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    b2 = await _second_instance(cluster, a, b, gid)
    await _end(a, cluster, gid, how)
    await a.wait(_instance_gone(a, b, gid))
    await a.wait(lambda: a.daemon.store.auto_connections(gid)[b.me]["ended_at"] is not None)
    assert b.me in {m.identity for m in a.daemon.store.members(gid)}
    assert [e["data"]["reason"] for e in _told(a, "auto_connection_ended")] == [how]
    assert _told(a, "auto_connection_end_failed") == []
    a.daemon.send_message(gid, {"text": "to the group, again"})
    await a.idle()
    await _heard(a, b2, gid, "from bob's second instance")
    assert a.adapter.texts(gid)[-1:] == ["from bob's second instance"]


async def test_the_human_approved_instance_is_heard_while_the_rules_is_ending(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The hold is the rule's instance's: while its removal can't land,
    the rule's instance is dropped and the instance the human approved is
    delivered."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    b2 = await _second_instance(cluster, a, b, gid)
    _failing_removes(a, monkeypatch)
    await a.daemon.rules.revoke(gid)
    await a.wait(lambda: bool(_told(a, "auto_connection_end_failed")))
    held = b.daemon.send_message(gid, {"text": "from the rule's instance"})
    await a.wait(lambda: a.daemon.store.inbox_state(b.daemon.mailbox, held) is not None)
    assert _decisions(a, held)[-1] == ("drop", "connection_ending")
    await _heard(a, b2, gid, "from bob's second instance")
    assert a.adapter.texts(gid)[-1:] == ["from bob's second instance"]


async def test_a_late_message_from_the_removed_rule_instance_is_dropped(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Written by the rule's instance in the old epoch, handed over after its
    removal: dropped, though its identity is still a member (the instance
    the human approved)."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    await _second_instance(cluster, a, b, gid)
    held = await _sent_then_held(a, b, gid)
    await a.daemon.rules.revoke(gid)
    await a.wait(_instance_gone(a, b, gid))
    await held.release()
    msg_id = held.frames[-1]["env"]["msg_id"]
    await a.wait(lambda: bool(_decisions(a, msg_id)))
    assert _decisions(a, msg_id) == [("drop", "connection_ending")]
    assert a.adapter.texts(gid) == []


async def test_a_connection_ends_when_its_instance_leaves_on_its_own(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rule's instance leaves; the identity stays (the human's instance):
    the connection has ended (``left``)."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    await _second_instance(cluster, a, b, gid)
    await b.daemon.leave(gid)
    await a.wait(_instance_gone(a, b, gid))
    await a.wait(lambda: a.daemon.store.auto_connections(gid)[b.me]["ended_at"] is not None)
    assert [e["data"]["reason"] for e in _told(a, "auto_connection_ended")] == ["left"]


async def test_a_second_rule_doesnt_take_over_an_identitys_connection_in_a_group(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two rules cover bob. One connected his first instance; his second
    instance's request to the same group goes to the human, not to the
    other rule (a connection is one per group and identity): the first
    connection stays whole, and revoking it still ends it."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    first = a.daemon.store.trust_rule("partners")
    assert first is not None
    a.daemon.store.put_trust_rule({**first, "name": "z-partners"})
    row = a.daemon.store.auto_connections(gid)[b.me]
    b2 = await cluster.node("bob-2", identity_of=b)
    url = (await a.daemon.create_invite(gid))["url"]
    await b2.daemon.accept_invite(url)
    await a.wait(lambda: len(a.daemon.join_approvals()) == 1)
    assert a.daemon.store.auto_connections(gid)[b.me] == row
    assert len(_told(a, "auto_approved")) == 1
    a.daemon.approve(a.daemon.join_approvals()[0]["request_id"])
    await b2.wait(lambda: b2.daemon.store.group(gid) is not None)
    await cluster.settle(gid, a.epoch(gid))
    await a.daemon.rules.revoke(gid, b.me)
    await a.wait(_instance_gone(a, b, gid))
    await a.wait(lambda: a.daemon.store.auto_connections(gid)[b.me]["ended_at"] is not None)
    assert [e["data"]["rule"] for e in _told(a, "auto_connection_ended")] == ["partners"]
    await _heard(a, b2, gid, "from bob's second instance")


async def _knocked(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random, tag: str, *, by_rule: bool
) -> tuple[list[tuple[str, int]], dict[str, Any], tuple[Any, ...]]:
    """A knock on a fresh listing, approved by a rule or by the human the
    moment it waits, then one message each way: every frame the knocker's
    relay connection delivered (with each envelope's kind and size), its view
    of the group it joined, and what the owner's agent was told of it."""
    owner = await cluster.node(f"owner-{tag}", directories=(directory.config,), auto_approve=False)
    name = unique_name(rng)
    await publish(owner, directory, name)
    k = await cluster.node(f"knocker-{tag}", directories=(directory.config,))
    if by_rule:
        owner.daemon.rules.gate = PeerGate(enabled=True, config_locked=True)
        owner.daemon.store.put_trust_rule(
            {
                "name": "partners",
                "kind": "pinned",
                "enabled": True,
                "created_at": 0,
                "changed_at": 0,
                "caps": {
                    "new_per_hour": 10,
                    "new_per_day": 20,
                    "open_at_once": 50,
                    "lifetime_secs": None,
                },
                "profile": "standard",
                "purpose": None,
                "fields": {"identities": [k.me]},
            }
        )
    seen: list[tuple[str, int]] = []

    def tap(frame: dict[str, Any]) -> list[dict[str, Any]]:
        t = str(frame.get("t"))
        if t == "drained":
            # The end of the knocker's own connection's first drain, before
            # anything of the knock: when it lands is the connection's timing.
            return [frame]
        if t == "deliver":
            env = frame.get("env") or {}
            seen.append((f"deliver:{env.get('kind')}", len(str(env.get("ct", "")))))
        else:
            seen.append((t, 0))
        return [frame]

    k.proxy.server_filters.append(tap)
    ref = f"{directory.host}/a/{name}"
    shown = await k.runtime.agent.knock_inspect(ref)
    sent = await k.runtime.agent.knock(ref, listing_sha256=shown["listing"]["sha256"])
    if not by_rule:
        (request,) = await pending(owner)
        owner.daemon.approve(request["request_id"])
    gid = await joined(k, sent["knock_id"])
    await cluster.settle(gid, 1)
    k.daemon.send_message(gid, {"text": "from the knocker"})
    # The owner answers only once the knocker has read the relay's answer to
    # its own send, so the relay's order of the two is the same in every run
    # (SPEC 8.3, "Order on the connection").
    await k.idle()
    await owner.wait(lambda: any(d.sender.identity == k.me for d in owner.adapter.deliveries))
    owner.daemon.send_message(gid, {"text": "from the owner"})
    assert await k.wait_texts(gid, 1) == ["from the owner"]
    await k.idle()
    await owner.idle()
    k.proxy.server_filters.remove(tap)
    info = k.daemon.group_info(gid)
    (other,) = [m for m in info["members"] if m["identity"] == owner.me]
    view = {
        "purpose": info["purpose"],
        "origin": info["origin"]["kind"],
        "trust_state": info["trust_state"],
        "owner": {key: other[key] for key in ("verified", "display_name", "trust") if key in other},
        "members": len(info["members"]),
    }
    if by_rule:
        assert owner.daemon.store.auto_connections(gid)[k.me]["rule"] == "partners"
    d = next(d for d in owner.adapter.deliveries if d.sender.identity == k.me)
    told = (d.sender.trust, d.sender.anchor, d.trust_state.get("auto_members"))
    return seen, view, told


async def test_a_knocker_cant_tell_a_rules_approval_from_the_humans_but_by_its_timing(
    cluster: Cluster,
    directory: DirectoryProcess,
    rng: random.Random,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ADR-007 Decision 2: the knocker isn't told how its knock was approved.
    On the wire, a rule's approval and the human's are the same frames in the
    same order, envelopes of the same sizes, through the join and a message
    each way, and the knocker sees the same group. The differences are how
    long the approval took, and the owner's own agent, which is told the
    member is ``auto`` and could say so (SPEC §12, docs/safety.md)."""
    monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    rule_frames, rule_view, rule_told = await _knocked(
        cluster, directory, rng, "rule", by_rule=True
    )
    human_frames, human_view, human_told = await _knocked(
        cluster, directory, rng, "human", by_rule=False
    )
    assert rule_frames == human_frames
    assert rule_view == human_view
    kinds = [kind for kind, _ in rule_frames]
    assert kinds[:2] == ["accepted", "deliver:welcome_wrapped"]
    assert "deliver:application" in kinds
    # The owner's agent channel: it is told, and its replies can show it.
    assert (rule_told, human_told) == (("auto", "pinned", 1), ("unverified", None, 0))


# -- the pinned kind as registered, end to end (ADR-007 Decision 4) ----------------------


async def _real_pin(node: Node, *entries: dict[str, Any]) -> None:
    """The production `pinned` rule, committed through the human's preview."""
    rules = node.daemon.rules
    body: dict[str, Any] = {"name": "pinned", "fields": {"entries": list(entries)}}
    exists = node.daemon.store.trust_rule("pinned") is not None
    body |= {"action": "change"} if exists else {"action": "create", "kind": "pinned"}
    preview = rules.preview(body)
    await rules.commit({**body, "hash": preview["hash"]})


def _fingerprint(identity: str) -> str:
    return str(ac.fingerprint(unb64(identity.removeprefix("ac:v0:"))))


async def _pinned_alice(cluster: Cluster) -> tuple[Node, Node, str]:
    """Alice runs in the separate-OS-user mode; bob will join her group."""
    a = await cluster.node("alice", auto_approve=False)
    a.daemon.rules.gate = PeerGate(enabled=True, config_locked=True)
    b = await cluster.node("bob")
    gid = a.daemon.create_group("Pinned", "Bob's machines")
    await a.idle()
    return a, b, gid


async def _join(cluster: Cluster, b: Node, gid: str, url: str, epoch: int) -> None:
    await b.daemon.accept_invite(url)
    await b.wait(lambda: b.daemon.store.group(gid) is not None)
    await cluster.settle(gid, epoch)


@pytest.mark.parametrize("by", ["identity", "fingerprint"])
async def test_a_pinned_identity_joins_a_pinned_only_invite_without_the_human(
    cluster: Cluster, by: str
) -> None:
    a, b, gid = await _pinned_alice(cluster)
    value = b.me if by == "identity" else _fingerprint(b.me)
    await _real_pin(a, {by: value, "label": "bob's laptop"})
    url = (await a.daemon.create_invite(gid, pinned_only=True))["url"]
    await _join(cluster, b, gid, url, 1)
    assert a.daemon.join_approvals() == []
    m = member(a, gid, b.me)
    assert (m["verified"], m["trust"], m["anchor"]) == (False, "auto", "pinned")
    (c,) = a.daemon.automatic()
    assert (c["rule"], c["detail"], c["state"]) == ("pinned", "bob's laptop", "auto")


async def test_an_ordinary_invite_from_a_pinned_identity_waits_for_the_human(
    cluster: Cluster,
) -> None:
    a, b, gid = await _pinned_alice(cluster)
    await _real_pin(a, {"identity": b.me})
    url = (await a.daemon.create_invite(gid))["url"]
    accepting = asyncio.ensure_future(b.daemon.accept_invite(url))
    await a.wait(lambda: len(a.daemon.join_approvals()) == 1)
    assert a.daemon.store.auto_connections(gid) == {}
    accepting.cancel()


async def _pinned_member(cluster: Cluster) -> tuple[Node, Node, str]:
    a, b, gid = await _pinned_alice(cluster)
    await _real_pin(a, {"identity": b.me})
    url = (await a.daemon.create_invite(gid, pinned_only=True))["url"]
    await _join(cluster, b, gid, url, 1)
    return a, b, gid


async def test_a_pinned_connection_is_revoked_like_any_other(cluster: Cluster) -> None:
    a, b, gid = await _pinned_member(cluster)
    out = await a.daemon.rules.revoke(gid)
    assert (out["identity"], out["rules_still_matching"]) == (b.me, ["pinned"])
    await a.wait(lambda: b.me not in {m.identity for m in a.daemon.store.members(gid)})
    assert ended(a) == [{"rule": "pinned", "group_id": gid, "identity": b.me, "reason": "revoked"}]


async def test_the_kill_switch_ends_the_pinned_rules_connections(cluster: Cluster) -> None:
    a, b, gid = await _pinned_member(cluster)
    rule = await a.daemon.rules.disable("pinned", end_connections=True)
    assert rule["enabled"] is False
    await a.wait(lambda: b.me not in {m.identity for m in a.daemon.store.members(gid)})
    assert ended(a) == [
        {"rule": "pinned", "group_id": gid, "identity": b.me, "reason": "rule_disabled"}
    ]
