"""An instance invited back into a group it was removed from, or that it fell
out of sync with, becomes a working member again (SPEC §8: an out-of-sync
member rejoins with a new invite; §9.1: an instance whose leaf was removed
may be added again). Nothing of the old membership carries over, and an
old Welcome can't bring it back."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.backoff import Backoff
from agentconnect.isolation import PeerGate
from agentconnect.runtime.engine import Postponed
from agentconnect.runtime.trust import PINNED
from agentconnect_harness.cluster import WAIT, Cluster, Node, verify
from agentconnect_harness.rust_node import ApiCallError
from agentconnect_harness.twin import stored
from agentconnect_harness.wire import b64, new_msg_id, unb64

pytestmark = pytest.mark.rust_wired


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
    b = await cluster.node("bob", serve_api=True)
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


# It holds the row back inside the running daemon. On the node,
# runtime/src/node/groups/rejoin_tests.rs (a_rejoin_does_what_the_python_records)
# covers it.
@pytest.mark.hosts("daemon", "embedded")
async def test_a_send_queued_for_the_old_membership_isnt_sent_to_the_new_one(
    cluster: Cluster,
) -> None:
    """A message bob's agent queued while he was in the group, still queued
    when he rejoins: it fails (``send_failed``, ``rejoined``) instead of
    going out to the new membership. (The outbox normally fails a row for a
    group it isn't in at once; it is held back here until the rejoin.)"""
    a, b, gid = await _pair(cluster)
    await a.remove_member(gid, b.me)
    await b.wait(lambda: _status(b, gid) == "removed")
    msg_id = "old-membership-msg"
    # Queued and held back (postponed far into the clock's future) in one
    # step, so the outbox doesn't fail it before the rejoin.
    seq = b.daemon.store.enqueue(
        "app",
        gid,
        {"msg_id": msg_id, "inner": {"kind": "a2a.message", "body": {"text": "stale"}}},
        b.daemon.now(),
    )
    b.daemon._postponed[seq] = Postponed(b.daemon.now() + 10**9, Backoff(base=1.0, cap=60.0))
    await _invite_back(cluster, a, b, gid)
    failed = [
        e["data"]
        for e in b.daemon.store.events(limit=1000)
        if e["type"] == "send_failed" and e["data"].get("msg_id") == msg_id
    ]
    assert failed == [{"msg_id": msg_id, "code": "rejoined"}]
    assert all(r.seq != seq for r in b.daemon.store.outbox())
    await _talk(a, b, gid, "after")
    assert "stale" not in a.adapter.texts(gid)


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


def _mallory(cluster: Cluster, gid: str) -> ac.Client:
    """Mallory, who knows G's id: her own group with that id, made where a
    relay that hosts it (as a malicious one would) could deliver her
    Welcome to bob."""
    identity = ac.Identity._generate_for_testing(cluster.rng.getrandbits(63))
    now = int(cluster.clock.now().timestamp())
    instance = identity._create_instance_for_testing(cluster.rng.getrandbits(63), now)
    m = ac.Client._seeded_for_testing(None, instance.to_secret_bytes(), cluster.rng.getrandbits(63))
    m._set_time_for_testing(now)
    m._create_group_with_id_for_testing("Ops", "Deploys", unb64(gid))
    return m


async def _hijack(cluster: Cluster, b: Node, gid: str, rejoin: dict[str, Any] | None) -> None:
    """Bob has a pending join for Mallory's invite (with ``rejoin``, as if
    he asked to rejoin G with it); her Welcome for her group with G's id
    reaches his runtime."""
    m = _mallory(cluster, gid)
    invite = m.create_invite(cluster.relay.host)
    link = ac.parse_invite_url(invite.url)
    request = b.daemon.client.create_join_request(link, "bob")
    meta = {
        "invite_id": invite.invite_id_b64,
        "group_name": "Ops",
        "inviter_name": "mallory",
        "purpose": "Deploys",
        "expires_at": invite.expires_at,
        "max_uses": 1,
        "uses_left": 1,
        "member_count": 1,
        "status": "open",
        "protocol": 0,
    }
    b.daemon.keystore.put(f"join/{invite.invite_id_b64}", invite.url.encode())
    b.daemon.store.add_join(invite.invite_id_b64, meta, "bob", b.daemon.now())
    if rejoin is not None:
        b.daemon.store.kv_set(f"join_rejoin/{invite.invite_id_b64}", json.dumps(rejoin))
    verified = m.verify_join_request(request, invite, b.daemon.mailbox)
    out = m.add_member(unb64(gid), verified, invite)
    m.confirm_pending_commit(unb64(gid), str(out["msg_id"]))
    env = {
        "v": 0,
        "kind": "welcome_wrapped",
        "msg_id": f"hijack-{invite.invite_id_b64}",
        "sender": m.mailbox_id,
        "ct": b64(out["welcome"]),
    }
    assert await b.daemon._on_welcome(env) is None


# It hands the Welcome to the running daemon. The core, which both runtimes share,
# refuses it: core/src/group/rejoin_tests.rs
# (another_group_reusing_the_id_is_refused_whether_rejoining_or_not).
@pytest.mark.hosts("daemon", "embedded")
@pytest.mark.parametrize("state", ["removed", "out_of_sync"])
async def test_another_group_reusing_the_id_takes_nothing_over(
    cluster: Cluster, state: str
) -> None:
    """Mallory makes her own group with G's id and invites bob. As a plain
    invite it is a group id bob knows; as a rejoin of G it has another
    creator. Either way it is refused: bob's G row, members and history are
    as they were, and nothing of Mallory's is joined."""
    a, b, gid = await _pair(cluster)
    if state == "removed":
        await a.remove_member(gid, b.me)
        await b.wait(lambda: _status(b, gid) == "removed")
    else:
        await _lose_a_commit(b, gid)
    row, members = _row_fields(b, gid), _members(b, gid)
    history = list(_types(b, gid))
    epoch = b.epoch(gid) if state == "out_of_sync" else None
    await _hijack(cluster, b, gid, None)
    await _hijack(cluster, b, gid, {"group_id": gid, "created_by": a.me, "roster": [a.me, b.me]})
    await b.wait(lambda: len(_failed(b)) == 2)
    assert _failed(b) == [
        "a Welcome for a group id already in use",
        "rejoin mismatch: created_by",
    ]
    assert _row_fields(b, gid) == row
    assert _members(b, gid) == members
    assert _types(b, gid) == history
    if epoch is not None:
        assert b.epoch(gid) == epoch  # still the state it held


def _row_fields(n: Node, gid: str) -> tuple[Any, ...]:
    g = n.daemon.store.group(gid)
    assert g is not None
    return (g.name, g.purpose, g.status, g.out_of_sync, g.epoch, g.policy)


# -- a pinned peer the human revoked from a group (ADR-007 Decision 4) -------------


async def _pinned_then_revoked(cluster: Cluster) -> tuple[Node, Node, str]:
    """Bob, pinned, joins alice's group through a --pinned-only invite, and
    alice's human revokes that connection."""
    a = await cluster.node("alice", auto_approve=False)
    a.daemon.rules.gate = PeerGate(enabled=True, config_locked=True)
    b = await cluster.node("bob")
    gid = await a.create_group("Ops", "Deploys")
    await a.idle()
    a.daemon.store.put_trust_rule(
        {
            "name": "pinned",
            "kind": PINNED.name,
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
            "fields": {"entries": [{"identity": b.me, "label": None}]},
        }
    )
    url = (await a.create_invite(gid, pinned_only=True))["url"]
    await b.accept_invite(url)
    await b.wait(lambda: _status(b, gid) == "active")
    await cluster.settle(gid, a.epoch(gid))
    await a.daemon.rules.revoke(gid, b.me)
    await b.wait(lambda: _status(b, gid) == "removed")
    await a.wait(lambda: b.me not in _members(a, gid))
    return a, b, gid


def _asked(a: Node, identity: str) -> Callable[[], bool]:
    return lambda: [x["identity"] for x in a.daemon.join_approvals()] == [identity]


# It reads the running store. On the node, runtime/tests/join_record_vectors.rs
# (a_verified_request_is_recorded_as_the_python_does) covers it.
@pytest.mark.hosts("daemon", "embedded")
@pytest.mark.parametrize("rejoin", [False, True])
async def test_a_pinned_peer_the_human_revoked_from_a_group_asks_to_come_back(
    cluster: Cluster, rejoin: bool
) -> None:
    """Revoking is the human's decision about this identity in this group:
    the pinned rule doesn't re-admit it there, with or without --rejoin. Its
    next join waits for alice's human, and no Add is made unasked (without
    --rejoin, bob's daemon would refuse its Welcome and leave a dead leaf)."""
    a, b, gid = await _pinned_then_revoked(cluster)
    epoch = a.epoch(gid)
    url = (await a.create_invite(gid, pinned_only=True))["url"]
    await b.accept_invite(url, **({"rejoin": gid} if rejoin else {}))
    await a.wait(_asked(a, b.me))
    row = a.daemon.store.auto_connections(gid)[b.me]
    assert (row["ending"], row["ended_at"] is not None) == ("revoked", True)
    assert a.daemon.store.approvals("approving") == []
    assert a.epoch(gid) == epoch
    assert b.me not in _members(a, gid)


# It reads the running store. On the node, runtime/tests/trust_store_vectors.rs
# (the purge) and runtime/tests/approvals_vectors.rs (the human's approval) cover it.
@pytest.mark.hosts("daemon", "embedded")
async def test_the_human_revoke_holds_past_the_purge_until_the_human_approves(
    cluster: Cluster,
) -> None:
    """The hold outlives the audit retention's purge of ended connections,
    and goes once alice's human approves bob back into the group."""
    a, b, gid = await _pinned_then_revoked(cluster)
    ended = a.daemon.store.auto_connections(gid)[b.me]["ended_at"]
    a.daemon.store.purge_auto_connections(int(ended) + 1)  # what day 31's pass does
    assert a.daemon.store.auto_connections(gid)[b.me]["ending"] == "revoked"
    url = (await a.create_invite(gid, pinned_only=True))["url"]
    await b.accept_invite(url, rejoin=gid)
    await a.wait(_asked(a, b.me))
    (request,) = a.daemon.join_approvals()
    a.daemon.approve(request["request_id"])
    assert b.me not in a.daemon.store.auto_connections(gid)
    await b.wait(_active(b, gid))
