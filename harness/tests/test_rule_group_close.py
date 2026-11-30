"""A group a standing rule made is closed once revoking its peer leaves
this instance alone in it (ADR-007 Decision 8, docs/safety.md "Oversight").

A knock a rule approved makes a new group for the knocker. When the human
revokes that connection, or ends it with the kill switch, and the removal
lands, nobody is left to talk to: the owner leaves the group as a sole
member does (its local state goes, the agent hears ``left``), and the
human's record of the connection stays. A group with anyone or anything
else in it stays: another instance of the owner's identity, an invite or a
join request in flight, a group the human made, or a removal that failed.
"""

from __future__ import annotations

import random
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.isolation import PeerGate
from agentconnect.relay import unb64
from agentconnect.runtime.engine import DaemonError
from agentconnect.runtime.trust import KINDS
from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.directory import DirectoryProcess

from .test_knocks import joined, publish, unique_name
from .test_rules_auto import PINNED, _connected_by_rule, _failing_removes


def _status(n: Node, gid: str) -> str | None:
    g = n.daemon.store.group(gid)
    return None if g is None else g.status


def _members(n: Node, gid: str) -> set[str]:
    return {m.identity for m in n.daemon.store.members(gid)}


async def _knocked_by_rule(
    cluster: Cluster, directory: DirectoryProcess, rng: random.Random
) -> tuple[Node, Node, str]:
    """The owner's rule `partners` approved the knocker's knock: a group of
    the two of them, which the rule made."""
    owner = await cluster.node("owner", directories=(directory.config,), auto_approve=False)
    name = unique_name(rng)
    await publish(owner, directory, name)
    k = await cluster.node("knocker", directories=(directory.config,))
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
    ref = f"{directory.host}/a/{name}"
    shown = await k.runtime.agent.knock_inspect(ref)
    sent = await k.runtime.agent.knock(ref, listing_sha256=shown["listing"]["sha256"])
    gid = await joined(k, sent["knock_id"])
    await cluster.settle(gid, 1)
    assert owner.daemon.store.auto_connections(gid)[k.me]["rule"] == "partners"
    return owner, k, gid


async def _end(owner: Node, gid: str, how: str) -> None:
    if how == "revoke":
        await owner.daemon.rules.revoke(gid)
    else:
        await owner.daemon.rules.disable("partners", end_connections=True)


async def _removal_landed(owner: Node, k: Node, gid: str) -> None:
    """The knocker's removal is in; the owner's timer has had its pass."""
    await owner.wait(lambda: _status(owner, gid) != "active" or k.me not in _members(owner, gid))
    await owner.daemon.groups.step()


@pytest.mark.parametrize("how", ["revoke", "kill_switch"])
async def test_revoking_the_only_peer_of_a_group_a_rule_made_closes_it(
    cluster: Cluster,
    directory: DirectoryProcess,
    rng: random.Random,
    monkeypatch: pytest.MonkeyPatch,
    how: str,
) -> None:
    monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    owner, k, gid = await _knocked_by_rule(cluster, directory, rng)
    await _end(owner, gid, how)
    await owner.wait(lambda: _status(owner, gid) == "left")
    await k.wait(lambda: _status(k, gid) == "removed")
    # The owner's state for the group is gone, as after any leave.
    with pytest.raises(ac.AgentConnectError):
        owner.daemon.client.members(unb64(gid))
    # The agent hears the group closed the way any closed group does.
    (left,) = owner.adapter.of_type("left")
    assert left.group_id == gid
    assert left.data == {"confirmed": True}
    # The human's record stays: the connection, ended and why, and its audit.
    (connection,) = [c for c in owner.daemon.rules.automatic() if c["group_id"] == gid]
    assert (connection["identity"], connection["state"]) == (k.me, "ended")
    reason = "revoked" if how == "revoke" else "rule_disabled"
    ended = [
        e["data"]["reason"]
        for e in owner.daemon.store.events(limit=1000)
        if e["type"] == "auto_connection_ended"
    ]
    assert ended == [reason]
    # Nothing more is sent to the group, and the agent can't send to it.
    with pytest.raises(DaemonError):
        owner.daemon.send_message(gid, {"text": "anyone?"})


async def test_a_group_with_another_instance_of_the_owner_stays(
    cluster: Cluster,
    directory: DirectoryProcess,
    rng: random.Random,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    owner, k, gid = await _knocked_by_rule(cluster, directory, rng)
    replica = await cluster.node("owner-2", identity_of=owner)
    url = (await owner.daemon.create_invite(gid, replica=True))["url"]
    await replica.daemon.accept_invite(url)
    (request,) = await _pending_joins(owner)
    owner.daemon.approve(request["request_id"])
    await replica.wait(lambda: _status(replica, gid) == "active")
    await cluster.settle(gid, 2)
    await owner.daemon.rules.revoke(gid, k.me)
    await _removal_landed(owner, k, gid)
    assert _status(owner, gid) == "active"
    assert _members(owner, gid) == {owner.me}


async def _pending_joins(owner: Node) -> list[dict[str, Any]]:
    await owner.wait(lambda: bool(owner.daemon.join_approvals()))
    return owner.daemon.join_approvals()


async def test_a_group_with_an_invite_in_flight_stays(
    cluster: Cluster,
    directory: DirectoryProcess,
    rng: random.Random,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The human asked someone else in: the group is still wanted."""
    monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    owner, k, gid = await _knocked_by_rule(cluster, directory, rng)
    await owner.daemon.create_invite(gid)
    await owner.daemon.rules.revoke(gid)
    await _removal_landed(owner, k, gid)
    assert _status(owner, gid) == "active"
    assert _members(owner, gid) == {owner.me}


async def test_a_group_the_human_made_stays_when_its_rule_member_goes(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rule let bob join alice's own group: revoking him leaves her group
    as it is, as any member leaving would."""
    a, b, gid = await _connected_by_rule(cluster, monkeypatch)
    await a.daemon.rules.revoke(gid)
    await _removal_landed(a, b, gid)
    assert _status(a, gid) == "active"
    assert _members(a, gid) == {a.me}


async def test_a_group_whose_removal_failed_stays_held(
    cluster: Cluster,
    directory: DirectoryProcess,
    rng: random.Random,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    owner, k, gid = await _knocked_by_rule(cluster, directory, rng)
    _failing_removes(owner, monkeypatch)
    await owner.daemon.rules.revoke(gid)
    await owner.wait(
        lambda: any(
            e["type"] == "auto_connection_end_failed" for e in owner.daemon.store.events(limit=1000)
        )
    )
    await owner.daemon.groups.step()
    assert _status(owner, gid) == "active"
    assert k.me in _members(owner, gid)


@pytest.mark.parametrize("point", ["alone.in_tx", "alone.after_tx"])
async def test_a_crash_while_closing_closes_it_once_after_the_restart(
    cluster: Cluster,
    directory: DirectoryProcess,
    rng: random.Random,
    monkeypatch: pytest.MonkeyPatch,
    point: str,
) -> None:
    monkeypatch.setitem(KINDS, PINNED.name, PINNED)
    owner, _k, gid = await _knocked_by_rule(cluster, directory, rng)
    owner.daemon.failpoints.arm(point, "crash")
    await owner.daemon.rules.revoke(gid)
    await owner.wait(lambda: point in owner.daemon.failpoints.fired)
    owner.events_may_fail = True
    await owner.restart()
    await owner.wait(lambda: _status(owner, gid) == "left")
    with pytest.raises(ac.AgentConnectError):
        owner.daemon.client.members(unb64(gid))
    lefts = [e for e in owner.daemon.store.events(limit=1000) if e["type"] == "left"]
    assert len(lefts) == 1
