"""Introductions end to end (ADR-007 Decision 5): real daemons, a real
relay. Bob, in a group of two with Alice, introduces Carol; Alice's
`introductions` rule then lets Carol join on an invite made for it, and
nobody is asked."""

from __future__ import annotations

import pytest

from agentconnect.isolation import PeerGate
from agentconnect.runtime.errors import ApiError
from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.rust_node import ApiCallError

pytestmark = pytest.mark.rust_wired


def _status(n: Node, gid: str) -> str | None:
    g = n.group_info(gid)
    return None if g is None else str(g["status"])


async def _pair(cluster: Cluster) -> tuple[Node, Node, str]:
    """Alice and Bob in a group of two, Alice's rules on, Bob listed.
    Alice is a Python node, whose standing rules the scenario sets up
    through the daemon; Bob is on the cluster's host."""
    a = await cluster.node("alice", auto_approve=True, host=cluster.python_host)
    a.daemon.rules.gate = PeerGate(enabled=True, config_locked=True)
    b = await cluster.node("bob")
    gid = a.daemon.create_group("Pair", "")
    await a.idle()
    url = (await a.daemon.create_invite(gid))["url"]
    await b.accept_invite(url)
    await b.wait(lambda: _status(b, gid) == "active")
    await cluster.settle(gid, a.epoch(gid))
    a.daemon.store.put_trust_rule(
        {
            "name": "intros",
            "kind": "introductions",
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
            "fields": {"from": [b.me], "require_verified": False, "accept_agent": False},
        }
    )
    return a, b, gid


async def test_an_introduced_peer_joins_without_asking(cluster: Cluster) -> None:
    a, b, pair = await _pair(cluster)
    c = await cluster.node("carol")
    sent = await b.introduce(pair, c.me)
    assert (sent["recipient"], sent["introduced"]) == (a.me, c.me)
    await a.wait(lambda: any(e["type"] == "introduction_received" for e in a.daemon.store.events()))
    # The introduction never reached Alice's agent.
    assert not [m for m in a.adapter.texts(pair) if "introduction" in m]
    gid = a.daemon.create_group("Ops", "")
    await a.idle()
    url = (await a.daemon.create_invite(gid, pinned_only=True, or_introduced=True))["url"]
    await c.accept_invite(url)
    await c.wait(lambda: _status(c, gid) == "active")
    connection = a.daemon.store.auto_connections(gid)[c.me]
    assert (connection["anchor"], connection["introducer"]) == ("introduction", b.me)
    assert a.daemon.join_approvals() == []


async def test_an_introduction_in_a_group_of_three_is_refused_at_the_sender(
    cluster: Cluster,
) -> None:
    a, b, pair = await _pair(cluster)
    c = await cluster.node("carol")
    url = (await a.daemon.create_invite(pair))["url"]
    await c.accept_invite(url)
    await c.wait(lambda: _status(c, pair) == "active")
    await cluster.settle(pair, a.epoch(pair))
    d = await cluster.node("dave")
    with pytest.raises(ApiCallError) as e:
        await b.introduce(pair, d.me)
    assert e.value.body["code"] == "not_a_pair"


# Bob's standing rules are on, which a node on the rust host doesn't start
# with yet.
@pytest.mark.rust_pending("the rust host doesn't start a node with its rules on yet")
async def test_the_agent_introduces_four_a_day_where_its_human_allowed_it(
    cluster: Cluster,
) -> None:
    a, b, pair = await _pair(cluster)
    with pytest.raises(ApiError) as e:
        b.daemon.introductions.introduce(pair, a.me, origin="agent")
    assert e.value.code == "human_only"
    b.daemon.rules.gate = PeerGate(enabled=True, config_locked=True)
    b.daemon.introductions.allow_agent(pair, allow=True)
    with pytest.raises(ApiError) as e:
        b.daemon.introductions.introduce(pair, "ac:v0:nope", origin="agent")
    assert e.value.code == "bad_request"
    others = [await cluster.node(f"peer{i}") for i in range(5)]
    for peer in others[:4]:
        b.daemon.introductions.introduce(pair, peer.me, origin="agent")
    with pytest.raises(ApiError) as e:
        b.daemon.introductions.introduce(pair, others[4].me, origin="agent")
    assert e.value.code == "rate_limited"
    # Alice's rule doesn't accept introductions an agent asked for.
    await a.wait(
        lambda: any(r["reason"] == "introduction:no_rule" for r in a.daemon.store.audit(limit=100))
    )
    assert not [e for e in a.daemon.store.events() if e["type"] == "introduction_received"]
    with pytest.raises(ApiError) as e:
        b.daemon.introductions.allow_agent("no-such-group", allow=True)
    assert e.value.code == "not_found"
