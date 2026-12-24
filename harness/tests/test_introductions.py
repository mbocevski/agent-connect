"""Introductions end to end (ADR-007 Decision 5): real daemons, a real
relay. Bob, in a group of two with Alice, introduces Carol; Alice's
`introductions` rule then lets Carol join on an invite made for it, and
nobody is asked."""

from __future__ import annotations

from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.rust_node import ApiCallError


def _status(n: Node, gid: str) -> str | None:
    g = n.group_info(gid)
    return None if g is None else str(g["status"])


def _events(n: Node) -> list[str]:
    """The types of the events the node's human can read, those of no group
    among them."""
    page = n.api_now("GET", "/v0/events?after=0") or {"events": []}
    return [e["type"] for e in page["events"]]


async def _pair(cluster: Cluster) -> tuple[Node, Node, str]:
    """Alice and Bob in a group of two, Alice with a rule that lists Bob."""
    a = await cluster.node("alice", auto_approve=True, separate_user=True)
    b = await cluster.node("bob")
    gid = await a.create_group("Pair")
    await a.idle()
    await b.accept_invite((await a.create_invite(gid))["url"])
    await b.wait(lambda: _status(b, gid) == "active")
    await cluster.settle(gid, a.epoch(gid))
    rule: dict[str, Any] = {
        "action": "create",
        "name": "intros",
        "kind": "introductions",
        "fields": {"from": [b.me], "require_verified": False},
    }
    preview = await a.api("POST", "/v0/trust/rules/preview", rule)
    await a.api("POST", "/v0/trust/rules", {**rule, "hash": preview["hash"]})
    return a, b, gid


async def test_an_introduced_peer_joins_without_asking(cluster: Cluster) -> None:
    a, b, pair = await _pair(cluster)
    c = await cluster.node("carol")
    sent = await b.introduce(pair, c.me)
    assert (sent["recipient"], sent["introduced"]) == (a.me, c.me)
    await a.wait(lambda: "introduction_received" in _events(a))
    # The introduction never reached Alice's agent.
    assert not [m for m in a.adapter.texts(pair) if "introduction" in m]
    gid = await a.create_group("Ops")
    await a.idle()
    url = (await a.create_invite(gid, pinned_only=True, or_introduced=True))["url"]
    await c.accept_invite(url)
    await c.wait(lambda: _status(c, gid) == "active")
    (connection,) = (await a.api("GET", "/v0/trust/connections"))["connections"]
    assert (connection["rule"], connection["identity"]) == ("intros", c.me)
    assert (connection["anchor"], connection["introducer"]) == ("introduction", b.me)
    assert a.approvals() == []


async def test_an_introduction_in_a_group_of_three_is_refused_at_the_sender(
    cluster: Cluster,
) -> None:
    a, b, pair = await _pair(cluster)
    c = await cluster.node("carol")
    url = (await a.create_invite(pair))["url"]
    await c.accept_invite(url)
    await c.wait(lambda: _status(c, pair) == "active")
    await cluster.settle(pair, a.epoch(pair))
    d = await cluster.node("dave")
    with pytest.raises(ApiCallError) as e:
        await b.introduce(pair, d.me)
    assert e.value.body["code"] == "not_a_pair"
