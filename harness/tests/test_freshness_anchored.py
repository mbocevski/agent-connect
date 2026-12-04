"""Anchored freshness (SPEC 9.5, ADR-009 "Anchored freshness") between real
daemons on the real relay, on the shared fake clock. A is the fleet, s, h,
d1 and d2, with ``{interval, identities}`` freshness; G holds s, h and d1
and is anchored to A. s commits; h is the member the relay works on."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from agentconnect.runtime.engine import DaemonError
from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.proxy import Frame, RelayProxy

from .test_freshness import FRESHNESS, T, events, stale, tick

Proxy = Callable[[Node], RelayProxy]


def problem(node: Node, gid: str) -> dict[str, Any] | None:
    group = node.daemon.store.group(gid)
    assert group is not None
    return node.daemon.freshness.anchor_problem(group)


async def _anchored(cluster: Cluster) -> tuple[list[Node], str, str]:
    nodes, fleet = await cluster.group(4)
    s, h, d1, _d2 = nodes
    epoch = s.epoch(fleet)
    s.daemon.change_policy(fleet, {"freshness": FRESHNESS})
    await cluster.settle(fleet, epoch + 1)
    gid = s.daemon.create_group("Host", "The host and its devices")
    await s.idle()
    for n in (h, d1):
        await cluster.invite(s, n, gid)
    epoch = s.epoch(gid)
    s.daemon.change_policy(gid, {"freshness": {"anchor": fleet, "identities": 2}})
    await cluster.settle(gid, epoch + 1)
    await tick(cluster, nodes, fleet, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, fleet))
    await h.wait(lambda: not stale(h, gid))
    return nodes, fleet, gid


def _commits_of(group_id: str) -> Callable[[Frame], bool]:
    return lambda env: env.get("group_id") == group_id and env.get("kind") == "commit"


async def test_an_anchored_group_is_fresh_with_its_anchor(cluster: Cluster) -> None:
    """It sends no beacons of its own, and is fresh while the anchor is."""
    nodes, _fleet, gid = await _anchored(cluster)
    h = nodes[1]
    assert problem(h, gid) is None
    assert h.daemon.freshness.next_beacon(gid) is None
    h.daemon.send_message(gid, {"text": "fresh"})
    assert await nodes[2].wait_texts(gid, 1) == ["fresh"]


async def test_a_removal_withheld_in_the_group_but_not_the_anchor_makes_it_stale(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """d1 goes from A first, then from G; the relay shows h A's removal and
    withholds G's. h's rosters differ: G is stale, naming d1's instance."""
    (s, h, d1, d2), fleet, gid = await _anchored(cluster)
    malicious_relay(h).drop_deliveries(_commits_of(gid))
    s.daemon.groups.remove_member(fleet, d1.me)
    await h.wait(lambda: d1.me not in {m.identity for m in h.daemon.store.members(fleet)})
    s.daemon.groups.remove_member(gid, d1.me)
    await s.wait(lambda: d1.me not in {m.identity for m in s.daemon.store.members(gid)})
    assert d1.me in {m.identity for m in h.daemon.store.members(gid)}
    await h.wait(lambda: stale(h, gid))
    found = problem(h, gid)
    assert found is not None
    assert found["reason"] == "missing_from_anchor"
    assert [m["identity"] for m in found["missing"]] == [d1.me]
    sent = await h.runtime.agent.send(gid, text="not for d1")
    assert sent.get("stale") is True
    await tick(cluster, [s, h, d2], fleet, T)
    await h.wait(
        lambda: any(e["data"]["reason"] == "missing_from_anchor" for e in events(h, "group_stale"))
    )


async def test_both_removals_withheld_make_the_anchor_stale_and_the_group_too(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """The relay withholds from h everything s and d2 send: h stays in the
    old epochs of both groups, hears too few in A, and so G is stale too."""
    (s, h, d1, d2), fleet, gid = await _anchored(cluster)
    malicious_relay(h).drop_deliveries(
        lambda env: env.get("sender") in {s.daemon.mailbox, d2.daemon.mailbox}
    )
    await tick(cluster, [s, h, d1, d2], fleet, 3 * T)
    await h.wait(lambda: stale(h, fleet))
    await h.wait(lambda: stale(h, gid))
    found = problem(h, gid)
    assert found is not None
    assert found["reason"] == "anchor_stale"


async def test_lowering_the_anchors_k_below_n_makes_the_group_stale(cluster: Cluster) -> None:
    """A's owner lowers its k to 1, below G's n of 2: G is stale, and the
    human hears why."""
    (s, h, _d1, _d2), fleet, gid = await _anchored(cluster)
    epoch = s.epoch(fleet)
    s.daemon.change_policy(fleet, {"freshness": {"interval": T, "identities": 1}})
    await cluster.settle(fleet, epoch + 1)
    await h.wait(lambda: stale(h, gid))
    found = problem(h, gid)
    assert found is not None
    assert (found["reason"], found["anchor_k"], found["needed"]) == ("anchor_below", 1, 2)
    await h.wait(
        lambda: any(e["data"]["reason"] == "anchor_below" for e in events(h, "group_stale"))
    )


async def test_an_instance_in_the_group_but_not_the_anchor_makes_it_stale(
    cluster: Cluster,
) -> None:
    """e joins G without joining A (the wrong order): G is stale, naming e,
    until e is in A too."""
    (s, h, _d1, _d2), _fleet, gid = await _anchored(cluster)
    e = await cluster.node("e")
    await cluster.invite(s, e, gid, approve=False)
    await h.wait(lambda: stale(h, gid))
    found = problem(h, gid)
    assert found is not None
    assert [m["identity"] for m in found["missing"]] == [e.me]


async def test_an_anchor_that_is_the_group_or_anchored_is_refused(cluster: Cluster) -> None:
    (s, _h, _d1, _d2), fleet, gid = await _anchored(cluster)
    for anchor, why in ((gid, "the group"), (gid, "anchored")):
        target = fleet if why == "anchored" else gid
        with pytest.raises(DaemonError) as e:
            s.daemon.freshness.anchor_warning(target, {"freshness": {"anchor": anchor}})
        assert e.value.code == "bad_request"
    other = s.daemon.create_group("Elsewhere", "No freshness")
    await s.idle()
    warning = s.daemon.freshness.anchor_warning(gid, {"freshness": {"anchor": other}})
    assert warning is not None
    assert "no freshness" in warning
