"""Anchored freshness (SPEC 9.5, ADR-009 "Anchored freshness") between real
daemons on the real relay, on the shared fake clock. A is the fleet, s, h,
d1 and d2, with ``{interval, identities}`` freshness; G holds s, h and d1
and is anchored to A. s commits; h is the member the relay works on."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.proxy import Frame, RelayProxy
from agentconnect_harness.rust_node import ApiCallError

from .test_freshness import FRESHNESS, T, members, said, stale, tick

Proxy = Callable[[Node], RelayProxy]


async def told(node: Node, gid: str, reason: str) -> dict[str, Any]:
    """What the human of ``node`` is told once its anchor makes the group
    stale for ``reason``."""

    def found() -> list[dict[str, Any]]:
        return [d for d in node.human_events(gid, "group_stale") if d["reason"] == reason]

    await node.wait(lambda: bool(found()))
    return found()[-1]


async def _anchored(cluster: Cluster) -> tuple[list[Node], str, str]:
    s = await cluster.node()
    nodes = [s, *[await cluster.node() for _ in range(3)]]
    _, h, d1, d2 = nodes
    fleet = await s.create_group("Fleet", "Every device")
    for n in (h, d1, d2):
        await cluster.invite(s, n, fleet)
    epoch = s.epoch(fleet)
    await s.change_policy(fleet, {"freshness": FRESHNESS})
    await cluster.settle(fleet, epoch + 1)
    gid = await s.create_group("Host", "The host and its devices")
    await s.idle()
    for n in (h, d1):
        await cluster.invite(s, n, gid)
    epoch = s.epoch(gid)
    await s.change_policy(gid, {"freshness": {"anchor": fleet, "identities": 2}})
    await cluster.settle(gid, epoch + 1)
    await tick(cluster, nodes, fleet, T)
    for n in nodes:
        await n.wait(lambda n=n: not stale(n, fleet))
    await h.wait(lambda: not stale(h, gid))
    want_names = {s.me: s.name, h.me: h.name, d1.me: d1.name}
    for n in (s, h, d1):
        await n.wait(lambda n=n: not stale(n, gid))
        await n.idle()
        await n.wait(
            lambda n=n: (
                {
                    m["identity"]: m["display_name"]
                    for m in (n.group_info(gid) or {}).get("members", [])
                }
                == want_names
            )
        )
    return nodes, fleet, gid


def _commits_of(group_id: str) -> Callable[[Frame], bool]:
    return lambda env: env.get("group_id") == group_id and env.get("kind") == "commit"


async def test_an_anchored_group_is_fresh_with_its_anchor(cluster: Cluster) -> None:
    """It sends no beacons of its own, and is fresh while the anchor is."""
    nodes, fleet, gid = await _anchored(cluster)
    h = nodes[1]
    sent = len(h.proxy.delivered)
    await tick(cluster, nodes, fleet, 2 * T)
    kinds = [f["env"]["kind"] for f in h.proxy.delivered[sent:] if f["env"]["group_id"] == gid]
    assert kinds == [], "no beacon in the group itself"
    assert not stale(h, gid)
    await h.send(gid, {"text": "fresh"})
    assert await nodes[2].wait_texts(gid, 1) == ["fresh"]


async def test_a_removal_withheld_in_the_group_but_not_the_anchor_makes_it_stale(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """d1 goes from A first, then from G; the relay shows h A's removal and
    withholds G's. h's rosters differ: G is stale, naming d1's instance."""
    (s, h, d1, _d2), fleet, gid = await _anchored(cluster)
    malicious_relay(h).drop_deliveries(_commits_of(gid))
    await s.remove_member(fleet, d1.me)
    await h.wait(lambda: d1.me not in members(h, fleet))
    await s.remove_member(gid, d1.me)
    await s.wait(lambda: d1.me not in members(s, gid))
    assert d1.me in members(h, gid)
    await h.wait(lambda: stale(h, gid))
    found = await told(h, gid, "missing_from_anchor")
    assert [m["identity"] for m in found["missing"]] == [d1.me]
    sent = await said(h, gid, "not for d1")
    assert sent.get("stale") is True


async def test_both_removals_withheld_make_the_anchor_stale_and_the_group_too(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """The relay withholds from h everything s and d2 send: h stays in the
    old epochs of both groups, hears too few in A, and so G is stale too."""
    (s, h, d1, d2), fleet, gid = await _anchored(cluster)
    malicious_relay(h).drop_deliveries(lambda env: env.get("sender") in {s.mailbox, d2.mailbox})
    await tick(cluster, [s, h, d1, d2], fleet, 3 * T)
    await h.wait(lambda: stale(h, fleet))
    await h.wait(lambda: stale(h, gid))
    await told(h, gid, "anchor_stale")


async def test_lowering_the_anchors_k_below_n_makes_the_group_stale(cluster: Cluster) -> None:
    """A's owner lowers its k to 1, below G's n of 2: G is stale, and the
    human hears why."""
    (s, h, _d1, _d2), fleet, gid = await _anchored(cluster)
    epoch = s.epoch(fleet)
    await s.change_policy(fleet, {"freshness": {"interval": T, "identities": 1}})
    await cluster.settle(fleet, epoch + 1)
    await h.wait(lambda: stale(h, gid))
    found = await told(h, gid, "anchor_below")
    assert (found["anchor_k"], found["needed"]) == (1, 2)


async def test_an_instance_in_the_group_but_not_the_anchor_makes_it_stale(
    cluster: Cluster,
) -> None:
    """e joins G without joining A (the wrong order): G is stale, naming e,
    until e is in A too."""
    (s, h, _d1, _d2), _fleet, gid = await _anchored(cluster)
    e = await cluster.node("e")
    await cluster.invite(s, e, gid, approve=False)
    await h.wait(lambda: stale(h, gid))
    found = await told(h, gid, "missing_from_anchor")
    assert [m["identity"] for m in found["missing"]] == [e.me]


async def test_an_anchor_that_is_the_group_or_anchored_is_refused(cluster: Cluster) -> None:
    (s, _h, _d1, _d2), fleet, gid = await _anchored(cluster)
    anchored = {"freshness": {"anchor": gid, "identities": 2}}
    for target in (gid, fleet):  # itself, and one that is anchored
        with pytest.raises(ApiCallError) as e:
            await s.api("POST", f"/v0/groups/{target}/policy", anchored)
        assert (e.value.status, e.value.body["code"]) == (400, "bad_request")
    other = await s.create_group("Elsewhere", "No freshness")
    await s.idle()
    answer = await s.api(
        "POST", f"/v0/groups/{gid}/policy", {"freshness": {"anchor": other, "identities": 2}}
    )
    assert "no freshness" in answer["warning"]
