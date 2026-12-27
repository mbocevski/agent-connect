"""`status.offline` (ADR-005 Decision 3): an instance offline for days is
warned before the relay's 7-day mailbox TTL drops what it missed, and
told plainly once it has."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node, advance_until

DAY = 86_400


async def offline(node: Node) -> dict[str, Any]:
    """What the human's status says of the node being offline."""
    return (await node.status())["offline"]


def now(cluster: Cluster) -> int:
    return int(cluster.clock.now().timestamp())


async def noted_online(cluster: Cluster) -> Node:
    """A node that has noted when it was online: a member joined through it.
    The link is up a moment before the first note, and a cut in between leaves
    none."""
    (node, _), _ = await cluster.group(2)
    return node


async def test_status_warns_before_and_after_the_mailbox_ttl(
    cluster: Cluster,
    partition: Callable[[Node], Awaitable[None]],
    heal: Callable[[Node], Awaitable[None]],
) -> None:
    a = await noted_online(cluster)
    online = await offline(a)
    assert online["warning"] is None
    assert online["last_online_at"] == now(cluster)
    await partition(a)
    since = (await offline(a))["last_online_at"]
    assert since is not None
    await cluster.advance(4 * DAY)
    assert (await offline(a))["warning"] is None
    await cluster.advance(DAY + 3600)
    near = await offline(a)
    assert near["last_online_at"] == since
    assert near["warning"] is not None
    assert "drops this mailbox's messages in" in near["warning"]
    await cluster.advance(2 * DAY)
    assert "longer than the relay keeps messages" in (await offline(a))["warning"]
    await heal(a)
    await a.connected()
    assert (await offline(a))["warning"] is None


async def test_a_long_idle_node_isnt_called_offline_for_that_time_after_a_stop(
    cluster: Cluster,
) -> None:
    """Eight days connected without a frame, then a clean stop and a start
    without the relay: the node heard the relay until the stop, so nothing is
    lost and ``status`` warns of nothing."""
    a = await cluster.node("a")
    await a.connected()
    await cluster.advance(8 * DAY)
    late = now(cluster)
    # A link that hears no answer to its ping sends no other one: the second
    # ping says that the relay was heard after the eight days.
    asked = a.proxy.pings
    await advance_until(cluster.advance, 5, lambda: a.proxy.pings >= asked + 2)
    await a.stop()
    await a.proxy.cut()  # the relay is out of reach from here on
    await cluster.advance(3600)
    await a.start(offline=True)
    after = await offline(a)
    assert after["last_online_at"] >= late
    assert after["warning"] is None


@pytest.mark.parametrize("then", ["wait", "stop"])
async def test_a_machine_that_slept_wakes_up_warned(cluster: Cluster, then: str) -> None:
    """Asleep for eight days and awake without a network, which closed
    nothing: the link still counts as up, but the relay dropped what was sent
    meanwhile. The human is warned, when the link is found dead and after a
    stop before that."""
    a = await noted_online(cluster)
    before = now(cluster)
    a.proxy.partitioned = True  # no new connection either
    a.proxy.unplug()
    await cluster.advance(8 * DAY)
    if then == "stop":
        await a.stop()
        await a.start(offline=True)
    else:
        await advance_until(cluster.advance, 5, lambda: not a.link_connected)
    woken = await offline(a)
    assert woken["last_online_at"] <= before + 60
    assert "longer than the relay keeps messages" in woken["warning"]
