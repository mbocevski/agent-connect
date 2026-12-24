"""`status.offline` (ADR-005 Decision 3): an instance offline for days is
warned before the relay's 7-day mailbox TTL drops what it missed, and
told plainly once it has."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from agentconnect_harness.cluster import Cluster, Node

DAY = 86_400


async def offline(node: Node) -> dict[str, Any]:
    """What the human's status says of the node being offline."""
    return (await node.status())["offline"]


def now(cluster: Cluster) -> int:
    return int(cluster.clock.now().timestamp())


async def test_status_warns_before_and_after_the_mailbox_ttl(
    cluster: Cluster,
    partition: Callable[[Node], Awaitable[None]],
    heal: Callable[[Node], Awaitable[None]],
) -> None:
    a = await cluster.node("a")
    await a.connected()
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
