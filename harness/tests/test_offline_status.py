"""`status.offline` (ADR-005 Decision 3): an instance offline for days is
warned before the relay's 7-day mailbox TTL drops what it missed, and
told plainly once it has."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node

pytestmark = pytest.mark.rust_wired

DAY = 86_400


async def offline(node: Node) -> dict[str, Any]:
    """What the human's status says of the node being offline."""
    return (await node.status())["offline"]


def now(cluster: Cluster) -> int:
    return int(cluster.clock.now().timestamp())


@pytest.mark.rust_pending(
    "the partition and heal helpers read the Python daemon's relay link, and a heal waits out "
    "a reconnect backoff the test node's timers don't follow the test clock for yet"
)
async def test_status_warns_before_and_after_the_mailbox_ttl(
    cluster: Cluster,
    partition: Callable[[Node], Awaitable[None]],
    heal: Callable[[Node], Awaitable[None]],
) -> None:
    a = await cluster.node("a", serve_api=True)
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


@pytest.mark.hosts("daemon", "embedded")
async def test_being_online_is_recorded_at_most_once_a_minute(cluster: Cluster) -> None:
    """Housekeeping runs before every inbound frame: recording that the
    instance is online is throttled to a write a minute. The stored note is
    read from the daemon: no route shows it (status says now while the node
    is connected). The node's own throttle is its unit tests'."""
    (a, b), gid = await cluster.group(2)
    noted = a.daemon.store.kv_get("last_online")
    await cluster.advance(10)
    b.daemon.send_message(gid, {"text": "one"})
    await a.wait_texts(gid, 1)
    assert a.daemon.store.kv_get("last_online") == noted
    await cluster.advance(61)
    b.daemon.send_message(gid, {"text": "two"})
    await a.wait_texts(gid, 2)
    assert int(a.daemon.store.kv_get("last_online") or 0) == a.daemon.now()
