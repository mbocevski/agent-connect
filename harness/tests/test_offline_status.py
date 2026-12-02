"""`status.offline` (ADR-005 Decision 3): an instance offline for days is
warned before the relay's 7-day mailbox TTL drops what it missed, and
told plainly once it has."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from agentconnect_harness.cluster import Cluster, Node

DAY = 86_400


async def test_status_warns_before_and_after_the_mailbox_ttl(
    cluster: Cluster,
    partition: Callable[[Node], Awaitable[None]],
    heal: Callable[[Node], Awaitable[None]],
) -> None:
    a = await cluster.node("a")
    await a.connected()
    online = a.daemon.status()["offline"]
    assert online["warning"] is None
    assert online["last_online_at"] == a.daemon.now()
    await partition(a)
    since = a.daemon.status()["offline"]["last_online_at"]
    assert since is not None
    await cluster.advance(4 * DAY)
    assert a.daemon.status()["offline"]["warning"] is None
    await cluster.advance(DAY + 3600)
    near = a.daemon.status()["offline"]
    assert near["last_online_at"] == since
    assert near["warning"] is not None
    assert "drops this mailbox's messages in" in near["warning"]
    await cluster.advance(2 * DAY)
    assert "longer than the relay keeps messages" in a.daemon.status()["offline"]["warning"]
    await heal(a)
    await a.connected()
    assert a.daemon.status()["offline"]["warning"] is None


async def test_being_online_is_recorded_at_most_once_a_minute(cluster: Cluster) -> None:
    """Housekeeping runs before every inbound frame: recording that the
    instance is online is throttled to a write a minute."""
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
