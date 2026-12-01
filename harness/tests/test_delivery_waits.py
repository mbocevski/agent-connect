"""A wait on a delivery lets runtime time pass as it would
(``Cluster.until_passing``). All nodes share one fake clock that moves only
when a test advances it, and a delivery an adapter couldn't take now is
retried after a backoff on that clock: with the clock frozen, one transient
failure hung the wait until its real-time guard ran out."""

from __future__ import annotations

from agentconnect_harness.cluster import RETRY_HORIZON, Cluster


async def test_a_wait_on_a_delivery_lets_its_retry_run(cluster: Cluster) -> None:
    a = await cluster.node("a")
    b = await cluster.node("b")
    gid = a.daemon.create_group("Pair", "Retries")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.settle(gid, 1)
    b.adapter.retry_next = 1  # the agent can't take the first delivery now
    start = cluster.clock.now()
    a.daemon.send_message(gid, {"text": "once more"})
    await cluster.until_passing(lambda: len(b.adapter.texts(gid)) == 1)
    assert b.adapter.texts(gid) == ["once more"]
    waited = (cluster.clock.now() - start).total_seconds()
    assert 0 < waited <= RETRY_HORIZON, "only to the retry, no further"


async def test_without_a_retry_due_the_clock_stays(cluster: Cluster) -> None:
    a = await cluster.node("a")
    b = await cluster.node("b")
    gid = a.daemon.create_group("Pair", "No retries")
    await a.idle()
    await cluster.invite(a, b, gid)
    await cluster.settle(gid, 1)
    start = cluster.clock.now()
    a.daemon.send_message(gid, {"text": "at once"})
    await cluster.until_passing(lambda: len(b.adapter.texts(gid)) == 1)
    assert cluster.clock.now() == start
