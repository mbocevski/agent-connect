"""`control.beacon` (SPEC 7.3, 9.5) between real daemons on the real relay: a
beacon is the daemon's own and never content."""

from __future__ import annotations

import pytest

from agentconnect_harness.cluster import Cluster

pytestmark = pytest.mark.rust_wired


async def test_a_beacon_never_reaches_the_adapter(cluster: Cluster) -> None:
    """A peer's beacon is handled by the daemon alone: no delivery, not even
    as context, and no event for the agent. The message after it still
    arrives, so the beacon wasn't lost on the way."""
    (a, b), gid = await cluster.group(2)
    at = cluster.clock.unix_millis() // 1000
    # Past the sender's checks: no API sends a beacon.
    beacon = a.queue_inner(gid, "control.beacon", {"epoch": a.epoch(gid), "at": at})
    await a.post(gid, text="after the beacon")
    assert await b.wait_texts(gid, 1) == ["after the beacon"]
    assert b.inbox_state(a.mailbox, beacon) not in (None, "dropped")
    assert not [d for d in b.adapter.deliveries if d.kind == "control.beacon"]
    assert not [e for e in b.adapter.events if "beacon" in e.type]
    # The Rust node's delivery queue hands no control message over anyway: that
    # this one was never up for delivery shows in the audit log (SPEC 9.5).
    assert not [r for r in b.audit() if r["kind"] == "control.beacon"]
