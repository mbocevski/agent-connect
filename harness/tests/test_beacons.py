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
    # The beacon goes out through the Python daemon's own send.
    (a, b), gid = await cluster.group(2, first_host=cluster.python_host)
    at = int(a.daemon.now())
    a.daemon.send_message(
        gid, {"epoch": a.epoch(gid), "at": at}, kind="control.beacon", internal=True
    )
    a.daemon.send_message(gid, {"text": "after the beacon"})
    assert await b.wait_texts(gid, 1) == ["after the beacon"]
    assert not [d for d in b.adapter.deliveries if d.kind == "control.beacon"]
    assert not [e for e in b.adapter.events if "beacon" in e.type]
