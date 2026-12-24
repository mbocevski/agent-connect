"""Settled inbox rows are kept only while the relay can redeliver their
message (its 7-day queue TTL, the hop memory's horizon): any member's
messages would otherwise grow the receiver's database for good. Pending and
held rows are never purged, nor one the relay still has to be acked for, nor
one a journal entry still pending relies on."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable

from agentconnect_harness.cluster import Node
from agentconnect_harness.limits import HOP_MEMORY_SECS

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]


async def test_a_redelivery_inside_the_horizon_is_still_deduplicated(
    group: GroupFixture, advance: Advance
) -> None:
    """Just inside the horizon, the settled row is still there to tell a
    copy the relay delivers again from a new message: the copy is delivered
    no second time. The receiver's housekeeping, the trim with it, runs
    before the copy is handled."""
    (a, b), gid = await group(2)
    await a.send(gid, {"text": "once"})
    assert await b.wait_texts(gid, 1) == ["once"]
    frame = json.loads(json.dumps(b.proxy.last_delivered("application")))
    await advance(HOP_MEMORY_SECS - 3600)
    await b.proxy.inject(frame)
    # A message sent after the copy is handled after it: once it is in, so
    # is whatever the copy did.
    await a.send(gid, {"text": "after"})
    assert await b.wait_texts(gid, 2) == ["once", "after"]
    assert b.adapter.texts(gid) == ["once", "after"]
