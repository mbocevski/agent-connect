"""`Cluster.advance` with `until`: the one way a scenario checks what a
woken timer did, on either host (harness/CONTRACT.md)."""

from __future__ import annotations

import pytest

from agentconnect_harness.cluster import Cluster

pytestmark = pytest.mark.rust_wired


async def test_an_advance_waits_for_its_state_to_hold(cluster: Cluster) -> None:
    """The state a scenario waits on is looked at until it holds, not once
    right after the advance."""
    await cluster.node("a")
    asked: list[bool] = []

    def due() -> bool:
        asked.append(len(asked) >= 2)
        return asked[-1]

    await cluster.advance(1, until=due)
    assert asked == [False, False, True]


async def test_an_advance_whose_state_never_holds_times_out(cluster: Cluster) -> None:
    await cluster.node("a")
    with pytest.raises(TimeoutError):
        await cluster.advance(1, until=lambda: False, within=0.05)
