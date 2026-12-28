"""The harness's own waits: a machine that stands still for a while makes a
test slow, not red (TESTING.md)."""

from __future__ import annotations

import asyncio
import socket
import time
from collections.abc import Callable

import pytest

from agentconnect_harness import cluster as cluster_module
from agentconnect_harness import rust_node, waits
from agentconnect_harness.cluster import Cluster, advance_until, converged
from agentconnect_harness.proxy import Frame, RelayProxy
from agentconnect_harness.waits import COUNTED, TICK, RunningTime, limited, read_again

STALL = 60.0  # far longer than any wait's limit


@pytest.fixture
def failed_sign_ins(monkeypatch: pytest.MonkeyPatch) -> list[RelayProxy]:
    """The first sign-in through each proxy fails, as when the relay ends one
    that took too long. The answer holds the proxies whose first one did."""
    failed: list[RelayProxy] = []

    class Failing(RelayProxy):
        def __init__(self, upstream: str) -> None:
            super().__init__(upstream)
            self.server_filters.append(self._spoil)

        def _spoil(self, frame: Frame) -> list[Frame]:
            if frame.get("t") != "challenge" or self in failed:
                return [frame]
            failed.append(self)
            return [{**frame, "nonce": ""}]  # the node gives up on it

    monkeypatch.setattr(cluster_module, "RelayProxy", Failing)
    return failed


@pytest.mark.hosts("rust")
async def test_a_node_whose_first_sign_in_failed_still_joins(
    cluster: Cluster, failed_sign_ins: list[RelayProxy]
) -> None:
    nodes, gid = await cluster.group(2)
    await converged(nodes, gid)
    assert len(failed_sign_ins) == len(nodes)


@pytest.mark.hosts("rust")
async def test_an_mcp_server_whose_first_sign_in_failed_still_starts(
    cluster: Cluster, failed_sign_ins: list[RelayProxy]
) -> None:
    alice = await cluster.mcp("alice")
    assert alice.read("/v0/status")["relay"]["connected"]
    assert len(failed_sign_ins) == 1


class Clock:
    """The system's clock for :class:`RunningTime`, which a test can let jump."""

    def __init__(self) -> None:
        self.ahead = 0.0

    def __call__(self) -> float:
        return time.monotonic() + self.ahead


@pytest.fixture
async def stall(monkeypatch: pytest.MonkeyPatch) -> Callable[[], None]:
    """Makes the process look as if it had stood still for :data:`STALL`
    seconds: every clock it reads jumps, and nothing ran meanwhile."""
    loop, clock = asyncio.get_running_loop(), Clock()
    monkeypatch.setattr(waits, "RUNNING", RunningTime(clock))
    monkeypatch.setattr(loop, "time", clock)

    def jump() -> None:
        clock.ahead += STALL

    return jump


async def test_a_wait_outlives_a_stall(stall: Callable[[], None]) -> None:
    async def work() -> str:
        for _ in range(3):
            stall()
            await asyncio.sleep(0)
        return "done"

    assert await limited(work(), 10.0) == "done"


@pytest.mark.hosts("rust")
async def test_the_waits_on_a_node_outlive_a_stall(
    cluster: Cluster, stall: Callable[[], None]
) -> None:
    node, mcp = await cluster.node(), await cluster.mcp("alice")

    def after_a_stall() -> Callable[[], bool]:
        looks = 0

        def look() -> bool:
            nonlocal looks
            looks += 1
            if looks == 1:
                stall()
            return looks > 2

        return look

    await node.wait(after_a_stall())
    await node.adapter.wait_for(after_a_stall())
    await mcp.wait(after_a_stall())
    await cluster.advance(0, until=after_a_stall())
    await cluster.until_passing(after_a_stall())
    await advance_until(cluster.advance, 0, after_a_stall())


async def test_a_wait_for_what_never_comes_ends_at_its_limit() -> None:
    """Also after a stall: it has the rest of its limit left, no more."""
    ended = False

    async def never() -> None:
        nonlocal ended
        try:
            await asyncio.Event().wait()
        finally:
            ended = True

    with pytest.raises(TimeoutError):
        await limited(never(), 0.01)
    assert ended


def test_only_the_time_in_which_the_process_ran_counts() -> None:
    now = 100.0
    running = RunningTime(lambda: now)
    for _ in range(40):  # blocked in a call: the thread goes on looking
        now += TICK
        running.look()
    assert running.look() == pytest.approx(40 * TICK)
    assert running.lost() == pytest.approx(100.0)  # the clock's start
    now += STALL  # stood still: nobody looked
    assert running.look() == pytest.approx(40 * TICK + COUNTED)
    assert running.lost() == pytest.approx(100.0 + STALL - COUNTED)


@pytest.mark.hosts("rust")
async def test_a_stall_after_which_nothing_comes_still_ends_the_wait(
    cluster: Cluster, stall: Callable[[], None]
) -> None:
    node = await cluster.node()
    stall()
    with pytest.raises(TimeoutError):
        await node.wait(lambda: False, within=0.05)


def test_a_read_cut_off_by_a_stall_is_made_again(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = Clock()
    monkeypatch.setattr(waits, "RUNNING", RunningTime(clock))
    failures: list[OSError] = [TimeoutError(), ConnectionResetError()]

    def read() -> str:
        if failures:
            clock.ahead += STALL
            raise failures.pop()
        return "answer"

    assert read_again(read) == "answer"


@pytest.mark.hosts("rust")
async def test_a_node_that_hangs_fails_a_read_at_its_limit(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The node takes the connection and says nothing: that is no stall of
    this process, so the read isn't made again."""
    node = await cluster.node()
    ours, theirs = socket.socketpair()
    ours.settimeout(0.05)
    asked = 0

    def connect(*_: object) -> socket.socket:
        nonlocal asked
        asked += 1
        return ours

    monkeypatch.setattr(rust_node, "_connect", connect)
    with theirs, pytest.raises(TimeoutError):
        await node.wait(lambda: node.link_connected)
    assert asked == 1


async def test_a_limited_wait_passes_on_errors_and_cancellation() -> None:
    async def fails() -> None:
        raise LookupError

    with pytest.raises(LookupError):
        await limited(fails(), 1.0)

    inner = asyncio.get_running_loop().create_future()

    async def waits() -> None:
        await inner

    outer = asyncio.ensure_future(limited(waits(), 60.0))
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    outer.cancel()
    with pytest.raises(asyncio.CancelledError):
        await outer
    assert inner.cancelled()
