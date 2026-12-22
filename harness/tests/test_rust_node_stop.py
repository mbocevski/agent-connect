"""The harness's rust node leaves nothing running after its test: stopping
it ends the task that records its deliveries, even when the node's own stop
raises (harness/CONTRACT.md)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, cast

import pytest

from agentconnect.clock import FakeClock
from agentconnect_harness.rust_node import RustNode


class StopFails:
    """A node whose stop raises."""

    async def stop(self, *, flush: float) -> None:
        msg = "the node failed to stop"
        raise RuntimeError(msg)


class NeverAnswers:
    """A delivery queue whose take waits for good."""

    def __init__(self) -> None:
        self.taking = asyncio.Event()

    async def take(self, **_: Any) -> tuple[str, list[tuple[int, str]], bool]:
        self.taking.set()
        await asyncio.Event().wait()
        raise AssertionError  # never reached


async def test_a_failed_stop_still_ends_the_recorder(tmp_path: Path) -> None:
    node = RustNode(
        "a",
        {},
        tmp_path,
        cast("Any", None),
        FakeClock(),
        1,
        native=cast("Any", StopFails()),
    )
    queue = NeverAnswers()
    node._recording = asyncio.ensure_future(node._record(cast("Any", queue)))
    await asyncio.wait_for(queue.taking.wait(), 1)  # the recorder is in its take
    recording = node._recording
    with pytest.raises(RuntimeError, match="failed to stop"):
        await asyncio.wait_for(node.stop(), 1)
    assert recording.done()
    others = asyncio.all_tasks() - {asyncio.current_task()}
    assert not others
