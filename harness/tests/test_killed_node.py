"""A node cut off at a failpoint while it still starts (killed_node.py)."""

from __future__ import annotations

from typing import Any

import pytest

from agentconnect_harness.killed_node import until_cut_off


class FailedStart:
    """A node whose start fails, after a crash at ``fired`` or for a reason of its own."""

    def __init__(self, fired: list[str]) -> None:
        self._fired = fired
        self.stopped = False

    def start(self, *, deliveries: bool) -> None:
        assert deliveries
        raise RuntimeError("the listings didn't start")

    def _node_failpoints_fired_for_testing(self) -> list[str]:
        return self._fired

    async def stop(self, *, flush: float) -> None:
        assert flush == 0
        self.stopped = True


async def test_a_crash_that_comes_before_the_start_is_through_counts() -> None:
    node: Any = FailedStart(["erase.before_core", "receive.before_core"])
    await until_cut_off(node, "receive.before_core")
    assert node.stopped


@pytest.mark.parametrize("fired", [[], ["erase.before_core"]], ids=["nothing", "the_eraser"])
async def test_a_start_that_fails_without_a_crash_is_a_failure(fired: list[str]) -> None:
    node: Any = FailedStart(fired)
    with pytest.raises(RuntimeError, match="listings"):
        await until_cut_off(node, "receive.before_core")
    assert not node.stopped
