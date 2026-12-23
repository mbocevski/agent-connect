"""A Rust node in a process of its own, cut off at a failpoint.

``python -m agentconnect_harness.killed_node`` reads one JSON object on stdin
(the node's ``tables``, ``config_path``, ``seed``, ``now_secs`` and
``rest_url``, the ``failpoint`` and the ``action``) and starts the node. With
the action ``kill`` the process is killed (SIGKILL) where the node passes the
failpoint; with ``crash`` the node crashes there as the crash scenarios make
it, is stopped, and the process ends.

The worker that erases the keys of a group that is over doesn't run
meanwhile: it starts with the node and could come between the step's commit
and the cut, or not, and no two runs would leave the same.
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

import agentconnect_core as ac

ERASER = "erase.before_core"


async def until_cut_off(node: ac.Node, failpoint: str) -> None:
    """Start ``node``, wait for the crash at its armed ``failpoint`` and stop it."""

    def crashed() -> bool:
        return failpoint in node._node_failpoints_fired_for_testing()

    try:
        node.start(deliveries=True)
    except RuntimeError:
        # The workers run before the start is through, and a crash there takes
        # the databases from the rest of it. Any other failure is the test's.
        if not crashed():
            raise
    while not crashed():  # noqa: ASYNC110 - a crash announces nothing
        await asyncio.sleep(0.001)
    await node.stop(flush=0)


def opened(asked: dict[str, Any]) -> ac.Node:
    """The node ``asked`` describes, not started."""
    return ac.Node._open_for_testing(
        json.dumps(asked["tables"]),
        config_path=asked["config_path"],
        root_owned=False,
        environ={},
        seed=asked["seed"],
        now_secs=asked["now_secs"],
        relay_rest_url=asked["rest_url"],
    )


async def main() -> None:
    asked = json.load(sys.stdin)
    node = opened(asked)
    # A failed pass waits out a pause on the node's clock, which stands still.
    node._arm_node_failpoint_for_testing(ERASER, "raise")
    node._arm_node_failpoint_for_testing(asked["failpoint"], asked["action"])
    await until_cut_off(node, asked["failpoint"])


if __name__ == "__main__":
    asyncio.run(main())
