"""A Rust node in a process of its own, cut off at a failpoint.

``python -m agentconnect_harness.killed_node`` reads one JSON object on stdin
(the node's ``tables``, ``config_path``, ``seed``, ``now_secs`` and
``rest_url``, the ``failpoint`` and the ``action``) and starts the node. With
the action ``kill`` the process is killed (SIGKILL) where the node passes the
failpoint; with ``crash`` the node crashes there as the crash scenarios make
it, is stopped, and the process ends.
"""

from __future__ import annotations

import asyncio
import json
import sys

import agentconnect_core as ac


async def main() -> None:
    asked = json.load(sys.stdin)
    node = ac.Node._open_for_testing(
        json.dumps(asked["tables"]),
        config_path=asked["config_path"],
        root_owned=False,
        environ={},
        seed=asked["seed"],
        now_secs=asked["now_secs"],
        relay_rest_url=asked["rest_url"],
    )
    node._arm_node_failpoint_for_testing(asked["failpoint"], asked["action"])
    node.start(deliveries=True)
    while not node._node_failpoints_fired_for_testing():  # noqa: ASYNC110 - a crash announces nothing
        await asyncio.sleep(0.001)
    await node.stop(flush=0)


if __name__ == "__main__":
    asyncio.run(main())
