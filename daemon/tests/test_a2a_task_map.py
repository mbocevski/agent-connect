"""The A2A adapter's task map in the daemon's database: it outlives a
restart, each requesting instance keeps its own newest entries so no peer
can push another's out, and entries carry the runtime's clock."""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any, cast

from agentconnect.a2a_adapter.adapter import A2AAdapter, A2AOptions, TaskRef
from agentconnect.a2a_adapter.context import NodeStore
from agentconnect_harness.node_store import NOW, node_store

G = "g1"


class Stamps:
    """The node's store, noting the time each task is stored with."""

    def __init__(self, kept: NodeStore) -> None:
        self._store = kept
        self.at: list[int] = []

    def __getattr__(self, name: str) -> Any:
        return getattr(self._store, name)

    def a2a_task_put(self, task_id: str, *, now: int, **row: Any) -> None:
        self.at.append(now)
        self._store.a2a_task_put(task_id, now=now, **row)


async def test_the_adapter_keeps_its_tasks_on_the_runtime_clock_across_a_restart(
    tmp_path: Path, rng: random.Random
) -> None:
    data, ref = tmp_path / "data", TaskRef(G, "ac:v0:alice", "a1", "m1")
    async with node_store(data, rng.getrandbits(63)) as kept:
        adapter, stamps = A2AAdapter(A2AOptions()), Stamps(kept)
        adapter.bind_node_store(cast("NodeStore", stamps))
        adapter._keep_task("t1", ref)
        assert stamps.at == [NOW]
    # A fresh adapter on the same data directory (a restart) still knows the task.
    async with node_store(data, rng.getrandbits(63)) as kept:
        again = A2AAdapter(A2AOptions())
        again.bind_node_store(kept)
        assert again._task("t1") == ref
        assert again._task("t2") is None
