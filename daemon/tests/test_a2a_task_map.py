"""The A2A adapter's task map in the daemon's database: it outlives a
restart, each requesting instance keeps its own newest entries so no peer
can push another's out, and entries carry the runtime's clock."""

from __future__ import annotations

import random
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest

from agentconnect.a2a_adapter.adapter import TASKS_PER_PEER, A2AAdapter, A2AOptions, TaskRef
from agentconnect.a2a_adapter.context import NodeStore
from agentconnect.store import Store
from agentconnect_harness.node_store import NOW, node_store

G = "g1"


@pytest.fixture
def store(tmp_path: Path, rng: random.Random) -> Iterator[Store]:
    s = Store(tmp_path / "d.sqlite3", rng.randbytes(32))
    yield s
    s.close()


def put(store: Store, task: str, requester: str, instance: str, now: int) -> None:
    store.a2a_task_put(
        task,
        group_id=G,
        requester=requester,
        instance=instance,
        msg_id=f"m-{task}",
        now=now,
        keep=TASKS_PER_PEER,
    )


def test_a_peer_cannot_push_another_peers_tasks_out(store: Store) -> None:
    put(store, "honest", "ac:v0:alice", "a1", 1000)
    for n in range(4 * TASKS_PER_PEER):
        put(store, f"t{n}", "ac:v0:mallory", "m1", 1001 + n)
    assert store.a2a_task("honest") == (G, "ac:v0:alice", "a1", "m-honest")
    kept = [n for n in range(4 * TASKS_PER_PEER) if store.a2a_task(f"t{n}") is not None]
    assert kept == list(range(3 * TASKS_PER_PEER, 4 * TASKS_PER_PEER)), "its newest only"
    # Another instance of the same identity has a share of its own.
    put(store, "replica", "ac:v0:mallory", "m2", 5000)
    assert store.a2a_task("replica") is not None
    assert store.a2a_task(f"t{4 * TASKS_PER_PEER - 1}") is not None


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
