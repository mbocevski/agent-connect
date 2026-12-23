"""The Rust node's store as the A2A adapter gets it, for the adapter's tests.

:func:`node_store` runs a node that reaches no relay and yields the store it
hands its one adapter. Open it again on the same directory for a restart.
"""

from __future__ import annotations

import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import agentconnect_core as ac
from agentconnect.a2a_adapter.context import NodeStore

#: The node's time, which stands still.
NOW = 1_800_000_000


class _Face:
    """The host's face of an adapter that takes the store and nothing else."""

    name = "a2a"
    restricted = False
    store: NodeStore

    def capabilities_json(self) -> str:
        return "{}"

    async def deliver_json(self, view: str, delivery: str) -> str:
        return "ack"

    async def event_json(self, view: str | None, event: str) -> None:
        return None

    def _bind_deliverable(self, check: Any) -> None:
        return None

    def _bind_a2a_store(self, store: NodeStore) -> None:
        self.store = store

    def _bind_capabilities_changed(self, changed: Any) -> None:
        return None

    def _bind_events(self, queue: Any) -> None:
        return None

    async def _outbound(self, send: Any) -> None:
        return None

    async def _close(self) -> None:
        return None


@asynccontextmanager
async def node_store(data_dir: Path, seed: int) -> AsyncGenerator[NodeStore]:
    """The store of a node on ``data_dir``, which stops at the end: every
    call of the store raises from then on."""
    tables = {
        "relay": {"url": "ws://127.0.0.1:9", "host": "relay.example.org"},
        "daemon": {"data_dir": str(data_dir), "keystore": "file"},
    }
    node = ac.Node._open_for_testing(
        json.dumps(tables),
        config_path=data_dir.parent / "config.toml",
        root_owned=False,
        environ={},
        seed=seed,
        now_secs=float(NOW),
    )
    face = _Face()
    try:
        await node.start_with_adapters(
            adapters=[face], deliveries=False, sse=False, deliver_to=None
        )
        yield face.store
    finally:
        await node.stop(flush=0)
