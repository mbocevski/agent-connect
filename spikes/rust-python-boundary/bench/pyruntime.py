"""The prototype's delivery loop written in asyncio alone: a worker per
(group, adapter), an in-memory store, handler timeouts and retries. It
separates the cost of the boundary from the cost of SQLite when the Rust
prototype is compared with today's engine."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class Row:
    group: str
    sender: str
    msg_id: str
    body: Any
    received: int
    state: str = "pending"
    acks: set[int] = field(default_factory=set)


class PyRuntime:
    def __init__(self, adapters: list[Any], *, timeout: float = 5.0, retry: float = 0.01) -> None:
        self.adapters = adapters
        self.timeout, self.retry = timeout, retry
        self.rows: dict[int, Row] = {}
        self.next = 0
        self.wakes: dict[tuple[str, int], asyncio.Event] = {}
        self.workers: dict[tuple[str, int], asyncio.Task[None]] = {}
        self.latencies_us: list[int] = []
        self.by_group: dict[str, list[int]] = {}

    def receive(self, group: str, sender: str, instance: str, msg_id: str, body: Any) -> int:
        self.next += 1
        self.rows[self.next] = Row(group, sender, msg_id, body, time.perf_counter_ns())
        self.by_group.setdefault(group, []).append(self.next)
        for i in range(len(self.adapters)):
            key = (group, i)
            self.wakes.setdefault(key, asyncio.Event()).set()
            if key not in self.workers:
                self.workers[key] = asyncio.ensure_future(self._worker(group, i))
        return self.next

    async def _worker(self, group: str, i: int) -> None:
        wake = self.wakes[group, i]
        cursor = 0
        while True:
            wake.clear()
            seq = next(
                (
                    s
                    for s in self.by_group[group][cursor:]
                    if self.rows[s].state == "pending" and i not in self.rows[s].acks
                ),
                None,
            )
            if seq is None:
                await wake.wait()
                continue
            row = self.rows[seq]
            d = {
                "seq": seq,
                "group": group,
                "sender": row.sender,
                "msg_id": row.msg_id,
                "body": row.body,
            }
            try:
                async with asyncio.timeout(self.timeout):
                    out = await self.adapters[i].deliver(d)
            except Exception:
                out = "retry"
            if out == "ack":
                row.acks.add(i)
                if len(row.acks) == len(self.adapters):
                    row.state = "done"
                self.latencies_us.append((time.perf_counter_ns() - row.received) // 1000)
                cursor = self.by_group[group].index(seq) + 1
            else:
                await asyncio.sleep(self.retry)

    # What pi-connect's handlers call back into (as the Rust runtime has them).
    members: dict[str, list[tuple[str, str]]]
    ops_log: list[tuple[str, str]]
    left: set[str]

    def set_members(self, group: str, members: list[tuple[str, str]]) -> None:
        self.__dict__.setdefault("members", {})[group] = members

    def info(self, group: str) -> list[tuple[str, str]]:
        return self.__dict__.setdefault("members", {}).get(group, [])

    def op(self, name: str, group: str) -> int:
        log = self.__dict__.setdefault("ops_log", [])
        log.append((name, group))
        return len(log)

    def leave(self, group: str) -> int:
        self.__dict__.setdefault("left", set()).add(group)
        n = 0
        for seq in self.by_group.get(group, []):
            if self.rows[seq].state == "pending":
                self.rows[seq].state = "dropped"
                n += 1
        return n

    def live_handlers(self) -> int:
        return 0

    def pending(self) -> int:
        return sum(1 for r in self.rows.values() if r.state == "pending")

    def stats(self) -> dict[str, Any]:
        return {"latencies_us": self.latencies_us, "gil_wait_us": []}

    async def aclose(self) -> bool:
        for t in self.workers.values():
            t.cancel()
        await asyncio.gather(*self.workers.values(), return_exceptions=True)
        return True
