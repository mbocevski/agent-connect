"""Python adapters for the spike, in the shapes the daemon has today."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any


class Recording:
    """Hands every delivery to a handler; records what reached it, in order.
    ``script`` maps a msg_id to what its first attempts do: "raise",
    "hang" (until cancelled), "retry", or a float (seconds to await)."""

    name = "recording"

    def __init__(self, script: dict[str, list[Any]] | None = None) -> None:
        self.got: list[tuple[str, str]] = []  # (group, msg_id)
        self.attempts: dict[str, int] = {}
        self.cancelled: list[str] = []
        self.script = script or {}

    async def deliver(self, d: dict[str, Any]) -> str:
        msg_id = d["msg_id"]
        n = self.attempts.get(msg_id, 0)
        self.attempts[msg_id] = n + 1
        steps = self.script.get(msg_id, [])
        step = steps[n] if n < len(steps) else None
        try:
            if step == "raise":
                raise ValueError("handler failed")
            if step == "retry":
                return "retry"
            if step == "hang":
                await asyncio.Event().wait()
            if isinstance(step, float):
                await asyncio.sleep(step)
        except asyncio.CancelledError:
            self.cancelled.append(msg_id)
            raise
        self.got.append((d["group"], msg_id))
        return "ack"


class Waiting:
    """Like the SDK's callback adapter: waits (until ``gate`` is set) before
    the handler runs, then re-checks with the runtime (``bind_deliverable``).
    A delivery that is no longer deliverable is acknowledged without the
    handler."""

    def __init__(self, name: str = "waiting") -> None:
        self.name = name
        self.gate = asyncio.Event()
        # Per-group gates, when set: a group's deliveries wait for its own.
        self.gates: dict[str, asyncio.Event] = {}
        self.waiting = 0
        self.got: list[str] = []
        self.check: Callable[[dict[str, Any]], bool] | None = None
        self.parked = asyncio.Event()

    def bind_deliverable(self, check: Callable[[dict[str, Any]], bool]) -> None:
        self.check = check

    async def deliver(self, d: dict[str, Any]) -> str:
        self.waiting += 1
        self.parked.set()
        try:
            await self.gates.get(d["group"], self.gate).wait()
        finally:
            self.waiting -= 1
        if self.check is not None and not self.check(d):
            return "ack"  # dropped meanwhile: the handler never sees it
        self.got.append(d["msg_id"])
        return "ack"


class Queue:
    """Like the MCP delivery queue: acknowledges at once and keeps the
    message until a tool call takes it; ``withdraw`` takes an identity's
    messages back."""

    name = "queue"

    def __init__(self) -> None:
        self.kept: list[dict[str, Any]] = []

    async def deliver(self, d: dict[str, Any]) -> str:
        self.kept.append({"group": d["group"], "sender": d["sender"], "msg_id": d["msg_id"]})
        return "ack"

    def withdraw(self, group: str, identity: str) -> list[str]:
        gone = [k for k in self.kept if k["group"] == group and k["sender"] == identity]
        self.kept = [k for k in self.kept if k not in gone]
        return [k["msg_id"] for k in gone]

    def take(self) -> list[str]:
        out = [k["msg_id"] for k in self.kept]
        self.kept = []
        return out
