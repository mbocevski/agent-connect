"""pi-connect's scenario on the spike's runtime: its ``Runtime`` protocol
implemented over ``boundary_spike.Runtime`` (or the asyncio baseline), and
an adapter that hands deliveries to its three handlers.

``calls="sync"`` crosses the boundary synchronously for each runtime call
(a store read or write under the lock, from the loop thread);
``calls="async"`` awaits a Rust future for each (a round trip through
tokio), the way a call doing I/O would; ``calls="batched"`` too, with the
future resolved through the dispatcher in batches."""

from __future__ import annotations

import time
from typing import Any

from scenario import load

_scenario = load()
Message: Any = _scenario.Message
PiConnect: Any = _scenario.PiConnect


class SpikeRuntime:
    """pi-connect's ``Runtime`` protocol over the spike's runtime."""

    def __init__(self, rt: Any, calls: str = "sync") -> None:
        self.rt, self.calls = rt, calls
        self.call_us: list[int] = []

    async def _op(self, name: str, group: str) -> None:
        t = time.perf_counter_ns()
        if self.calls == "async":
            await self.rt.op_async(name, group)
        elif self.calls == "batched":
            await self.rt.op_batched(name, group)
        else:
            self.rt.op(name, group)
        self.call_us.append((time.perf_counter_ns() - t) // 1000)

    async def send(self, group: str, parts: list[dict[str, Any]]) -> None:
        await self._op("send", group)

    async def reply_artifact(self, group: str, request: Any, parts: list[dict[str, Any]]) -> None:
        await self._op("reply_artifact", group)

    async def reply_status(self, group: str, request: Any, state: str) -> None:
        await self._op("reply_status", group)

    async def status(self) -> dict[str, Any]:
        await self._op("status", "")
        return {"relay": {"connected": True}}

    async def human_group(self, group: str) -> dict[str, Any]:
        t = time.perf_counter_ns()
        if self.calls == "async":
            members = await self.rt.info_async(group)
        elif self.calls == "batched":
            members = await self.rt.info_batched(group)
        else:
            members = self.rt.info(group)
        self.call_us.append((time.perf_counter_ns() - t) // 1000)
        return {
            "members": [
                {"identity": i, "role": r, "device": i.startswith("dev")} for i, r in members
            ]
        }

    async def human_send(self, group: str, body: dict[str, Any]) -> str:
        await self._op("human_send", group)
        return "msg"

    async def human_join_requests(self, group: str) -> list[dict[str, Any]]:
        await self._op("human_join_requests", group)
        return [{"request_id": f"r-{group}"}]

    async def human_approve(self, request_id: str) -> None:
        await self._op("human_approve", request_id)

    async def human_set_role(self, group: str, identity: str, role: str) -> None:
        await self._op("human_set_role", group)

    async def human_accept(self, link: str) -> None:
        await self._op("human_accept", link)

    async def human_create_group(self, name: str) -> str:
        await self._op("human_create_group", name)
        return f"g-{name}"

    async def human_leave(self, group: str) -> None:
        self.rt.leave(group)
        await self._op("human_leave", group)

    async def aclose(self) -> None:
        await self.rt.aclose()


class PiAdapter:
    """The embedded SDK's callback adapter, reduced: a delivery's body says
    which handler it goes to (``kind``: message, task or event)."""

    name = "pi"

    def __init__(self) -> None:
        self.pc: Any = None
        self.handled: list[tuple[str, str, str]] = []  # (group, sender, msg_id)
        self.lat_us: list[int] = []

    async def deliver(self, d: dict[str, Any]) -> str:
        body, group = d["body"], d["group"]
        sender = d["sender"]
        if body.get("from") is not None and body["from"] != sender:
            msg = f"sender swapped: {sender} for {body['from']}"
            raise AssertionError(msg)
        self.handled.append((group, sender, d["msg_id"]))
        kind = body.get("kind", "message")
        if kind == "event":
            await self.pc.on_event(body["event"], group)
        elif kind == "task":
            await self.pc.on_task(Message(sender, body["parts"], body.get("request")), group)
        else:
            await self.pc.on_message(Message(sender, body["parts"]), group)
        if "t" in body:
            self.lat_us.append((time.perf_counter_ns() - int(body["t"])) // 1000)
        return "ack"
