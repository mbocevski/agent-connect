"""Vectors of the runtime-delivery-queue.json file: the MCP delivery queue
(``agentconnect.deliveries.DeliveryQueue``, the ``mcp`` adapter) over the
runtime's store, one step after another, as the Rust queue
(``runtime/src/delivery_queue.rs``) must keep it.

One run opens the Python runtime on a copy of the data-directory fixture
with a fake clock at ``START``, binds a queue to its store and runs the
steps in order: deliveries (content, controls, a card, a repeat, one
already handled, addressed and not), takes (a group's, addressed only with
the addressed row deep in the queue, a limit, the limits clamped), acks
(with the lease that holds them, another, one that lapsed and one leased
again since), releases, the clock moving past a lease and a sender's
messages withdrawn (all of them, or only some instances'). Each step keeps
what it returned and the queue's rows and the handled keys after it. A
lease token is a fresh random draw in each runtime: a step names a lease
by the take that made it (``L1`` for the first take that leased
anything), and an empty token is ``""``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentconnect.adapter import Delivery, GroupView
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.deliveries import (
    HOLDER_KEEP_SECS,
    LEASE_SECS,
    MAX_BATCH,
    MAX_WAIT_SECS,
    QUEUE_KEEP,
    DeliveryQueue,
)
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Runtime
from agentconnect.runtime.engine import Options

FILE = "runtime-delivery-queue.json"
START = 1_735_689_600
G1, G2 = "fIdXQ_h9VnIUKzSKeIp6xw", "AAAAAAAAAAAAAAAAAAAAAA"
NOWHERE = "ZZZZZZZZZZZZZZZZZZZZZA"


def who(label: str) -> str:
    digest = hashlib.sha256(f"agentconnect/test/queue/{label}".encode()).digest()
    return "ac:v0:" + hashlib.sha256(digest).hexdigest()[:43]


A, B = who("a"), who("b")
TIER_N = 7  # the delivery from a restricted tier's group


def view(group: str) -> dict[str, Any]:
    return {
        "group_id": group,
        "name": "a group",
        "purpose": "p",
        "epoch": 3,
        "floor": "open",
        "floor_holder": None,
    }


def delivery(  # noqa: PLR0913 - a delivery's every part that varies, named
    n: int,
    group: str,
    sender: str,
    instance: str,
    *,
    kind: str = "a2a.message",
    addressed: bool = False,
    name: str | None = None,
) -> dict[str, Any]:
    body = {"messageId": f"m{n}", "parts": [{"text": f"text {n}"}]}
    inner: dict[str, Any] = {"kind": kind, "body": body}
    if n % 3 == 0:
        inner["reply_to"] = [f"m{n - 1}"]
        inner["addressee"] = [sender]
    return {
        "group_id": group,
        "msg_id": f"msg-{n}",
        "kind": kind,
        "body": body,
        "sender": {
            "identity": sender,
            "instance_id": instance,
            "display_name": name,
            "verified": n % 2 == 0,
            "trust": "verified" if n % 2 == 0 else "unverified",
            "anchor": None,
        },
        "to": ["*"],
        "addressed_to_me": addressed,
        "scope": f'group "a group"\u2028{n}',
        "trust_state": {"verified": n % 2 == 0},
        "origin": "agent",
        "hop": n % 4,
        "inner": inner,
        "untrusted": True,
        "frame_text": n % 5 != 0,
        "tier": "restricted" if n == TIER_N else None,
    }


def _steps() -> list[dict[str, Any]]:
    d = delivery
    deep = [d(20 + i, G2, B, "b1") for i in range(4)]
    return [
        {"op": "deliver", "view": view(G1), "delivery": d(1, G1, A, "a1", name='A "one"')},
        {"op": "deliver", "view": view(G1), "delivery": d(2, G1, A, "a2", addressed=True)},
        {"op": "deliver", "view": view(G2), "delivery": d(3, G2, B, "b1")},
        {"op": "deliver", "view": view(G1), "delivery": d(4, G1, A, "a1", kind="control.ping")},
        {"op": "deliver", "view": view(G1), "delivery": d(5, G1, A, "a1", kind="a2a.agent_card")},
        {"op": "deliver", "view": view(G1), "delivery": d(1, G1, A, "a1", name='A "one"')},
        {"op": "take", "limit": 1},
        {"op": "take", "group": G1},
        {"op": "take", "addressed_only": True},
        {"op": "ack", "lease": "L2", "ids": "d1"},
        {"op": "ack", "lease": "L1", "ids": "d1"},
        {"op": "deliver", "view": view(G1), "delivery": d(1, G1, A, "a1", name='A "one"')},
        {"op": "release", "lease": "L2", "ids": "d2"},
        {"op": "take", "addressed_only": True, "limit": 2},
        # A lease hides what it took until it ends, and no longer.
        {"op": "advance", "secs": LEASE_SECS - 1},
        {"op": "take", "addressed_only": True},
        {"op": "advance", "secs": 1},
        {"op": "take"},
        {"op": "ack", "lease": "L3", "ids": "d2"},
        {"op": "advance", "secs": LEASE_SECS + 1},
        {"op": "ack", "lease": "L4", "ids": "d3"},
        {"op": "take", "addressed_only": True},
        {"op": "deliver", "view": view(G1), "delivery": d(6, G1, A, "a2", kind="a2a.task_status")},
        {
            "op": "deliver",
            "view": view(G2),
            "delivery": d(7, G2, B, "b2", kind="a2a.task_artifact"),
        },
        *({"op": "deliver", "view": view(G2), "delivery": x} for x in deep),
        {"op": "deliver", "view": view(G2), "delivery": d(30, G2, B, "b1", addressed=True)},
        {"op": "take", "addressed_only": True, "limit": 2},
        {"op": "take", "limit": 0},
        {"op": "take", "group": G2, "limit": 99},
        {"op": "withdraw", "group": G1, "identity": A, "instances": ["a2"]},
        {"op": "ack", "lease": "L4", "ids": "d2"},
        # A lapsed lease's holder may ack until an hour past its end, and no
        # longer; a take is what forgets it (a take of a group with nothing
        # queued: it leases nothing).
        {"op": "advance", "secs": HOLDER_KEEP_SECS + LEASE_SECS - 1},
        {"op": "take", "group": NOWHERE},
        {"op": "ack", "lease": "L6", "ids": "d23"},
        {"op": "advance", "secs": 1},
        {"op": "take", "group": NOWHERE},
        {"op": "ack", "lease": "L6", "ids": "d30"},
        {"op": "ack", "lease": "L7", "ids": "all"},
        {"op": "take", "group": G2, "limit": 3},
        {"op": "withdraw", "group": G2, "identity": B, "instances": None},
        {"op": "release", "lease": "L8", "ids": "all"},
        {"op": "take"},
        {"op": "deliver", "view": view(G1), "delivery": d(8, G1, A, "a1", kind="a2a.task_cancel")},
        {"op": "take"},
    ]


class _Run:
    """The queue, the clock, and the names a step uses for leases and ids."""

    def __init__(self, queue: DeliveryQueue, clock: FakeClock, store: Any) -> None:
        self.queue, self.clock, self.store = queue, clock, store
        self.leases: dict[str, str] = {}  # name -> token
        self.taken: dict[str, list[int]] = {}  # lease name -> its delivery ids

    def ids(self, step: dict[str, Any]) -> list[int]:
        """``dN``: the queued row of msg-N, by its seq; ``all``: what the
        lease took."""
        spec = step["ids"]
        if spec == "all":
            return self.taken.get(step["lease"], [])
        n = int(spec[1:])
        rows = self.store._db.execute(
            "SELECT seq FROM adapter_events WHERE adapter = 'mcp' "
            "AND json_extract(payload, '$.msg_id') = ?",
            (f"msg-{n}",),
        ).fetchall()
        return [int(r[0]) for r in rows] or [-n]

    async def step(self, step: dict[str, Any]) -> Any:
        q, op = self.queue, step["op"]
        if op == "deliver":
            result = await q.deliver(
                GroupView(**step["view"]),
                Delivery.from_json(step["delivery"]).sender,
                ["*"],
                Delivery.from_json(step["delivery"]),
            )
            return result.value
        if op == "take":
            batch = await q.take(
                step.get("group"),
                addressed_only=step.get("addressed_only", False),
                limit=step.get("limit", MAX_BATCH),
            )
            name = ""
            if batch.lease:
                name = f"L{len(self.leases) + 1}"
                self.leases[name] = batch.lease
                self.taken[name] = [t.delivery_id for t in batch.items]
            return {
                "lease": name,
                "items": [
                    {"delivery_id": t.delivery_id, "payload": t.payload} for t in batch.items
                ],
                "more": batch.more,
            }
        if op == "ack":
            return q.ack(self.leases.get(step["lease"], ""), self.ids(step))
        if op == "release":
            q.release(self.leases.get(step["lease"], ""), self.ids(step))
            return None
        if op == "advance":
            self.clock.advance(step["secs"])
            return None
        if op == "withdraw":
            with self.store.tx():
                return q.withdraw(step["group"], step["identity"], step["instances"])
        raise ValueError(op)

    def snapshot(self) -> dict[str, Any]:
        db = self.store._db
        rows = db.execute(
            "SELECT seq, event_id, group_id, addressed, payload FROM adapter_events "
            "WHERE adapter = 'mcp' ORDER BY seq"
        ).fetchall()
        handled = db.execute("SELECT key FROM handled ORDER BY seq").fetchall()
        return {
            "queued": [
                {
                    "seq": r[0],
                    "event_id": r[1],
                    "group_id": r[2],
                    "addressed": r[3],
                    "payload": r[4],
                }
                for r in rows
            ],
            "handled": [r[0] for r in handled],
        }


async def _record(root: Path, steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seed = json.loads((root / "testdata" / "data-dir.json").read_text())["seed"]
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "data"
        shutil.copytree(root / "testdata" / "data-dir", data)
        keystore = FileKeystore(Path(tmp) / "keys")
        keystore.put("db_key", hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest())
        config = Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=data,
            keystore="file",
            api_socket=Path(tmp) / "s.sock",
        )
        clock = FakeClock(datetime.fromtimestamp(START, UTC))
        rt = Runtime(
            config,
            adapters=[],
            clock=clock,
            keystore=keystore,
            options=Options(testing=Seeded(seed)),
            serve_api=False,
        )
        store = rt._engine.store
        queue = DeliveryQueue(clock)
        queue.bind_store(store)
        run = _Run(queue, clock, store)
        out = []
        for step in steps:
            result = await run.step(step)
            out.append({**step, "result": result, "after": run.snapshot()})
        await rt.stop(flush=0)
        return out


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    return {
        "about": (
            "The MCP delivery queue over the runtime's store, step by step: what each "
            "deliver, take, ack, release, clock move and withdraw returned, and the "
            "queue's rows and handled keys after it."
        ),
        "start": START,
        "constants": {
            "queue_keep": QUEUE_KEEP,
            "max_batch": MAX_BATCH,
            "lease_secs": LEASE_SECS,
            "max_wait_secs": MAX_WAIT_SECS,
            "holder_keep_secs": HOLDER_KEEP_SECS,
        },
        "steps": asyncio.run(_record(root, _steps())),
    }
