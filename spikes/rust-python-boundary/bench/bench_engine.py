"""Today's runtime on the same load: the engine's own delivery loop
(``Engine._deliver_group``, a worker per group and adapter) over its SQLite
inbox, handing to a Python adapter. Run in the repository's environment:

    uv run --all-packages python spikes/rust-python-boundary/bench/bench_engine.py \\
        --groups 100 --per-group 50 --work yield
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from agentconnect.adapter import Capabilities, Delivery, DeliveryResult, Event, GroupView, Sender
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import Options, Runtime
from agentconnect.store import GroupRow

sys.path.insert(0, str(Path(__file__).parent))
from bench import lag_monitor, pct


class Adapter:
    name = "bench"

    def __init__(self, work: str, target: int) -> None:
        self.work, self.target = work, target
        self.n = 0
        self.lat: list[int] = []
        self.done = asyncio.Event()
        # When the workers started: the rows were all recorded before, so
        # latency counts from here (as the others count from receipt).
        self.t0 = 0

    def capabilities(self) -> Capabilities:
        return Capabilities(originates=False)

    async def deliver(
        self, group: GroupView, sender: Sender, to: list[str], inner: Delivery
    ) -> DeliveryResult:
        if self.work == "yield":
            await asyncio.sleep(0)
        elif self.work == "io":
            await asyncio.sleep(0.002)
        since = max(int(inner.body["t"]), self.t0)
        self.lat.append((time.perf_counter_ns() - since) // 1000)
        self.n += 1
        if self.n == self.target:
            self.done.set()
        return DeliveryResult.ACK

    async def on_event(self, group: GroupView | None, event: Event) -> None:
        return None

    async def on_outbound(self, send: Any) -> None:
        return None


async def run(groups: int, per_group: int, work: str) -> dict[str, Any]:
    tmp = Path(tempfile.mkdtemp(prefix="bench-engine-"))
    adapter = Adapter(work, groups * per_group)
    config = Config(
        relay_url="ws://relay.example.org",
        relay_host="relay.example.org",
        data_dir=tmp / "data",
        keystore="file",
        api_socket=tmp / "s.sock",
        default_adapter="bench",
    )
    rt = Runtime(
        config,
        adapters=[adapter],
        clock=FakeClock(),
        keystore=FileKeystore(tmp / "data" / "keys"),
        options=Options(testing=Seeded(random.Random(1).getrandbits(63))),  # noqa: S311
        serve_api=False,
    )
    engine = rt._engine
    me = engine.me
    gids = [f"group-{g:04d}" for g in range(groups)]
    for gid in gids:
        # Not "active": the verification gate would read require_verified
        # from the core's MLS group, which these groups don't have, and hold
        # everything (fail closed). The delivery path is otherwise the same.
        engine.store.add_group(
            GroupRow(gid, "g", "", {}, "none", "joining", False, None, 0, 0, 0, 0)
        )
        engine.store.set_members(gid, {me: ("owner", []), "ac:v0:bob": ("member", [])})
    stop, lags = asyncio.Event(), []
    monitor = asyncio.ensure_future(lag_monitor(stop, lags))
    await asyncio.sleep(0.01)
    t0 = time.perf_counter()
    for i in range(per_group):
        for gid in gids:
            d = Delivery(
                group_id=gid,
                msg_id=f"{gid}-{i}",
                kind="a2a.message",
                body={"text": "x" * 64, "t": time.perf_counter_ns()},
                sender=Sender("ac:v0:bob", "00" * 8, "bob", False),
                to=["*"],
                addressed_to_me=True,
                scope="",
                trust_state={},
                origin="agent",
                hop=1,
                inner={"kind": "a2a.message", "body": {}},
            )
            engine.store.record_inbox(
                "bob-mailbox", d.msg_id, gid, "pending", engine.now(), delivery=d.to_json()
            )
    t_recv = time.perf_counter() - t0
    adapter.t0 = time.perf_counter_ns()
    workers = [asyncio.ensure_future(engine._deliver_group(gid, adapter)) for gid in gids]
    await asyncio.wait_for(adapter.done.wait(), 900)
    await asyncio.gather(*workers)
    elapsed = time.perf_counter() - t0
    stop.set()
    await monitor
    engine.close()
    n = groups * per_group
    return {
        "impl": "engine",
        "groups": groups,
        "per_group": per_group,
        "work": work,
        "messages": n,
        "receive_s": round(t_recv, 3),
        "elapsed_s": round(elapsed, 3),
        "throughput_per_s": round(n / elapsed),
        "latency_ms_p50": round(pct(adapter.lat, 0.5) / 1000, 2),
        "latency_ms_p99": round(pct(adapter.lat, 0.99) / 1000, 2),
        "loop_lag_ms_p99": round(pct(lags, 0.99) / 1000, 2),
        "loop_lag_ms_max": round(max(lags, default=0) / 1000, 2),
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--groups", type=int, default=100)
    p.add_argument("--per-group", type=int, default=50)
    p.add_argument("--work", choices=["none", "yield", "io"], default="yield")
    a = p.parse_args()
    print(json.dumps(asyncio.run(run(a.groups, a.per_group, a.work))))


if __name__ == "__main__":
    main()
