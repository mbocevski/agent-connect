"""Load: G groups, M messages each, received in one burst; every message
handed to one Python adapter. Throughput, hand-over latency (receipt to the
adapter's ACK), the asyncio loop's lag, and (Rust) how long tokio threads
waited for the GIL.

    python bench/bench.py --impl rust|py --groups 100 --per-group 50 --work yield|io
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent))


def pct(xs: list[int], q: float) -> float:
    if not xs:
        return 0.0
    s = sorted(xs)
    return float(s[min(len(s) - 1, int(q * len(s)))])


class Adapter:
    name = "bench"

    def __init__(self, work: str) -> None:
        self.work = work
        self.n = 0
        self.done = asyncio.Event()
        self.target = 0

    async def deliver(self, d: dict[str, Any]) -> str:
        if self.work == "yield":
            await asyncio.sleep(0)
        elif self.work == "io":
            await asyncio.sleep(0.002)
        elif self.work == "cpu":
            # About 0.2 ms of synchronous Python: holds the GIL on the loop.
            end = time.perf_counter() + 0.0002
            while time.perf_counter() < end:
                pass
        self.n += 1
        if self.n == self.target:
            self.done.set()
        return "ack"


async def lag_monitor(stop: asyncio.Event, lags: list[int]) -> None:
    """How late a 1 ms timer fires: the loop's responsiveness."""
    while not stop.is_set():
        t = time.perf_counter_ns()
        await asyncio.sleep(0.001)
        lags.append(max(0, (time.perf_counter_ns() - t) // 1000 - 1000))


async def run(impl: str, groups: int, per_group: int, work: str) -> dict[str, Any]:
    adapter = Adapter(work)
    adapter.target = groups * per_group
    if impl.startswith("rust"):
        from boundary_spike import Runtime  # noqa: PLC0415

        rt: Any = Runtime([adapter], timeout=30.0, batch=impl == "rust")
    else:
        from pyruntime import PyRuntime  # noqa: PLC0415

        rt = PyRuntime([adapter], timeout=30.0)
    stop, lags = asyncio.Event(), []
    monitor = asyncio.ensure_future(lag_monitor(stop, lags))
    await asyncio.sleep(0.01)
    t0 = time.perf_counter()
    for i in range(per_group):
        for g in range(groups):
            rt.receive(f"g{g}", "bob", "i1", f"g{g}-{i}", {"text": "x" * 64})
    t_recv = time.perf_counter() - t0
    await asyncio.wait_for(adapter.done.wait(), 600)
    while rt.pending():  # noqa: ASYNC110 - the runtime has no event for it
        await asyncio.sleep(0.001)
    elapsed = time.perf_counter() - t0
    stop.set()
    await monitor
    stats = rt.stats()
    await rt.aclose()
    lat, gil = stats["latencies_us"], stats["gil_wait_us"]
    n = groups * per_group
    return {
        "impl": impl,
        "groups": groups,
        "per_group": per_group,
        "work": work,
        "messages": n,
        "receive_s": round(t_recv, 3),
        "elapsed_s": round(elapsed, 3),
        "throughput_per_s": round(n / elapsed),
        "latency_ms_p50": round(pct(lat, 0.5) / 1000, 2),
        "latency_ms_p99": round(pct(lat, 0.99) / 1000, 2),
        "loop_lag_ms_p99": round(pct(lags, 0.99) / 1000, 2),
        "loop_lag_ms_max": round(max(lags, default=0) / 1000, 2),
        "gil_wait_ms_p50": round(pct(gil, 0.5) / 1000, 3),
        "gil_wait_ms_p99": round(pct(gil, 0.99) / 1000, 2),
        "gil_wait_ms_max": round(max(gil, default=0) / 1000, 2),
        "gil_wait_s_total": round(sum(gil) / 1e6, 2),
        "gil_wait_mean_ms": round(statistics.fmean(gil) / 1000, 3) if gil else 0.0,
        "batch_mean": round(statistics.fmean(stats.get("batches") or [0]), 1),
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--impl", choices=["rust", "rust-direct", "py"], required=True)
    p.add_argument("--groups", type=int, default=100)
    p.add_argument("--per-group", type=int, default=50)
    p.add_argument("--work", choices=["none", "yield", "io", "cpu"], default="yield")
    a = p.parse_args()
    print(json.dumps(asyncio.run(run(a.impl, a.groups, a.per_group, a.work))))


if __name__ == "__main__":
    main()
