"""pi-connect's scenario under load (pi_connect/, from pi-connect at
880c5bd). ``--devices 1`` is one device at the README's peak, in real
time; more devices share one runtime, to find the headroom. Every
handler calls back into the runtime (``--impl rust-async``: as a Rust
future; ``rust``: synchronously; ``rust-direct``: synchronously, without
the batching dispatcher; ``py``: the asyncio baseline).

    python bench/bench_pi.py --impl rust --devices 1 --secs 15
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "pi_connect"))
sys.path.insert(0, str(Path(__file__).parent))
from bench import lag_monitor, pct  # noqa: E402
from glue import Message, PiConnect, SpikeRuntime  # noqa: E402
from scenario import load  # noqa: E402

LOAD = load().LOAD

PEAK = LOAD["peak"]
OTHER_HOSTS = PEAK["groups_per_device"] - 2  # fleet + its own host group + one per other host


class Router:
    """One adapter for every device sharing the runtime: a group belongs to
    one device."""

    name = "pi"

    def __init__(self) -> None:
        self.by_group: dict[str, Any] = {}
        self.lat_us: list[int] = []
        self.handled = 0

    async def deliver(self, d: dict[str, Any]) -> str:
        body, group = d["body"], d["group"]
        pc = self.by_group[group]
        kind = body.get("kind", "message")
        if kind == "event":
            await pc.on_event(body["event"], group)
        elif kind == "task":
            await pc.on_task(Message(d["sender"], body["parts"], body.get("request")), group)
        else:
            await pc.on_message(Message(d["sender"], body["parts"]), group)
        self.lat_us.append((time.perf_counter_ns() - int(body["t"])) // 1000)
        self.handled += 1
        return "ack"


def body(kind: str, **kw: Any) -> dict[str, Any]:
    return {"kind": kind, "t": time.perf_counter_ns(), **kw}


async def run(impl: str, devices: int, secs: float) -> dict[str, Any]:  # noqa: PLR0912, PLR0915
    router = Router()
    if impl.startswith("rust"):
        from boundary_spike import Runtime  # noqa: PLC0415

        rt: Any = Runtime([router], timeout=30.0, batch=impl != "rust-direct")
    else:
        from pyruntime import PyRuntime  # noqa: PLC0415

        rt = PyRuntime([router], timeout=30.0)
    calls = {"rust-async": "async", "rust-async-batched": "batched"}.get(impl, "sync")
    pcs: list[tuple[Any, SpikeRuntime, dict[str, str]]] = []
    for d in range(devices):
        hosts = {f"d{d}/pi@host-{i}": f"d{d}/host-{i}" for i in range(OTHER_HOSTS)}
        spike = SpikeRuntime(rt, calls)
        pc = PiConnect(
            spike, f"d{d}/laptop", f"d{d}/fleet", f"d{d}/pi@laptop", hosts=hosts, load=PEAK
        )
        for g in [pc.fleet, pc.host_group, *hosts]:
            router.by_group[g] = pc
            rt.set_members(
                g,
                [
                    (f"d{d}/dev-1", "admin"),
                    (pc.me, "owner"),
                    *((h, "member") for h in hosts.values()),
                ],
            )
        pc.start()
        pcs.append((pc, spike, hosts))
    stop, lags = asyncio.Event(), []
    monitor = asyncio.ensure_future(lag_monitor(stop, lags))
    t0 = time.monotonic()
    sent = 0
    tick = 0.25  # the stream interval: the finest rate in the README
    n = 0
    burst_at = secs / 3  # a reconnect: catch-up pages from every host
    burst_done = False
    while time.monotonic() - t0 < secs:
        n += 1
        now = time.monotonic() - t0
        for pc, _spike, hosts in pcs:
            hostlist = list(hosts.items())
            # Three watched sessions: task artifacts at 4/s each.
            for g, host in hostlist[: PEAK["watched_sessions"]]:
                rt.receive(
                    g,
                    host,
                    "i1",
                    f"{g}-t{n}",
                    body("task", parts=[{"t": "draft", "text": "x" * 2048}]),
                )
                sent += 1
            # Each host's batch every 5 s (spread over the ticks).
            if n % 20 == 0:
                for g, host in hostlist:
                    rt.receive(
                        g,
                        host,
                        "i1",
                        f"{g}-b{n}",
                        body("message", parts=[{"t": "entries", "entries": [{"seq": n}]}]),
                    )
                    sent += 1
            # Human-paced commands and fleet chatter, about 1/s.
            if n % 4 == 0:
                rt.receive(
                    pc.fleet,
                    f"{pc.me[:-6]}dev-1",
                    "i1",
                    f"{pc.fleet}-f{n}",
                    body("message", parts=[{"t": "member", "name": "x"}]),
                )
                sent += 1
            # Membership events every 5 s: up to four calls in a row.
            if n % 20 == 10:  # noqa: PLR2004 - halfway between two batches
                for kind in ("member_joined", "pending_approval"):
                    rt.receive(
                        pc.fleet,
                        f"{pc.me[:-6]}dev-1",
                        "i1",
                        f"{pc.fleet}-e{n}{kind}",
                        body("event", event={"type": kind}),
                    )
                    sent += 1
            # The reconnect burst: 20 pages per host, each asking for the next.
            if not burst_done and now >= burst_at:
                for g, host in hostlist:
                    for page in range(20):
                        part = {
                            "t": "history",
                            "session": f"s{page}",
                            "more": True,
                            "entries": [{"seq": page}],
                        }
                        rt.receive(g, host, "i1", f"{g}-h{page}", body("message", parts=[part]))
                        sent += 1
        if not burst_done and now >= burst_at:
            burst_done = True
        await asyncio.sleep(tick)
    drained_at = time.monotonic()
    while router.handled < sent:  # noqa: ASYNC110 - polls a counter
        await asyncio.sleep(0.01)
    drain = time.monotonic() - drained_at
    stop.set()
    await monitor
    calls_us = [c for _, s, _ in pcs for c in s.call_us]
    for pc, _, _ in pcs:
        await pc.close()
    stats = rt.stats() if hasattr(rt, "stats") else {}
    gil = stats.get("gil_wait_us", [])
    return {
        "impl": impl,
        "devices": devices,
        "groups": devices * PEAK["groups_per_device"],
        "secs": secs,
        "delivered": sent,
        "per_s": round(sent / (secs + drain)),
        "drain_s": round(drain, 2),
        "latency_ms_p50": round(pct(router.lat_us, 0.5) / 1000, 2),
        "latency_ms_p99": round(pct(router.lat_us, 0.99) / 1000, 2),
        "call_ms_p50": round(pct(calls_us, 0.5) / 1000, 3),
        "call_ms_p99": round(pct(calls_us, 0.99) / 1000, 3),
        "calls": len(calls_us),
        "loop_lag_ms_p99": round(pct(lags, 0.99) / 1000, 2),
        "loop_lag_ms_max": round(max(lags, default=0) / 1000, 2),
        "gil_wait_s_total": round(sum(gil) / 1e6, 2),
        "gil_wait_ms_p99": round(pct(gil, 0.99) / 1000, 2),
    }


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument(
        "--impl",
        choices=["rust", "rust-async", "rust-async-batched", "rust-direct", "py"],
        required=True,
    )
    p.add_argument("--devices", type=int, default=1)
    p.add_argument("--secs", type=float, default=15.0)
    a = p.parse_args()
    print(json.dumps(asyncio.run(run(a.impl, a.devices, a.secs))))


if __name__ == "__main__":
    main()
