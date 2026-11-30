"""pi-connect's scenario (pi_connect/, from pi-connect at 880c5bd) on the
spike's runtime: one test per item of its README's "must never happen"
list, through the batched dispatcher, with every handler calling back into
the runtime."""

from __future__ import annotations

import asyncio
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from boundary_spike import Runtime

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "pi_connect"))
from glue import PiAdapter, SpikeRuntime  # noqa: E402
from scenario import load  # noqa: E402

scenario = load()
PiConnect = scenario.PiConnect

WAIT = 10.0
HOSTS = {f"pi@host-{i}": f"host-{i}" for i in range(1, 10)}  # nine other hosts (peak: 11 groups)


async def until(predicate: Callable[[], bool], within: float = WAIT) -> None:
    async def loop() -> None:
        while not predicate():  # noqa: ASYNC110 - polls state that has no event
            await asyncio.sleep(0.001)

    await asyncio.wait_for(loop(), within)


def device(calls: str = "sync", **runtime: Any) -> tuple[Runtime, PiAdapter, Any]:
    """A device (a laptop) in its fleet, its own host group and nine other
    hosts' groups, with pi-connect's handlers on the spike's runtime."""
    adapter = PiAdapter()
    rt = Runtime([adapter], **runtime)
    pc = PiConnect(SpikeRuntime(rt, calls), "laptop", "fleet", "pi@laptop", hosts=dict(HOSTS))
    adapter.pc = pc
    rt.set_members(
        "fleet", [("dev-1", "admin"), ("laptop", "owner"), *((h, "member") for h in HOSTS.values())]
    )
    for g, h in HOSTS.items():
        rt.set_members(g, [(h, "owner"), ("laptop", "member"), ("dev-1", "member")])
    return rt, adapter, pc


def news(group: str, sender: str, seq: int, *, more: bool = False) -> dict[str, Any]:
    part: dict[str, Any] = {"t": "history" if more else "entries", "entries": [{"seq": seq}]}
    if more:
        part.update(session="s1", more=True)
    return {"kind": "message", "from": sender, "parts": [part], "t": time.perf_counter_ns()}


# -- 1. only the host's own messages are its session news -------------------------------


async def test_only_the_host_itself_is_handled_as_its_session_news() -> None:
    """Host news and an impostor's, interleaved in every host group, in
    bursts the dispatcher batches together: each handler sees its own
    message's sender, and only the hosts' entries are applied."""
    rt, adapter, pc = device()
    n = 0
    for seq in range(60):
        for g, host in HOSTS.items():
            for sender in (host, "mallory"):
                n += 1
                rt.receive(
                    g,
                    sender,
                    "i1",
                    f"{g}-{sender}-{seq}",
                    news(g, sender, seq * 2 + (sender == "mallory")),
                )
    await until(lambda: rt.pending() == 0)
    assert len(adapter.handled) == n  # the PiAdapter raises on a swapped sender
    assert max(rt.stats()["batches"]) > 1  # really batched
    assert pc._seen == {(g, seq * 2) for g in HOSTS for seq in range(60)}
    await pc.close()


# -- 2. nothing after this machine left the group ------------------------------------------


async def test_nothing_is_handed_over_from_a_group_after_leaving_it() -> None:
    """A fleet event (a host was removed) makes pi-connect leave that host's
    group from inside the fleet handler. A message of that group the worker
    had already picked, and everything after, never reaches a handler."""
    rt, adapter, pc = device()
    gone = "pi@host-3"
    rt.arm("before_hand_over")
    rt.receive(gone, "host-3", "i1", "picked", news(gone, "host-3", 1))
    await rt.reached("before_hand_over")  # host-3's worker holds a row
    rt.receive(
        "fleet",
        "dev-1",
        "i1",
        "ev",
        {"kind": "event", "event": {"type": "member_removed", "identity": "host-3"}},
    )
    await until(lambda: gone not in pc.hosts)
    for seq in range(2, 20):
        rt.receive(gone, "host-3", "i1", f"after-{seq}", news(gone, "host-3", seq))
    rt.release("before_hand_over")
    await until(lambda: rt.pending() == 0)
    await asyncio.sleep(0.05)
    assert [h for h in adapter.handled if h[0] == gone] == []
    assert ("human_leave", gone) in rt.ops()
    await pc.close()


async def test_a_handler_can_leave_its_own_group_without_waiting_for_itself() -> None:
    """Leaving the group whose handler is running: the call returns (it
    never waits for that group's worker), and the group's queued messages
    are not handed over."""
    got: list[str] = []
    rt: Runtime

    class Leaver:
        name = "leaver"

        async def deliver(self, d: dict[str, Any]) -> str:
            got.append(d["msg_id"])
            if d["msg_id"] == "m0":
                assert rt.leave(d["group"]) == 4  # the four queued behind it
            return "ack"

    rt = Runtime([Leaver()])
    for i in range(5):
        rt.receive("g", "host-1", "i1", f"m{i}", {})
    await until(lambda: rt.pending() == 0)
    await asyncio.sleep(0.05)
    assert got == ["m0"]
    assert await asyncio.wait_for(rt.aclose(), 2.0)


# -- 3. a slow handler holds up only its own group ------------------------------------------


async def test_a_start_in_tmux_holds_up_only_its_own_group(monkeypatch: pytest.MonkeyPatch) -> None:
    """A "start" on this machine's host group awaits tmux for 0.8 s; the
    other groups' deliveries go on meanwhile."""
    monkeypatch.setattr(scenario.random, "uniform", lambda a, b: 0.8)
    rt, adapter, pc = device(timeout=5.0)
    rt.receive(
        "pi@laptop",
        "dev-1",
        "i1",
        "start",
        {"kind": "message", "parts": [{"t": "new_session", "id": "r1"}]},
    )
    rt.receive(
        "pi@laptop", "dev-1", "i1", "after-start", {"kind": "message", "parts": [{"t": "prompt"}]}
    )
    t0 = time.perf_counter()
    for seq in range(20):
        for g, host in HOSTS.items():
            rt.receive(g, host, "i1", f"{g}-{seq}", news(g, host, seq))
    await until(lambda: len([h for h in adapter.handled if h[0] in HOSTS]) == 180)
    others = time.perf_counter() - t0
    assert others < 0.5, others
    assert ("pi@laptop", "dev-1", "after-start") not in adapter.handled  # still behind the start
    await until(lambda: ("pi@laptop", "dev-1", "after-start") in adapter.handled)
    await pc.close()


async def test_the_runtimes_timeout_cancels_a_start_that_tmux_holds_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The start awaits tmux with no timeout of its own: the runtime's
    handler timeout cancels it, and the redelivery runs the start again.
    pi-connect records a start only after tmux returned, so a cancelled
    start that tmux did run is launched again: two launches for one
    request id (a finding for pi-connect, not a runtime fault)."""
    launches: list[float] = []
    durations = iter([0.5, 0.5, 0.02])

    def tmux(a: float, b: float) -> float:
        d = next(durations)
        launches.append(d)
        return d

    monkeypatch.setattr(scenario.random, "uniform", tmux)
    rt, _adapter, pc = device(timeout=0.2, retry=0.01)
    rt.receive(
        "pi@laptop",
        "dev-1",
        "i1",
        "start",
        {"kind": "message", "parts": [{"t": "new_session", "id": "r1"}]},
    )
    await until(lambda: rt.state(1) == "done")
    assert rt.stats()["timeouts"] == 2
    assert launches == [0.5, 0.5, 0.02]  # three launches for request r1
    assert list(pc._spawned) == ["r1"]
    await pc.close()


# -- 4. aclose() never returns while a handler runs ----------------------------------------


async def test_close_doesnt_return_while_a_start_still_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """pi-connect's close(): its tasks cancelled, then aclose(). A start
    awaiting tmux is cancelled and has stopped before aclose() returns."""
    monkeypatch.setattr(scenario.random, "uniform", lambda a, b: 30.0)
    rt, _adapter, pc = device(timeout=60.0)
    pc.start()
    rt.receive(
        "pi@laptop",
        "dev-1",
        "i1",
        "start",
        {"kind": "message", "parts": [{"t": "new_session", "id": "r1"}]},
    )
    await until(lambda: rt.live_handlers() == 1)
    t0 = time.perf_counter()
    await pc.close()
    assert time.perf_counter() - t0 < 5.0
    assert rt.live_handlers() == 0
    with pytest.raises(RuntimeError):
        rt.op("send", "fleet")


async def test_aclose_waits_for_a_handler_that_holds_on_after_its_cancellation() -> None:
    """A handler that catches its cancellation, keeps going for 0.3 s and
    then calls back into the runtime: aclose() returns only after it ended,
    and its late call is refused, not lost in a closed runtime."""
    late: list[str] = []
    rt: Runtime

    class Stubborn:
        name = "stubborn"

        async def deliver(self, d: dict[str, Any]) -> str:
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await asyncio.sleep(0.3)
                try:
                    rt.op("send", d["group"])
                    late.append("accepted")
                except RuntimeError:
                    late.append("refused")
            return "ack"

    rt = Runtime([Stubborn()], timeout=60.0)
    rt.receive("g", "dev-1", "i1", "m1", {})
    await until(lambda: rt.live_handlers() == 1)
    t0 = time.perf_counter()
    assert await rt.aclose(flush=0.05)
    assert time.perf_counter() - t0 >= 0.3
    assert late == ["refused"]
    assert rt.live_handlers() == 0


async def test_aclose_from_inside_a_pi_connect_handler() -> None:
    """pi-connect never does it; another SDK user may: the call returns at
    once and the shutdown completes after the handler."""
    rt, _adapter, pc = device()

    async def closing(event: dict[str, Any], group: str) -> None:
        assert await pc.rt.rt.aclose() is False

    pc.on_event = closing  # type: ignore[method-assign]
    rt.receive("fleet", "dev-1", "i1", "ev", {"kind": "event", "event": {"type": "x"}})
    await until(lambda: rt.live_handlers() == 0 and rt.state(1) == "done")
    await until(lambda: _refused(rt))


def _refused(rt: Runtime) -> bool:
    try:
        rt.op("send", "fleet")
    except RuntimeError:
        return True
    return False


# -- 5. a handler's call back into the runtime never waits for that handler ---------------


@pytest.mark.parametrize("calls", ["sync", "async", "batched"])
async def test_every_handler_calls_back_in_at_peak_without_a_stall(calls: str) -> None:
    """The peak load for a device, compressed: news and catch-up pages from
    nine hosts (each page asks for the next: human_send), three task
    streams, fleet messages (a group read each), membership events (up to
    four calls in a row), all through the batched dispatcher while
    pi-connect's background loops run."""
    rt, adapter, pc = device(calls)
    pc.start()
    expected = 0
    for round_ in range(40):
        for g, host in HOSTS.items():
            rt.receive(g, host, "i1", f"{g}-n{round_}", news(g, host, round_, more=round_ % 4 == 0))
            expected += 1
        for s in range(3):
            g, host = f"pi@host-{s + 1}", f"host-{s + 1}"
            rt.receive(
                g,
                host,
                "i1",
                f"{g}-t{round_}",
                {"kind": "task", "from": host, "parts": [{"t": "draft"}]},
            )
            expected += 1
        rt.receive(
            "fleet",
            "dev-1",
            "i1",
            f"f{round_}",
            {"kind": "message", "parts": [{"t": "member", "name": "x"}]},
        )
        expected += 1
        if round_ % 5 == 0:
            for kind in ("member_joined", "pending_approval"):
                rt.receive(
                    "fleet",
                    "dev-1",
                    "i1",
                    f"e{round_}{kind}",
                    {"kind": "event", "event": {"type": kind}},
                )
                expected += 1
        await asyncio.sleep(0.005)
    await until(lambda: len(adapter.handled) == expected and rt.pending() == 0)
    names = {n for n, _ in rt.ops()}
    assert {"human_send", "human_join_requests", "human_approve", "send"} <= names
    await pc.close()
