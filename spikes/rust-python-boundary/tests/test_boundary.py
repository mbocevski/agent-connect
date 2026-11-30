"""Spike A: the Rust runtime driving Python adapters across PyO3."""

from __future__ import annotations

import asyncio
import random
import subprocess
import sys
import textwrap
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from boundary_spike import Runtime, RustFlag

sys.path.insert(0, str(Path(__file__).parent))
from adapters import Queue, Recording, Waiting

WAIT = 10.0


async def until(predicate: Callable[[], bool], within: float = WAIT) -> None:
    async def loop() -> None:
        while not predicate():  # noqa: ASYNC110 - polls state that has no event
            await asyncio.sleep(0.001)

    await asyncio.wait_for(loop(), within)


def drops(rt: Runtime, msg_id: str) -> list[tuple[str, str]]:
    return [(d, r) for m, d, r, _ in rt.audit() if m == msg_id]


# -- outcomes, order, timeouts ---------------------------------------------------------


async def test_handlers_that_await_raise_retry_and_time_out_keep_per_group_order() -> None:
    rng = random.Random(7)  # noqa: S311 - test data, not keys
    script: dict[str, list[Any]] = {}
    sent: dict[str, list[str]] = {}
    for g in range(8):
        group = f"g{g}"
        for i in range(25):
            msg_id = f"{group}-{i}"
            sent.setdefault(group, []).append(msg_id)
            roll = rng.random()
            if roll < 0.1:
                script[msg_id] = ["raise"]
            elif roll < 0.2:
                script[msg_id] = ["retry"]
            elif roll < 0.25:
                script[msg_id] = ["hang"]
            else:
                script[msg_id] = [rng.choice([0.0, 0.001, 0.003])]
    a = Recording(script)
    rt = Runtime([a], timeout=0.2, grace=0.1, retry=0.005, retry_cap=0.02)
    for group, ids in sent.items():
        for m in ids:
            rt.receive(group, "bob", "i1", m, {"text": m})
    await until(lambda: len(a.got) == 200 and rt.pending() == 0)
    for group, ids in sent.items():
        assert [m for g, m in a.got if g == group] == ids
    hung = [m for m, s in script.items() if s == ["hang"]]
    assert sorted(a.cancelled) == sorted(hung)  # the timeout cancelled the Python task
    stats = rt.stats()
    assert stats["timeouts"] == len(hung)
    assert rt.pending() == 0
    assert await rt.aclose()


async def test_a_stuck_group_holds_up_only_itself() -> None:
    a = Recording({"slow-0": [0.5]})
    rt = Runtime([a], timeout=2.0)
    rt.receive("slow", "bob", "i1", "slow-0", {})
    for i in range(20):
        rt.receive("fast", "bob", "i1", f"fast-{i}", {})
    await until(lambda: len([m for g, m in a.got if g == "fast"]) == 20, within=0.4)
    assert ("slow", "slow-0") not in a.got
    await until(lambda: ("slow", "slow-0") in a.got)
    await rt.aclose()


# -- aclose() and cancellation -------------------------------------------------------------


async def test_aclose_from_inside_a_handler_schedules_the_shutdown_and_returns() -> None:
    returned: list[Any] = []
    rt: Runtime

    class Closer:
        name = "closer"

        async def deliver(self, d: dict[str, Any]) -> str:
            assert rt.in_handler()
            returned.append(await asyncio.wait_for(rt.aclose(), 1.0))
            return "ack"

    rt = Runtime([Closer()])
    assert not rt.in_handler()
    rt.receive("g", "bob", "i1", "m1", {})
    await until(lambda: bool(returned))
    assert returned == [False]  # scheduled, not awaited from inside
    await until(lambda: _closed(rt))
    assert rt.state(1) == "done"


def _closed(rt: Runtime) -> bool:
    try:
        rt.receive("g", "bob", "i1", "late", {})
    except RuntimeError:
        return True
    return False


async def test_aclose_waits_for_running_handlers_then_cancels_them() -> None:
    a = Recording({"m1": [0.05], "m2": ["hang"]})
    rt = Runtime([a], timeout=30.0)
    rt.receive("g1", "bob", "i1", "m1", {})
    rt.receive("g2", "bob", "i1", "m2", {})
    await until(lambda: a.attempts.get("m1") == 1 and a.attempts.get("m2") == 1)
    assert await rt.aclose(flush=0.3)
    assert ("g1", "m1") in a.got  # finished within the flush window
    await until(lambda: a.cancelled == ["m2"])  # the hung one was cancelled


async def test_python_cancelling_a_rust_future_drops_it() -> None:
    rt = Runtime([Recording()])
    flag = RustFlag()
    task = asyncio.ensure_future(rt.rust_sleep(30.0, flag))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await until(flag.dropped)
    done = RustFlag()
    assert await rt.rust_sleep(0.01, done) == "slept"
    assert not done.dropped()
    await rt.aclose()


async def test_rust_cancelling_a_python_await_cancels_the_task() -> None:
    a = Recording({"m1": ["hang", 0.0]})
    rt = Runtime([a], timeout=0.1, retry=0.01)
    rt.receive("g", "bob", "i1", "m1", {})
    await until(lambda: a.got == [("g", "m1")])
    assert a.cancelled == ["m1"]
    assert a.attempts["m1"] == 2
    await rt.aclose()


# -- #212: the re-check after a wait (bind_deliverable) ------------------------------------


async def test_a_delivery_parked_in_an_adapter_isnt_handed_over_after_the_end() -> None:
    w = Waiting()
    rt = Runtime([w])
    rt.receive("g", "bob", "i1", "m1", {})
    await until(lambda: w.waiting == 1)
    assert await rt.end_connection("g", "bob") == []
    w.gate.set()
    await until(lambda: rt.state(1) == "dropped" and w.waiting == 0)
    await asyncio.sleep(0.05)
    assert w.got == []
    assert rt.state(1) == "dropped"  # an ACK doesn't overwrite the drop
    assert drops(rt, "m1") == [("drop", "connection_ending")]
    await rt.aclose()


async def test_a_delivery_parked_in_two_adapters_reaches_neither() -> None:
    w1, w2 = Waiting("sdk"), Waiting("sdk2")
    rt = Runtime([w1, w2])
    rt.receive("g", "bob", "i1", "m1", {})
    await until(lambda: w1.waiting == 1 and w2.waiting == 1)
    await rt.end_connection("g", "bob")
    w1.gate.set()
    await until(lambda: w1.waiting == 0)
    w2.gate.set()
    await until(lambda: w2.waiting == 0)
    await asyncio.sleep(0.05)
    assert (w1.got, w2.got) == ([], [])
    assert rt.state(1) == "dropped"
    await rt.aclose()


async def test_the_check_races_the_end_without_a_leak_or_a_lost_message() -> None:
    """Fifty groups with a delivery parked in each. Half the connections
    end (the step runs on the loop, the workers on tokio threads); each
    ended group's gate opens once its end is done, the other groups' gates
    open meanwhile at random. Nothing from an ended sender reaches a handler
    after its end, and everything else does."""
    rng = random.Random(11)  # noqa: S311 - test data, not keys
    w = Waiting()
    groups = [f"g{g}" for g in range(50)]
    w.gates = {g: asyncio.Event() for g in groups}
    rt = Runtime([w])
    sent: list[tuple[str, str, str]] = []
    for g in groups:
        for s in ("bob", "carol"):
            m = f"{g}-{s}"
            sent.append((g, s, m))
            rt.receive(g, s, "i1", m, {})
    await until(lambda: w.waiting == 50)  # one in flight per group: order is strict
    rng.shuffle(groups)
    ended, kept = groups[:25], groups[25:]

    async def end(g: str) -> None:
        await rt.end_connection(g, "bob")
        w.gates[g].set()

    async def release(g: str) -> None:
        await asyncio.sleep(rng.random() * 0.01)
        w.gates[g].set()

    await asyncio.gather(*(end(g) for g in ended), *(release(g) for g in kept))
    await until(lambda: rt.pending() == 0 and w.waiting == 0)
    expected = {m for g, s, m in sent if not (s == "bob" and g in ended)}
    assert set(w.got) == expected
    for g in ended:
        assert rt.state(next(i + 1 for i, x in enumerate(sent) if x[2] == f"{g}-bob")) == "dropped"
    await rt.aclose()


# -- #212: withdraw inside the step ---------------------------------------------------------


@pytest.mark.parametrize(
    ("start_check", "late_ack_withdraw", "leaks"),
    [(False, False, True), (True, False, False), (False, True, False), (True, True, False)],
)
async def test_a_message_the_worker_picked_before_the_end_isnt_kept_after_it(
    start_check: bool, late_ack_withdraw: bool, leaks: bool
) -> None:
    """The worker decides to hand a row over (on a tokio thread); the end
    runs before the Python side starts it. Without a check at the start
    or a withdrawal after a late ACK, the queue keeps a message whose
    connection has ended: in the Python runtime one thread made this gap
    impossible, here it has to be closed explicitly."""
    q = Queue()
    rt = Runtime([q], start_check=start_check, late_ack_withdraw=late_ack_withdraw)
    rt.arm("before_hand_over")
    rt.receive("g", "bob", "i1", "m1", {})
    await rt.reached("before_hand_over")
    await rt.end_connection("g", "bob")
    rt.release("before_hand_over")
    await until(lambda: rt.state(1) == "dropped")
    await asyncio.sleep(0.05)
    kept = q.take()
    assert (kept == ["m1"]) is leaks
    assert rt.state(1) == "dropped"
    if not leaks:
        assert ("drop", "connection_ending") in drops(rt, "m1")
    await rt.aclose()


async def test_the_end_withdraws_what_the_queue_kept_in_the_same_step() -> None:
    q = Queue()
    rt = Runtime([q])
    for i in range(5):
        rt.receive("g", "bob", "i1", f"b{i}", {})
        rt.receive("g", "carol", "i1", f"c{i}", {})
    await until(lambda: len(q.kept) == 10)
    withdrawn = await rt.end_connection("g", "bob")
    assert sorted(withdrawn) == [f"b{i}" for i in range(5)]
    assert sorted(q.take()) == [f"c{i}" for i in range(5)]
    for i in range(5):
        assert ("drop", "connection_ending") in drops(rt, f"b{i}")
    await rt.aclose()


async def test_the_end_on_the_loop_thread_never_splits_an_adapters_synchronous_section() -> None:
    """The step runs as one loop callback, so it lands before or after an
    adapter's synchronous section (read the queue, compute, write it back),
    never inside it: what the queue keeps from an ended sender is always
    withdrawn. (On a tokio thread the step could land inside it, since the
    GIL switches threads every few ms; that variant also takes the store
    lock before the GIL, and deadlocks: see the lock-order tests.)"""

    class Slow(Queue):
        async def deliver(self, d: dict[str, Any]) -> str:
            kept = list(self.kept)
            total = 0
            for i in range(300_000):  # a long synchronous section
                total += i
            self.kept = [*kept, {"group": d["group"], "sender": d["sender"], "msg_id": d["msg_id"]}]
            return "ack"

    for _ in range(20):
        q = Slow()
        rt = Runtime([q])
        rt.receive("g", "carol", "i1", "c0", {})
        await until(lambda q=q: len(q.kept) == 1)
        rt.receive("g", "carol", "i1", "c1", {})
        await rt.end_connection("g", "carol")
        await until(lambda rt=rt: rt.pending() == 0)
        await asyncio.sleep(0.01)
        assert q.kept == []
        await rt.aclose()


# -- lock order ------------------------------------------------------------------------------

DEADLOCK = textwrap.dedent(
    """
    import asyncio, sys
    sys.path.insert(0, {tests!r})
    from adapters import Waiting
    from boundary_spike import Runtime

    async def main():
        w = Waiting()
        rt = Runtime([w], step_on_loop=False, detach_on_lock={detach})
        rt.receive("g", "bob", "i1", "m1", {{}})
        while w.waiting == 0:
            await asyncio.sleep(0.001)
        d = {{"seq": 1}}
        end = asyncio.ensure_future(rt.end_connection("g", "bob"))
        # A long synchronous stretch of checks: holds the GIL and wants the
        # store lock, while the step holds the store lock and wants the GIL.
        for _ in range(2_000_000):
            w.check(d)
        await end
        print("done")

    asyncio.run(main())
    """
)


@pytest.mark.parametrize(("detach", "deadlocks"), [(False, True), (True, False)])
def test_store_lock_before_the_gil_deadlocks_unless_python_callers_release_it(
    detach: bool, deadlocks: bool
) -> None:
    code = DEADLOCK.format(tests=str(Path(__file__).parent), detach=detach)
    try:
        out = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, timeout=20, check=False
        )
        hung = False
    except subprocess.TimeoutExpired:
        hung = True
    assert hung is deadlocks
    if not deadlocks:
        assert out.stdout.strip() == "done"
