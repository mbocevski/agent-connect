"""The Rust runtime's adapter boundary (ADR-011 section 3), under the four
conditions spike A set (harness/CONTRACT.md): one batching dispatcher thread
crosses into Python; no call into Python under the store lock; the end of a
connection and each hand-over's check run on the loop thread; and aclose()
waits for the handlers it cancelled. Each condition has a test here, after
the spike's tests/test_boundary.py."""

from __future__ import annotations

import asyncio
import threading
from typing import Any

import pytest

import agentconnect_core as ac

WAIT = 10.0
# Above WAIT, so that a wait that is too slow on a loaded machine fails with
# what it waited for; at the default limit the two end together.
pytestmark = pytest.mark.timeout(30)


class Recorder:
    """An adapter that acks, recording what it got and on which thread."""

    name = "recorder"

    def __init__(self) -> None:
        self.got: list[str] = []
        self.threads: set[str] = set()
        self.all_in = asyncio.Event()
        self.expect = 0

    async def deliver(self, d: dict[str, Any]) -> str:
        self.threads.add(threading.current_thread().name)
        self.got.append(d["msg_id"])
        if len(self.got) >= self.expect:
            self.all_in.set()
        return "ack"


async def test_every_hand_over_goes_through_the_dispatcher_in_batches() -> None:
    """Condition 1: no tokio worker runs a handler or takes the GIL per
    hand-over. Handlers run on the loop thread, every hand-over went
    through the dispatcher, and it batched them."""
    adapter = Recorder()
    adapter.expect = 200
    rt = ac.Runtime([adapter], retry=0.01, retry_cap=0.05)
    for i in range(200):
        rt.receive(f"g{i % 50}", "ac:v0:peer", f"m{i}", "{}")
    await asyncio.wait_for(adapter.all_in.wait(), WAIT)
    assert adapter.threads == {threading.current_thread().name}
    stats = rt.stats()
    assert stats["handed"] == 200
    assert 1 <= stats["batches"] <= stats["handed"]
    assert await rt.aclose()


async def test_a_group_is_handed_over_in_order_through_retries() -> None:
    order: list[str] = []
    done = asyncio.Event()

    class Flaky:
        name = "flaky"
        tries = 0

        async def deliver(self, d: dict[str, Any]) -> str:
            order.append(d["msg_id"])
            if d["msg_id"] == "m1" and Flaky.tries < 2:
                Flaky.tries += 1
                return "retry"
            if d["msg_id"] == "m3":
                done.set()
            return "ack"

    rt = ac.Runtime([Flaky()], retry=0.01, retry_cap=0.02)
    for i in (1, 2, 3):
        rt.receive("g", "ac:v0:peer", f"m{i}", "{}")
    await asyncio.wait_for(done.wait(), WAIT)
    await asyncio.wait_for(_until(lambda: len(rt.handled()) == 3), WAIT)
    assert order == ["m1", "m1", "m1", "m2", "m3"]
    assert [m for m, _, _ in rt.handled()] == ["m1", "m2", "m3"]
    assert await rt.aclose()


async def test_an_adapters_drop_is_recorded_and_never_handed_over_again() -> None:
    """An adapter's "drop" (refused for good) has no delivery result of its
    own in the runtime: the boundary records the delivery as handled with
    "drop" and acks it to the workers. It is no longer pending, so no
    worker reads it again, and the group's next delivery goes after it."""
    got: list[str] = []
    second = asyncio.Event()

    class Refuser:
        name = "refuser"

        async def deliver(self, d: dict[str, Any]) -> str:
            got.append(d["msg_id"])
            if d["msg_id"] == "m2":
                second.set()
            return "drop" if d["msg_id"] == "m1" else "ack"

    rt = ac.Runtime([Refuser()], retry=0.01, retry_cap=0.02)
    rt.receive("g", "ac:v0:peer", "m1", "{}")
    await asyncio.wait_for(_until(lambda: rt.handled() == [("m1", "refuser", "drop")]), WAIT)
    rt.receive("g", "ac:v0:peer", "m2", "{}")
    await asyncio.wait_for(second.wait(), WAIT)
    await asyncio.wait_for(_until(lambda: len(rt.handled()) == 2), WAIT)
    assert got == ["m1", "m2"]
    assert rt.handled() == [("m1", "refuser", "drop"), ("m2", "refuser", "ack")]
    assert rt.pending() == 0
    assert await rt.aclose()


async def test_a_handler_calling_back_into_the_runtime_doesnt_deadlock() -> None:
    """Condition 2: the GIL before the store lock, everywhere. Handlers
    call back into the runtime (reading and receiving) while hundreds of
    hand-overs are being prepared under the GIL: nothing waits on the
    other forever."""
    rt: Any = None
    followed = asyncio.Event()
    seen: list[str] = []

    class CallsBack:
        name = "calls-back"

        async def deliver(self, d: dict[str, Any]) -> str:
            rt.pending()
            seen.append(d["msg_id"])
            if d["msg_id"].startswith("m") and len(seen) < 400:
                rt.receive(d["group"], "ac:v0:peer", "f" + d["msg_id"], "{}")
            if len(seen) >= 400:
                followed.set()
            return "ack"

    rt = ac.Runtime([CallsBack()], retry=0.01, retry_cap=0.05)
    for i in range(200):
        rt.receive(f"g{i % 20}", "ac:v0:peer", f"m{i}", "{}")
    await asyncio.wait_for(followed.wait(), WAIT)
    assert await rt.aclose()


class Parks:
    """An adapter that keeps what it gets until released, and can give
    back what it keeps for a sender (``withdraw``)."""

    name = "parks"

    def __init__(self) -> None:
        self.kept: list[dict[str, Any]] = []
        self.release = asyncio.Event()
        self.started = asyncio.Event()
        self.handed: list[str] = []

    async def deliver(self, d: dict[str, Any]) -> str:
        self.handed.append(d["msg_id"])
        self.kept.append(d)
        self.started.set()
        await self.release.wait()
        return "ack"

    def withdraw(self, group: str, identity: str) -> list[str]:
        back = [
            str(d["msg_id"]) for d in self.kept if (d["group"], d["sender"]) == (group, identity)
        ]
        self.kept = [d for d in self.kept if d["msg_id"] not in back]
        return back


async def test_the_end_of_a_connection_drops_and_withdraws_in_one_loop_step() -> None:
    """Condition 3: m1 is with the adapter, m2 waits behind it. The end of
    the sender's connection, as one loop callback, drops m2 and takes back
    m1, and m2 is never handed over afterwards, though m1 then acks."""
    adapter = Parks()
    rt = ac.Runtime([adapter], retry=0.01, retry_cap=0.02)
    rt.receive("g", "ac:v0:gone", "m1", "{}")
    rt.receive("g", "ac:v0:gone", "m2", "{}")
    rt.receive("g", "ac:v0:stays", "m3", "{}")
    await asyncio.wait_for(adapter.started.wait(), WAIT)
    gone = await asyncio.wait_for(rt.end_connection("g", "ac:v0:gone"), WAIT)
    assert sorted(gone) == ["m1", "m2"]
    assert adapter.kept == []
    adapter.release.set()
    await asyncio.wait_for(_until(lambda: "m3" in adapter.handed), WAIT)
    assert adapter.handed == ["m1", "m3"], "m2 never reached the adapter"
    assert await rt.aclose()


async def test_a_handler_never_starts_after_the_end_of_its_senders_connection() -> None:
    """Condition 3: the check that a delivery is still pending runs on the
    loop thread in the same step as the handler's start, and the end of a
    connection is one loop step. The worker has picked m1 and the end races
    its hand-over: on the loop, either the handler started first (and the
    end then takes m1 back), or the end ran first and the handler never
    starts. Never the end and then a start."""
    for _ in range(50):
        await _race_the_end()


async def _race_the_end() -> None:
    events: list[str] = []

    class Logs:
        name = "logs"

        async def deliver(self, d: dict[str, Any]) -> str:
            events.append("start")
            return "ack"

        def withdraw(self, group: str, identity: str) -> list[str]:
            events.append("end")
            return []

    rt = ac.Runtime([Logs()], retry=0.01, retry_cap=0.02)
    rt.receive("g", "ac:v0:gone", "m1", "{}")
    gone = await asyncio.wait_for(rt.end_connection("g", "ac:v0:gone"), WAIT)
    await asyncio.wait_for(_until(lambda: rt.pending() == 0), WAIT)
    await asyncio.wait_for(_until(lambda: rt.live_handlers() == 0), WAIT)
    assert events in (["end"], ["start", "end"]), events
    if events == ["end"]:
        assert gone == ["m1"]
        # Never acked: refused by the start check, if the worker had picked it.
        assert rt.handled() in ([], [("m1", "logs", "drop")])
    assert await rt.aclose()


async def test_aclose_waits_for_the_handlers_it_cancelled() -> None:
    """Condition 4: a handler still running when the grace is over is
    cancelled; one that takes its time to stop keeps aclose() waiting past
    the grace, and once it has stopped, aclose() resolves."""
    gate = asyncio.Event()
    started = asyncio.Event()
    cancelled = asyncio.Event()
    stopped: list[bool] = []

    class Slow:
        name = "slow"

        async def deliver(self, d: dict[str, Any]) -> str:
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                await gate.wait()
                stopped.append(True)
                raise
            return "ack"

    rt = ac.Runtime([Slow()], retry=0.01, retry_cap=0.02)
    rt.receive("g", "ac:v0:peer", "m1", "{}")
    await asyncio.wait_for(started.wait(), WAIT)
    closing = asyncio.ensure_future(rt.aclose(grace=0.05))
    await asyncio.wait_for(cancelled.wait(), WAIT)
    assert rt.live_handlers() == 1
    assert not closing.done()
    gate.set()
    assert await asyncio.wait_for(closing, WAIT) is True
    assert stopped == [True]
    assert rt.live_handlers() == 0


async def test_a_handler_ignoring_its_cancellation_is_reported_and_left_running() -> None:
    """After a timeout a handler gets the cancel grace to stop. One that
    ignores its cancellation is left running and the adapter told once, on
    the loop thread; aclose() gives up on it after the grace and says so."""
    release = asyncio.Event()
    told = asyncio.Event()
    ignored: list[tuple[str, str]] = []
    calls: list[str] = []

    class Stubborn:
        name = "stubborn"

        async def deliver(self, d: dict[str, Any]) -> str:
            calls.append(d["msg_id"])
            while not release.is_set():
                try:
                    await release.wait()
                except asyncio.CancelledError:
                    continue
            return "ack"

        def ignored_cancel(self, group: str) -> None:
            ignored.append((group, threading.current_thread().name))
            told.set()

    rt = ac.Runtime([Stubborn()], timeout=0.05, retry=0.01, retry_cap=0.02, cancel_grace=0.05)
    rt.receive("g", "ac:v0:peer", "m1", "{}")
    await asyncio.wait_for(told.wait(), WAIT)
    assert ignored == [("g", threading.current_thread().name)]
    assert await asyncio.wait_for(rt.aclose(grace=0.0), WAIT) is False
    assert rt.live_handlers() >= 1
    release.set()
    await asyncio.wait_for(_until(lambda: rt.live_handlers() == 0), WAIT)
    assert len(ignored) == 1


async def test_a_hand_over_that_cant_be_prepared_isnt_counted_as_running() -> None:
    """An adapter without ``deliver`` can't be handed anything: the
    delivery is retried, nothing counts as running, and aclose() finds the
    runtime idle."""

    class NoDeliver:
        name = "no-deliver"

    rt = ac.Runtime([NoDeliver()], retry=0.01, retry_cap=0.02, cancel_grace=0.05)
    rt.receive("g", "ac:v0:peer", "m1", "{}")
    await asyncio.wait_for(_until(lambda: rt.stats()["batches"] >= 2), WAIT)
    assert rt.stats()["handed"] == 0
    assert rt.live_handlers() == 0
    assert rt.stats()["dispatcher_lost"] is False
    assert await asyncio.wait_for(rt.aclose(grace=0.0), WAIT) is True


async def test_aclose_from_inside_a_handler_schedules_it_and_returns() -> None:
    """ADR-005: a handler that closes the runtime gets False at once; the
    close ends once the handler has returned."""
    answers: list[bool] = []
    returned = asyncio.Event()
    rt: Any = None

    class Closes:
        name = "closes"

        async def deliver(self, d: dict[str, Any]) -> str:
            answers.append(await rt.aclose(grace=WAIT))
            returned.set()
            return "ack"

    rt = ac.Runtime([Closes()], retry=0.01, retry_cap=0.02)
    rt.receive("g", "ac:v0:peer", "m1", "{}")
    await asyncio.wait_for(returned.wait(), WAIT)
    assert answers == [False]
    await asyncio.wait_for(_until(lambda: rt.live_handlers() == 0), WAIT)


async def _until(predicate: Any) -> None:
    """Yield to the loop until ``predicate`` holds (the caller bounds it)."""
    while not predicate():  # noqa: ASYNC110 - the state is in Rust, no event to wait on
        await asyncio.sleep(0)
