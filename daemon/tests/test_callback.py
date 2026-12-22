"""The in-process callback adapter (the embedded SDK's delivery path)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import random
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, cast, override

import pytest

from agentconnect import callback
from agentconnect.adapter import Delivery, DeliveryResult, Event, GroupView, Sender
from agentconnect.callback import GRACE_SECS, CallbackAdapter, StoreEvents
from agentconnect.clock import FakeClock
from agentconnect.store import Store
from agentconnect_sdk.dedupe import Deduper

GROUP = GroupView("g1", "Ops", "Deploys", 3, "free")
SENDER = Sender("ac:v0:peer", "i1", "peer-bot", False)
BODY_TEXT = "the launch codes"


def delivery(msg_id: str = "m1") -> Delivery:
    return Delivery(
        "g1",
        msg_id,
        "a2a.message",
        {"parts": [{"text": BODY_TEXT}]},
        SENDER,
        ["*"],
        True,
        "Deploys",
        {"self": "unverified", "verified_members": 0, "members": 2},
        "agent",
        1,
        {"kind": "a2a.message"},
    )


async def until(predicate: Callable[[], bool]) -> None:
    async def loop() -> None:
        while not predicate():  # noqa: ASYNC110 - nothing announces it
            await asyncio.sleep(0.001)

    await asyncio.wait_for(loop(), 5)


@pytest.fixture
def store(tmp_path: Path, rng: random.Random) -> Iterator[Store]:
    s = Store(tmp_path / "d.sqlite3", rng.randbytes(32))
    yield s
    s.close()


class Recorder:
    def __init__(self) -> None:
        self.messages: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []
        self.fail_events = 0
        self.fail_messages = 0
        self.fail_ids: set[str] = set()

    async def message(self, payload: dict[str, Any]) -> None:
        if self.fail_messages:
            self.fail_messages -= 1
            raise RuntimeError(BODY_TEXT)
        self.messages.append(payload)

    async def event(self, payload: dict[str, Any]) -> None:
        if payload["event_id"] in self.fail_ids:
            self.fail_ids.discard(payload["event_id"])
            raise RuntimeError(BODY_TEXT)
        if self.fail_events:
            self.fail_events -= 1
            raise RuntimeError(BODY_TEXT)
        self.events.append(payload)


def queued(store: Store) -> list[tuple[int, dict[str, Any]]]:
    """Every queued event of the adapter, group by group."""
    groups = store.adapter_event_groups("sdk")
    return [row for g in groups for row in store.adapter_events("sdk", group_id=g)]


def adapter(rec: Recorder, clock: FakeClock, rng: random.Random) -> CallbackAdapter:
    return CallbackAdapter(rec.message, rec.event, clock, rng=rng)


async def test_messages_wait_until_open_and_arrive_as_webhook_payloads(
    fake_clock: FakeClock, rng: random.Random
) -> None:
    rec = Recorder()
    a = adapter(rec, fake_clock, rng)
    assert a.name == "sdk"
    assert not a.capabilities().originates
    pending = asyncio.ensure_future(a.deliver(GROUP, SENDER, ["*"], delivery()))
    for _ in range(10):  # loop turns, not a poll: then it still waits
        await asyncio.sleep(0)
    assert not pending.done()
    assert not a.is_open
    a.open()
    assert await pending is DeliveryResult.ACK
    (payload,) = rec.messages
    assert payload["event"] == "message"
    assert payload["msg_id"] == "m1"
    assert payload["untrusted"] is True
    assert payload["notice"].startswith("Message from remote agent")
    a.pause()
    assert not a.is_open


async def test_a_failing_message_callback_is_retry_and_logs_no_body(
    fake_clock: FakeClock, rng: random.Random, capfd: pytest.CaptureFixture[str]
) -> None:
    rec = Recorder()
    rec.fail_messages = 1
    a = adapter(rec, fake_clock, rng)
    a.open()
    assert await a.deliver(GROUP, SENDER, ["*"], delivery()) is DeliveryResult.RETRY
    assert await a.deliver(GROUP, SENDER, ["*"], delivery()) is DeliveryResult.ACK
    logs = capfd.readouterr().err
    assert "callback_failed" in logs
    assert "RuntimeError" in logs
    assert BODY_TEXT not in logs


async def test_events_need_a_queue() -> None:
    a = CallbackAdapter(Recorder().message, Recorder().event, FakeClock())
    with pytest.raises(RuntimeError, match="no event queue"):
        await a.on_event(GROUP, Event("member_joined", "g1", {}, "e1"))


async def test_events_are_queued_durably_and_retried_in_order(
    fake_clock: FakeClock, rng: random.Random, store: Store
) -> None:
    rec = Recorder()
    a = adapter(rec, fake_clock, rng)
    a.bind_events(StoreEvents(store, "sdk"))
    await a.on_outbound(lambda *_a, **_k: asyncio.sleep(0, "x"))
    await a.on_outbound(lambda *_a, **_k: asyncio.sleep(0, "x"))  # one worker only
    await a.on_event(GROUP, Event("member_joined", "g1", {"n": 1}, "e1"))
    await a.on_event(GROUP, Event("member_joined", "g1", {"n": 1}, "e1"))  # a repeat
    await a.on_event(None, Event("epoch_changed", None, {"n": 2}, "e2"))
    for _ in range(10):  # loop turns, not a poll: then nothing was handed over
        await asyncio.sleep(0)
    assert rec.events == []  # not open yet: they wait in the store
    assert [p["event_id"] for _, p in queued(store)] == ["e1", "e2"]
    rec.fail_ids = {"e1"}
    a.open()
    # g1's event backs off after its failure; the other group's isn't held up.
    await until(lambda: fake_clock.sleepers == 1 and len(rec.events) == 1)
    assert [e["event_id"] for e in rec.events] == ["e2"]
    assert rec.events[0]["group"] is None
    fake_clock.advance(10)
    await until(lambda: len(rec.events) == 2)
    assert [e["event_id"] for e in rec.events] == ["e2", "e1"]
    await until(lambda: queued(store) == [])
    # Paused, a new event waits; reopened, it goes.
    a.pause()
    await a.on_event(GROUP, Event("member_left", "g1", {}, "e3"))
    for _ in range(10):  # loop turns, not a poll: the event workers run
        await asyncio.sleep(0)
    assert len(rec.events) == 2
    a.open()
    await until(lambda: len(rec.events) == 3)
    await a.close()
    await a.close()  # idempotent


class FlakyQueue:
    """An event queue in memory whose ``call`` fails once, as either
    runtime's does while its database can't answer."""

    def __init__(self, call: str = "") -> None:
        self.rows: dict[int, tuple[str, dict[str, Any]]] = {}
        self.failing = call

    def _answer(self, call: str) -> None:
        if call == self.failing:
            self.failing = ""
            raise OSError(BODY_TEXT)

    def add(self, event_id: str, payload: dict[str, Any]) -> bool:
        self.rows[len(self.rows) + 1] = (event_id, payload)
        return True

    def events(
        self, group_id: str | None = None, limit: int = 100
    ) -> list[tuple[int, dict[str, Any]]]:
        self._answer("events")
        rows = [(seq, p) for seq, (_, p) in self.rows.items() if p["group"]["id"] == group_id]
        return rows[:limit]

    def groups(self) -> list[str | None]:
        self._answer("groups")
        return list(dict.fromkeys(p["group"]["id"] for _, p in self.rows.values()))

    def done(self, seq: int) -> None:
        self._answer("done")
        del self.rows[seq]


@pytest.mark.parametrize(("call", "before"), [("groups", []), ("events", []), ("done", ["e1"])])
async def test_events_go_on_after_the_queue_fails_and_none_is_handed_over_twice(
    fake_clock: FakeClock,
    rng: random.Random,
    capfd: pytest.CaptureFixture[str],
    call: str,
    before: list[str],
) -> None:
    rec, queue = Recorder(), FlakyQueue(call)
    a = adapter(rec, fake_clock, rng)
    a.bind_events(queue)
    await a.on_outbound(lambda *_a, **_k: asyncio.sleep(0, "x"))
    await a.on_event(GROUP, Event("member_joined", "g1", {"n": 1}, "e1"))
    await a.on_event(GROUP, Event("member_joined", "g1", {"n": 2}, "e2"))
    a.open()
    await until(lambda: fake_clock.sleepers == 1)  # it waits before it asks again
    assert [e["event_id"] for e in rec.events] == before
    assert len(queue.rows) == 2
    fake_clock.advance(10)
    await until(lambda: not queue.rows)
    assert [e["event_id"] for e in rec.events] == ["e1", "e2"]
    await a.close()
    logs = capfd.readouterr().err
    assert "event_queue_failed" in logs
    assert BODY_TEXT not in logs


async def test_an_event_worker_that_dies_is_logged_and_replaced(
    fake_clock: FakeClock, rng: random.Random, capfd: pytest.CaptureFixture[str]
) -> None:
    # A row no worker expects, once (a bug): the group's worker ends, is
    # logged, and the next one hands the event over.
    class Odd(FlakyQueue):
        odd = True

        @override
        def events(
            self, group_id: str | None = None, limit: int = 100
        ) -> list[tuple[int, dict[str, Any]]]:
            if self.odd:
                self.odd = False
                return cast("Any", [()])
            return super().events(group_id, limit)

    rec = Recorder()
    a = adapter(rec, fake_clock, rng)
    a.bind_events(Odd())
    await a.on_outbound(lambda *_a, **_k: asyncio.sleep(0, "x"))
    await a.on_event(GROUP, Event("member_joined", "g1", {"n": 1}, "e1"))
    a.open()
    await until(lambda: len(rec.events) == 1)
    await a.close()
    logs = capfd.readouterr().err
    assert "event_worker_died" in logs
    assert "ValueError" in logs


def test_outside_an_event_loop_nothing_is_a_handler(
    fake_clock: FakeClock, rng: random.Random
) -> None:
    # The embedded host may ask from a thread with no running loop.
    assert not adapter(Recorder(), fake_clock, rng).in_handler()


def test_the_event_queue_is_bounded(store: Store) -> None:
    for n in range(5):
        assert store.adapter_event_add("sdk", f"e{n}", {"n": n}, keep=3)
    assert not store.adapter_event_add("sdk", "e4", {"n": 4}, keep=3)
    assert [p["n"] for _, p in store.adapter_events("sdk")] == [2, 3, 4]
    assert store.adapter_events("other") == []


def test_handled_ids_are_bounded(store: Store) -> None:
    for n in range(5):
        store.handled_add(f"k{n}", keep=3)
    store.handled_add("k4", keep=3)  # a repeat changes nothing
    assert [store.handled_has(f"k{n}") for n in range(5)] == [False, False, True, True, True]


async def test_a_handler_past_the_timeout_is_cancelled_and_retried(
    fake_clock: FakeClock, rng: random.Random
) -> None:
    cancelled: list[str] = []

    async def stuck(_payload: dict[str, Any]) -> None:
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append("message")
            raise

    a = CallbackAdapter(stuck, stuck, fake_clock, timeout=30, rng=rng)
    a.open()
    pending = asyncio.ensure_future(a.deliver(GROUP, SENDER, ["*"], delivery()))
    await until(a.busy)
    for _ in range(10):  # the timer starts in its own task
        await asyncio.sleep(0)
    assert fake_clock.sleepers == 0  # a deadline, not a retry pause
    fake_clock.advance(29)
    for _ in range(10):  # loop turns, not a poll: then it still waits
        await asyncio.sleep(0)
    assert not pending.done()
    fake_clock.advance(2)
    assert await pending is DeliveryResult.RETRY
    assert cancelled == ["message"]


async def test_two_handlers_that_ignore_cancellation_block_their_group_and_no_delivery_hangs(
    fake_clock: FakeClock, rng: random.Random, capfd: pytest.CaptureFixture[str]
) -> None:
    """A handler that ignores its cancellation is left running and the host
    told, so the redelivery isn't refused as in progress. A second one is
    too: its delivery ends all the same. While both run, the group's
    messages are refused at once and no handler starts; other groups go on.
    The block is logged when it begins and when it ends, not per refusal."""
    release = {"m1": asyncio.Event(), "m2": asyncio.Event()}
    started: list[str] = []
    abandoned: list[str] = []

    async def stubborn(payload: dict[str, Any]) -> None:
        started.append(payload["msg_id"])
        until_released = release.get(payload["msg_id"])
        while until_released is not None and not until_released.is_set():
            with contextlib.suppress(asyncio.CancelledError):
                await until_released.wait()

    a = CallbackAdapter(
        stubborn,
        stubborn,
        fake_clock,
        timeout=30,
        rng=rng,
        on_abandon=lambda p: abandoned.append(p["msg_id"]),
    )
    a.open()

    async def past_timeout_and_grace() -> None:
        for step in (31, GRACE_SECS + 1):
            for _ in range(10):  # the timer starts in its own task
                await asyncio.sleep(0)
            fake_clock.advance(step)

    try:
        for held in (["m1"], ["m1", "m2"]):
            pending = asyncio.ensure_future(a.deliver(GROUP, SENDER, ["*"], delivery(held[-1])))
            await until(lambda held=held: started == held)
            await past_timeout_and_grace()
            assert await asyncio.wait_for(pending, 5) is DeliveryResult.RETRY
            assert abandoned == held

        for _ in range(3):
            refused = a.deliver(GROUP, SENDER, ["*"], delivery("m3"))
            assert await asyncio.wait_for(refused, 5) is DeliveryResult.RETRY
        assert started == ["m1", "m2"]
        other = GroupView("g2", "Other", "", 2, "free")
        assert await a.deliver(other, SENDER, ["*"], delivery("m4")) is DeliveryResult.ACK

        release["m1"].set()
        await until(lambda: len(a._held("g1")) == 1)
        assert await a.deliver(GROUP, SENDER, ["*"], delivery("m3")) is DeliveryResult.ACK
        release["m2"].set()
        await until(lambda: not a.busy())
    finally:  # a handler still held would hold the test's loop
        for event in release.values():
            event.set()

    lines = [json.loads(x) for x in capfd.readouterr().err.splitlines() if x.startswith("{")]
    assert [x["event"] for x in lines] == [
        "handler_ignored_cancel",
        "callback_failed",
        "handler_ignored_cancel",
        "group_blocked_by_handlers",
        "callback_failed",
        "group_unblocked",
    ]
    assert BODY_TEXT not in json.dumps(lines)


async def test_never_more_than_two_handlers_of_a_group_run_over_many_retries(
    fake_clock: FakeClock, rng: random.Random
) -> None:
    """Every handler ignores its cancellation, and now and then one stops:
    the next retry starts one in its place, and no other retry starts any."""
    running: list[asyncio.Event] = []
    started = most = 0

    async def stubborn(_payload: dict[str, Any]) -> None:
        nonlocal started, most
        stop = asyncio.Event()
        running.append(stop)
        started += 1
        most = max(most, len(running))
        while not stop.is_set():
            with contextlib.suppress(asyncio.CancelledError):
                await stop.wait()
        running.remove(stop)

    a = CallbackAdapter(stubborn, stubborn, fake_clock, timeout=30, rng=rng)
    a.open()

    async def retry() -> None:
        pending = asyncio.ensure_future(a.deliver(GROUP, SENDER, ["*"], delivery()))
        for _ in range(3):  # the timeout, then the grace
            for _ in range(10):  # loop turns, not a poll: the timers start
                await asyncio.sleep(0)
            fake_clock.advance(31)
        assert await asyncio.wait_for(asyncio.shield(pending), 5) is DeliveryResult.RETRY

    try:
        for stopped in range(5):
            for _ in range(20):
                await retry()
            assert (started, len(running)) == (2 + stopped, 2)
            running[0].set()
            await until(lambda: len(running) == 1)
        assert most == 2
    finally:  # a handler still held would hold the test's loop
        for stop in running:
            stop.set()
    await until(lambda: not a.busy())


async def test_while_a_handler_is_stuck_a_message_and_an_event_take_turns(
    fake_clock: FakeClock, rng: random.Random
) -> None:
    """A group's messages and its events have a worker each. Both could be
    running, get stuck and join the one stuck before them: three. So while
    one is stuck, only one more runs at a time, whichever comes first."""
    release = asyncio.Event()
    started: list[str] = []

    async def stubborn(payload: dict[str, Any]) -> None:
        started.append(payload.get("event_id") or payload["msg_id"])
        while not release.is_set():
            with contextlib.suppress(asyncio.CancelledError):
                await release.wait()

    a = CallbackAdapter(stubborn, stubborn, fake_clock, timeout=30, rng=rng)
    a.bind_events(FlakyQueue())
    a.open()

    async def past_timeout_and_grace() -> None:
        for _ in range(3):
            for _ in range(20):  # loop turns, not a poll: the timers start
                await asyncio.sleep(0)
            fake_clock.advance(31)

    try:
        first = asyncio.ensure_future(a.deliver(GROUP, SENDER, ["*"], delivery("m1")))
        await past_timeout_and_grace()
        assert await asyncio.wait_for(asyncio.shield(first), 5) is DeliveryResult.RETRY
        second = asyncio.ensure_future(a.deliver(GROUP, SENDER, ["*"], delivery("m2")))
        await until(lambda: started == ["m1", "m2"])
        await a.on_outbound(lambda *_a, **_k: asyncio.sleep(0, "x"))
        await a.on_event(GROUP, Event("member_joined", "g1", {}, "e1"))
        for _ in range(20):  # loop turns, not a poll: the event is tried
            await asyncio.sleep(0)
        assert started == ["m1", "m2"]  # m2 runs, and may get stuck as well
        await past_timeout_and_grace()
        assert await asyncio.wait_for(asyncio.shield(second), 5) is DeliveryResult.RETRY
        for _ in range(5):
            await past_timeout_and_grace()
        assert started == ["m1", "m2"]
        release.set()
        for _ in range(30):
            fake_clock.advance(301)
            for _ in range(20):  # loop turns, not a poll: a try and its backoff
                await asyncio.sleep(0)
        assert started == ["m1", "m2", "e1"]
    finally:
        release.set()  # a handler still held would hold the test's loop
        await a.close()


class OneStuck:
    """An adapter for one group whose first message handler is stuck until
    :attr:`stop`. Every later handler runs until :meth:`finish`;
    :attr:`handled` has the ids they were given, as they start."""

    def __init__(self, clock: FakeClock, rng: random.Random) -> None:
        self.stop = asyncio.Event()
        self.handled: list[str] = []
        self.running: list[asyncio.Event] = []
        self.clock = clock
        self.adapter = CallbackAdapter(self._handle, self._handle, clock, timeout=30, rng=rng)
        self.adapter.bind_events(FlakyQueue())
        self.adapter.open()

    async def _handle(self, payload: dict[str, Any]) -> None:
        key = payload.get("event_id") or payload["msg_id"]
        while key == "stuck" and not self.stop.is_set():
            with contextlib.suppress(asyncio.CancelledError):
                await self.stop.wait()
        if key != "stuck":
            done = asyncio.Event()
            self.handled.append(key)
            self.running.append(done)
            await done.wait()

    async def stick(self) -> None:
        """Leave the first handler running."""
        pending = asyncio.ensure_future(self.deliver("stuck"))
        for _ in range(3):  # the timeout, then the grace
            await self.turns()
            self.clock.advance(31)
        assert await asyncio.wait_for(pending, 5) is DeliveryResult.RETRY
        await self.adapter.on_outbound(lambda *_a, **_k: asyncio.sleep(0, "x"))

    async def turns(self) -> None:
        for _ in range(20):  # loop turns, not a poll
            await asyncio.sleep(0)

    async def deliver(self, msg_id: str) -> DeliveryResult:
        return await self.adapter.deliver(GROUP, SENDER, ["*"], delivery(msg_id))

    async def event(self, event_id: str) -> None:
        await self.adapter.on_event(GROUP, Event("member_joined", "g1", {}, event_id))

    async def finish(self) -> None:
        """End the handler that runs beside the stuck one: only one does."""
        await self.turns()
        assert len(self.running) == 1
        self.running.pop().set()

    async def close(self) -> None:
        self.stop.set()  # a handler still held would hold the test's loop
        for done in self.running:
            done.set()
        await self.adapter.close()


async def test_messages_and_events_take_fair_turns_beside_a_stuck_handler(
    fake_clock: FakeClock, rng: random.Random
) -> None:
    """Neither a steady flow of messages nor one of events keeps the other
    waiting: whichever finds the place taken gets it next. No clock moves,
    so nothing here waits for a retry."""
    one = OneStuck(fake_clock, rng)
    try:
        await one.stick()

        async def steady() -> None:
            for n in range(1, 7):  # each comes the moment the last is done
                assert await one.deliver(f"m{n}") is DeliveryResult.ACK

        messages = asyncio.ensure_future(steady())
        await one.turns()
        for n in range(1, 4):
            await one.event(f"e{n}")
        for _ in range(9):
            await one.finish()
        await asyncio.wait_for(messages, 5)
        assert one.handled == ["m1", "e1", "m2", "e2", "m3", "e3", "m4", "m5", "m6"]
    finally:
        await one.close()


async def test_a_message_dropped_while_it_waits_for_its_turn_is_never_handled(
    fake_clock: FakeClock, rng: random.Random
) -> None:
    """Whether it is still due is asked after the wait, and a pause holds
    what was waiting."""
    one = OneStuck(fake_clock, rng)
    due = True
    one.adapter.bind_deliverable(lambda _inner: due)
    try:
        await one.stick()
        await one.event("e1")
        await one.turns()
        waiting = asyncio.ensure_future(one.deliver("m1"))
        await one.turns()
        one.adapter.pause()
        await one.finish()
        await one.turns()
        assert (one.handled, waiting.done()) == (["e1"], False)
        due = False
        one.adapter.open()
        assert await asyncio.wait_for(waiting, 5) is DeliveryResult.ACK
        assert one.handled == ["e1"]
    finally:
        await one.close()


async def test_a_handler_whose_delivery_is_cancelled_twice_is_kept_all_the_same(
    fake_clock: FakeClock, rng: random.Random
) -> None:
    """The second cancellation comes while the handler still has its moment to
    stop. It counts as stuck then too: with the one stuck before it the group
    is blocked, and the next delivery ends instead of waiting for either."""
    one = OneStuck(fake_clock, rng)
    try:
        await one.stick()
        pending = asyncio.ensure_future(one.deliver("stuck"))
        await one.turns()
        for _ in range(2):
            pending.cancel()
            await one.turns()
        with pytest.raises(asyncio.CancelledError):
            await pending
        after = one.deliver("m1")
        assert await asyncio.wait_for(after, 5) is DeliveryResult.RETRY
        assert one.handled == []
    finally:
        await one.close()


async def test_a_message_and_an_event_run_side_by_side_while_no_handler_is_stuck(
    fake_clock: FakeClock, rng: random.Random
) -> None:
    one = OneStuck(fake_clock, rng)
    try:
        await one.adapter.on_outbound(lambda *_a, **_k: asyncio.sleep(0, "x"))
        message = asyncio.ensure_future(one.deliver("m1"))
        await one.turns()
        await one.event("e1")
        await one.turns()
        assert (one.handled, len(one.running)) == (["m1", "e1"], 2)
    finally:
        await one.close()
    assert await asyncio.wait_for(message, 5) is DeliveryResult.ACK


async def test_an_event_waits_out_a_blocked_group_without_a_log_line_per_try(
    fake_clock: FakeClock, rng: random.Random, capfd: pytest.CaptureFixture[str]
) -> None:
    """The group's queued events stay queued, in order, while two handlers
    are left running, and are handed over after one has stopped."""
    release = asyncio.Event()
    events: list[str] = []

    async def stubborn(_payload: dict[str, Any]) -> None:
        while not release.is_set():
            with contextlib.suppress(asyncio.CancelledError):
                await release.wait()

    async def on_event(payload: dict[str, Any]) -> None:
        events.append(payload["event_id"])

    a = CallbackAdapter(stubborn, on_event, fake_clock, timeout=30, rng=rng)
    a.bind_events(FlakyQueue())
    a.open()
    handed: list[asyncio.Future[DeliveryResult]] = []
    for n in (1, 2):
        pending = asyncio.ensure_future(a.deliver(GROUP, SENDER, ["*"], delivery(f"m{n}")))
        for _ in range(3):  # the timeout, then the grace
            for _ in range(10):  # loop turns, not a poll: the timers start
                await asyncio.sleep(0)
            fake_clock.advance(31)
        handed.append(pending)
    await a.on_outbound(lambda *_a, **_k: asyncio.sleep(0, "x"))
    try:
        for pending in handed:
            assert await asyncio.wait_for(asyncio.shield(pending), 5) is DeliveryResult.RETRY
        for n in (1, 2):
            await a.on_event(GROUP, Event("member_joined", "g1", {"n": n}, f"e{n}"))
        for _ in range(5):
            for _ in range(20):  # loop turns, not a poll: a try and its backoff
                await asyncio.sleep(0)
            fake_clock.advance(301)
        assert events == []
        release.set()
        for _ in range(20):
            for _ in range(20):  # loop turns, not a poll: a try and its backoff
                await asyncio.sleep(0)
            fake_clock.advance(301)
        assert events == ["e1", "e2"]
    finally:
        release.set()  # a handler still held would hold the test's loop
        await a.close()
    err = capfd.readouterr().err
    assert err.count("group_blocked_by_handlers") == 1
    assert '"kind": "event"' not in err


async def test_handler_tasks_are_known_while_they_run(
    fake_clock: FakeClock, rng: random.Random
) -> None:
    inside: list[bool] = []

    async def check(_payload: dict[str, Any]) -> None:
        inside.append(a.in_handler())

    a = CallbackAdapter(check, check, fake_clock, rng=rng)
    a.open()
    assert not a.in_handler()
    assert await a.deliver(GROUP, SENDER, ["*"], delivery()) is DeliveryResult.ACK
    assert inside == [True]
    assert await a.drain(1.0)  # nothing in flight


class Stubborn:
    """A handler that ignores every cancellation until ``release`` is set."""

    def __init__(self) -> None:
        self.release = asyncio.Event()
        self.started = 0
        self.running = 0

    async def __call__(self, _payload: dict[str, Any]) -> None:
        self.started += 1
        self.running += 1
        try:
            while not self.release.is_set():
                with contextlib.suppress(asyncio.CancelledError):
                    await self.release.wait()
        finally:
            self.running -= 1


async def cancel_mid_call(a: CallbackAdapter, msg_id: str, started: Callable[[], bool]) -> None:
    """A delivery worker cancelled while its handler runs (the delivery loop
    restarting its workers)."""
    pending = asyncio.ensure_future(a.deliver(GROUP, SENDER, ["*"], delivery(msg_id)))
    await until(started)
    pending.cancel()
    with pytest.raises(asyncio.CancelledError):
        await pending


async def test_a_handler_a_cancelled_worker_leaves_running_is_kept_and_logged(
    fake_clock: FakeClock,
    rng: random.Random,
    capfd: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each one kept and logged once, the host not told (its redelivery
    stays refused while it runs); at most two kept per group, and no handler
    starts while two run."""
    monkeypatch.setattr(callback, "STOP_GRACE_SECS", 0.01)
    handler = Stubborn()
    abandoned: list[str] = []
    a = CallbackAdapter(
        handler,
        handler,
        fake_clock,
        timeout=3600,
        rng=rng,
        on_abandon=lambda p: abandoned.append(p["msg_id"]),
    )
    a.open()
    try:
        for n in (1, 2):
            await cancel_mid_call(a, "m1", lambda n=n: handler.started == n)
        assert (handler.started, handler.running) == (2, 2)
        third = a.deliver(GROUP, SENDER, ["*"], delivery("m1"))
        assert await asyncio.wait_for(third, 5) is DeliveryResult.RETRY
        assert handler.started == 2
        assert abandoned == []
        assert capfd.readouterr().err.count("handler_ignored_cancel") == 2
    finally:  # a handler still held would hold the test's loop
        handler.release.set()
    await until(lambda: not a.busy())


async def test_with_the_sdks_dedupe_a_kept_handler_holds_its_message_busy(
    fake_clock: FakeClock,
    rng: random.Random,
    capfd: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The SDK answers a redelivery busy while the first handler runs: no
    second one starts, the kept one is logged once, and the group goes on
    once it stops."""
    monkeypatch.setattr(callback, "STOP_GRACE_SECS", 0.01)
    handler = Stubborn()
    dedupe = Deduper()

    async def dispatch(payload: dict[str, Any]) -> None:
        key = payload["msg_id"]
        if not dedupe.claim(key):
            if dedupe.in_flight(key):
                msg = "busy"
                raise RuntimeError(msg)
            return
        try:
            await handler(payload)
        except BaseException:
            dedupe.release(key)
            raise
        dedupe.done(key)

    a = CallbackAdapter(dispatch, dispatch, fake_clock, timeout=3600, rng=rng)
    a.open()
    await cancel_mid_call(a, "m1", lambda: handler.started == 1)
    # The redelivery is refused as in progress: retried, nothing started.
    again = await a.deliver(GROUP, SENDER, ["*"], delivery("m1"))
    assert again is DeliveryResult.RETRY
    assert (handler.started, handler.running) == (1, 1)
    assert capfd.readouterr().err.count("handler_ignored_cancel") == 1
    handler.release.set()
    await until(lambda: not a.busy())
    # Once it stopped, the message was done: the next one goes through.
    assert await a.deliver(GROUP, SENDER, ["*"], delivery("m2")) is DeliveryResult.ACK


async def test_stopping_a_handler_that_already_ended_keeps_nothing(
    fake_clock: FakeClock, rng: random.Random
) -> None:
    handler = Stubborn()
    a = CallbackAdapter(handler, handler, fake_clock, timeout=30, rng=rng)

    async def nothing() -> None:
        return None

    ended = asyncio.ensure_future(nothing())
    await ended
    await a._stop("g", ended)
    assert a._abandoned == {}
