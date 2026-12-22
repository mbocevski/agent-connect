"""The Python half of the adapter boundary (ADR-011 section 3, spike A): how
the Rust runtime starts, watches and cancels a handler on the host's asyncio
loop. The Rust binding loads it when a ``Runtime`` is made
(``agentconnect_core._bridge``).

Rust never awaits a Python coroutine through ``pyo3_async_runtimes::into_future``:
dropping that future only drops a oneshot receiver, and the Python task keeps
running (pyo3-async-runtimes 0.30). A :class:`Call` keeps the task, so Rust can
cancel it. Everything here runs on the loop thread, scheduled by the binding's
one dispatcher thread (spike A, rules 1 and 3)."""

from __future__ import annotations

import asyncio
import contextvars
from collections.abc import Callable, Coroutine
from typing import Any

#: Set in every handler's context (and inherited by tasks it starts): what
#: ``Runtime.in_handler()`` reads.
IN_HANDLER: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "agentconnect_in_handler", default=None
)


class Call:
    """One hand-over: started on the loop thread by ``start`` (scheduled with
    ``call_soon_threadsafe``), reported once through ``done(kind, value)``,
    cancelled by ``cancel`` (also scheduled on the loop thread)."""

    __slots__ = ("cancelled", "check", "done", "eager", "factory", "label", "reported", "task")

    def __init__(
        self,
        factory: Callable[[], Coroutine[Any, Any, Any]],
        done: Callable[[str, Any], None],
        check: Callable[[], bool] | None,
        label: str,
        eager: bool,
    ) -> None:
        self.factory, self.done, self.check, self.label = factory, done, check, label
        self.eager = eager
        self.task: asyncio.Task[Any] | None = None
        self.cancelled = False
        self.reported = False

    def _report(self, kind: str, value: Any) -> None:
        if not self.reported:
            self.reported = True
            self.done(kind, value)

    def start(self) -> None:
        if self.cancelled:
            self._report("cancelled", None)
            return
        # The start-time check runs on the loop thread, as one step with the
        # eager start below: nothing else on the loop runs between them. A
        # check that can't answer (its runtime stopping, its store busy)
        # reports `raised`, so the hand-over is retried, and the batch's
        # other starts go on.
        if self.check is not None:
            try:
                due = self.check()
            except Exception as e:
                self._report("raised", repr(e))
                return
            if not due:
                self._report("dropped", None)
                return
        ctx = contextvars.copy_context()
        ctx.run(IN_HANDLER.set, self.label)
        try:
            coro = self.factory()
        except BaseException as e:
            self._report("raised", repr(e))
            return
        loop = asyncio.get_running_loop()
        if self.eager:
            # Runs synchronously until the handler's first await (3.12+).
            self.task = asyncio.Task(coro, loop=loop, context=ctx, eager_start=True)
        else:
            self.task = loop.create_task(coro, context=ctx)
        self.task.add_done_callback(self._finished)

    def _finished(self, task: asyncio.Task[Any]) -> None:
        if task.cancelled():
            self._report("cancelled", None)
            return
        e = task.exception()
        if e is not None:
            self._report("raised", repr(e))
        else:
            self._report("ok", task.result())

    def cancel(self) -> None:
        self.cancelled = True
        if self.task is not None and not self.task.done():
            self.task.cancel()


async def start_adapters(adapters: list[tuple[Any, Any]], ready: Callable[[], None]) -> None:
    """Each adapter's own start (``on_outbound``) with its send, one after
    the other, as the Python runtime awaits them; one that fails ends it
    with its error. ``ready`` is called once all have returned: until then
    no adapter is given a delivery or an event."""
    for adapter, send in adapters:
        await adapter._outbound(send)
    ready()


def start_all(starts: list[Callable[[], None]]) -> None:
    """A dispatcher batch: start each hand-over, in order, in one callback."""
    for start in starts:
        start()


def cancel_all(calls: list[Call]) -> None:
    """A dispatcher batch of cancellations: handlers the runtime stopped
    waiting for (a timeout, or close)."""
    for call in calls:
        call.cancel()


def resolve_all(done: list[tuple[asyncio.Future[Any], Any]]) -> None:
    """A dispatcher batch of results for calls handlers made into Rust."""
    for fut, value in done:
        if not fut.done():
            fut.set_result(value)


def in_handler() -> bool:
    return IN_HANDLER.get() is not None


def run_on_loop(
    loop: asyncio.AbstractEventLoop, fn: Callable[[], Any], done: Callable[[str, Any], None]
) -> None:
    """Run ``fn`` as one loop callback (a step the adapters' code can't
    interleave with) and report its result."""

    def step() -> None:
        try:
            done("ok", fn())
        except BaseException as e:
            done("raised", repr(e))

    loop.call_soon_threadsafe(step)
