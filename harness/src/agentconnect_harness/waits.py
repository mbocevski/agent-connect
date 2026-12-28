"""What the harness's waits share so that a machine which stands still for a
while makes a test slow, not red (TESTING.md).

* :func:`limited` and :func:`limit_running` are ``asyncio.wait_for`` and
  ``asyncio.timeout`` with a limit on the time in which this process ran. The
  limits guard against a wait that never ends; a process that stood still
  made no progress, so that time says nothing.
* :func:`read_again` repeats a blocking read that a stall cut off.
* :class:`SignIn` runs a node's retry to sign in. The relay ends a sign-in
  that takes more than 5 s of real time, and the node's next try waits on a
  clock that only a test moves.
"""

from __future__ import annotations

import asyncio
import contextlib
import threading
import time
from collections.abc import AsyncGenerator, Awaitable, Callable
from typing import Protocol

# How often the time is looked at, and the most that one look counts: a longer
# gap is time in which this process didn't run.
TICK = 0.25
COUNTED = 2 * TICK
# Real time for a sign-in to go through by itself before its retry is run.
QUIET = 0.25
# How far one wait moves a node's clock to a retry: the first retries'
# backoffs (0.5 to 1, 1 to 2, 2 to 4 s), and no longer timer.
RETRY_HORIZON = 5.0


class RunningTime:
    """The time in which this process ran. Someone has to :meth:`look` every
    :data:`TICK`: a thread of its own does, which stands still with the process
    but goes on while another thread is blocked, as in a call to a member that
    doesn't answer. So a member that hangs doesn't pass for a stall."""

    def __init__(self, now: Callable[[], float] = time.monotonic) -> None:
        self._now = now
        self._lock = threading.Lock()
        self._looked = now()
        self._ran = 0.0
        self._thread: threading.Thread | None = None

    def look(self) -> float:
        """How long the process has run, in seconds."""
        with self._lock:
            now = self._now()
            self._ran += min(now - self._looked, COUNTED)
            self._looked = now
            return self._ran

    def lost(self) -> float:
        """How long it stood still: only differences mean something."""
        ran = self.look()
        return self._looked - ran

    def watch(self) -> None:
        """Look every :data:`TICK` from now on."""
        if self._thread is None:
            self._thread = threading.Thread(target=self._watch, name="running-time", daemon=True)
            self._thread.start()

    def _watch(self) -> None:
        while True:
            time.sleep(TICK)
            self.look()


#: This process's.
RUNNING = RunningTime()


@contextlib.asynccontextmanager
async def limit_running(limit: float) -> AsyncGenerator[None]:
    """``asyncio.timeout`` by the time in which this process ran."""
    RUNNING.watch()
    loop = asyncio.get_running_loop()
    end = RUNNING.look() + limit
    async with asyncio.timeout(None) as timeout:

        def look() -> None:
            nonlocal timer
            left = end - RUNNING.look()
            if left <= 0:
                timeout.reschedule(loop.time())
            else:
                timer = loop.call_later(min(left, TICK), look)

        timer = loop.call_later(min(limit, TICK), look)
        try:
            yield
        finally:
            timer.cancel()


async def limited[T](work: Awaitable[T], limit: float) -> T:
    """The result of ``work``, or ``TimeoutError`` once this process has run
    for ``limit`` seconds without it."""
    async with limit_running(limit):
        return await work


def read_again[T](read: Callable[[], T]) -> T:
    """The result of ``read``, a blocking call that changes nothing: made again
    if it failed for its time and the process stood still meanwhile. The one
    that answers may have closed the connection by then."""
    RUNNING.watch()
    while True:
        lost = RUNNING.lost()
        try:
            return read()
        except (TimeoutError, ConnectionError):
            if RUNNING.lost() - lost < COUNTED:
                raise


class _Timers(Protocol):
    def _next_wake_for_testing(self) -> float | None: ...


class SignIn:
    """Runs the retry a node sleeps on while its link is down, for one wait.
    Only that node's clock moves, by at most :data:`RETRY_HORIZON` in all."""

    def __init__(self) -> None:
        self._down_since: float | None = None
        self._moved = 0.0

    def help(self, linked: bool, timers: _Timers | None, advance: Callable[[float], None]) -> None:
        """One look at the link. Without ``timers`` (a browser member has
        none to ask for) nothing is run."""
        now = asyncio.get_running_loop().time()
        if linked or timers is None:
            self._down_since = None
            return
        if self._down_since is None:
            self._down_since = now
        if now - self._down_since < QUIET:
            return
        self._down_since = now
        wake = timers._next_wake_for_testing()
        if wake is not None and self._moved + wake <= RETRY_HORIZON:
            self._moved += wake
            advance(wake)
