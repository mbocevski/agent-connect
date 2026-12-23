"""``agentconnectd``: the separate-daemon host of the runtime (ADR-005).

It reads the configuration, registers the adapters the configuration names
(:func:`agentconnect.adapters.build_adapters`), runs one
:class:`~agentconnect.runtime.NodeRuntime` until SIGINT or SIGTERM, and stops
it. Everything else, every check included, is the runtime's.
"""

from __future__ import annotations

import asyncio
import contextlib
import signal

from agentconnect.adapters import build_adapters
from agentconnect.runtime import Config, NodeRuntime, SystemClock

SIGNALS = (signal.SIGINT, signal.SIGTERM)


async def serve(config: Config, ready: asyncio.Event | None = None, *, last: bool = False) -> None:
    """Run the daemon until a signal (or cancellation); ``ready`` is set
    once the runtime and its local API are up. Logging is the caller's
    (``agentconnect.log.configure``). With ``last``, the process ends after
    this: a signal that comes then is ignored, as everything is released."""
    clock = SystemClock()
    runtime = NodeRuntime(config, adapters=build_adapters(config, clock), clock=clock)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    # From the start until the stop is through: a signal while it starts stops
    # it once it runs, and a second one doesn't cut the stop off.
    for sig in SIGNALS:
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop.set)
    try:
        await runtime.start()
        try:
            if ready is not None:
                ready.set()
            await stop.wait()
        finally:
            await runtime.stop()
    finally:
        for sig in SIGNALS:
            with contextlib.suppress(NotImplementedError):
                loop.remove_signal_handler(sig)
            if last:
                signal.signal(sig, signal.SIG_IGN)
