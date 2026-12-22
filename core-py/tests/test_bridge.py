"""The Python half of the adapter boundary (``core-py/src/bridge.py``), on
its own: how a hand-over's start-time check runs. The binding loads the same
file into the node's and the stand-in runtime's boundaries."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import threading
from pathlib import Path
from types import ModuleType
from typing import Any

BRIDGE = Path(__file__).resolve().parents[1] / "src" / "bridge.py"


def _bridge() -> ModuleType:
    spec = importlib.util.spec_from_file_location("agentconnect_core_test_bridge", BRIDGE)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # No bytecode beside the source: `src/**/*` is what uv rebuilds the
    # package for, so a new `.pyc` there has the next `uv run` reinstall it
    # under the tests that are importing it.
    writes = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = writes
    return module


def test_loading_it_adds_nothing_to_the_package_sources() -> None:
    cached = Path(importlib.util.cache_from_source(str(BRIDGE)))
    cached.unlink(missing_ok=True)
    _bridge()
    assert not cached.exists()


async def _handler() -> str:
    return "ack"


def _call(bridge: ModuleType, check: Any, reports: list[tuple[str, Any]], label: str) -> Any:
    return bridge.Call(
        _handler,
        lambda kind, value: reports.append((label, kind)),
        check,
        label,
        True,
    )


async def test_a_check_that_raises_retries_its_hand_over_and_the_batch_goes_on() -> None:
    """A check that can't answer (its runtime stopping, its store busy)
    reports ``raised``, which the runtime retries, never ``dropped``; and
    the batch's other hand-overs still start."""
    bridge = _bridge()
    reports: list[tuple[str, Any]] = []

    def broken() -> bool:
        raise RuntimeError("the node couldn't tell")

    first = _call(bridge, broken, reports, "first")
    second = _call(bridge, lambda: True, reports, "second")
    bridge.start_all([first.start, second.start])
    await asyncio.sleep(0)  # the eager handler's task finishes
    assert reports == [("first", "raised"), ("second", "ok")]


async def test_the_check_runs_at_the_start_on_the_loop_thread() -> None:
    """Prepared, a hand-over's check isn't asked: it is asked when its start
    runs, on the host's loop, as one step with the handler's eager start.
    The dispatcher schedules the start from its own thread; while the loop
    is held, the check waits with it."""
    bridge = _bridge()
    reports: list[tuple[str, Any]] = []
    asked: list[int] = []

    def check() -> bool:
        asked.append(threading.get_ident())
        return False

    call = _call(bridge, check, reports, "held")
    loop = asyncio.get_running_loop()
    scheduled = threading.Event()

    def dispatcher() -> None:
        loop.call_soon_threadsafe(bridge.start_all, [call.start])
        scheduled.set()

    thread = threading.Thread(target=dispatcher)
    thread.start()
    scheduled.wait()  # the loop is held: the start is scheduled, not run
    thread.join()
    assert asked == []
    await asyncio.sleep(0)  # the loop runs the dispatcher's batch
    assert asked == [threading.get_ident()]
    assert reports == [("held", "dropped")]
