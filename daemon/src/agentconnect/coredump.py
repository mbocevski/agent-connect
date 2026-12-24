"""No core dumps of a process that holds keys and messages.

A crash (a segfault, an abort) can make the system write the process's memory
to disk, unencrypted. Every ``agentconnect`` command prevents that for itself
before it reads a token or a key. A program that embeds the SDK owns its
process, so nothing here runs for it (docs/sdk.md).
"""

from __future__ import annotations

import ctypes
import os
import resource
import sys
from typing import Any

_PR_SET_DUMPABLE = 4  # <linux/prctl.h>

_failed: list[str] = []  # what the last `disable` couldn't set


def _set_not_dumpable(libc: Any = None) -> None:
    """``prctl(PR_SET_DUMPABLE, 0)``: the kernel writes no dump and hands none
    to a program. The files in ``/proc/<pid>`` then belong to root, and
    another process of this user can't attach to this one."""
    if libc is None:
        libc = ctypes.CDLL(None, use_errno=True)
    # A variadic function: its arguments are longs.
    if libc.prctl(_PR_SET_DUMPABLE, *(ctypes.c_ulong(0) for _ in range(4))) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def disable() -> None:
    """Turn core dumps off for this process. :func:`report` says what couldn't
    be set, once a command that keeps a log has set it up.

    A limit of 0 isn't enough on Linux: the kernel doesn't apply it when
    ``kernel.core_pattern`` pipes the dump to a program (core(5))."""
    _failed.clear()
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (OSError, ValueError):
        _failed.append("core_limit")
    if sys.platform == "linux":
        try:
            _set_not_dumpable()
        except (OSError, AttributeError):
            _failed.append("dumpable")


def report() -> None:
    """Say in the log that a crash may still write this process's memory to
    disk, and what :func:`disable` couldn't set, if anything."""
    if _failed:
        # Only now: `conftest.py` imports this module where the log's
        # dependencies aren't installed.
        from agentconnect import log  # noqa: PLC0415

        log.get("agentconnect.coredump").warning("core_dumps_not_off", failed=list(_failed))
