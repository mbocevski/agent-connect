"""Opening and stopping the Rust node (``agentconnect_core.Node``), as every
Python host of it does: the MCP host (:mod:`agentconnect.mcp`) and the
runtime over the node (:mod:`agentconnect.runtime.node`)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable
from typing import TYPE_CHECKING

import agentconnect_core as ac
from agentconnect import log
from agentconnect.clock import Clock
from agentconnect.config import Config, ConfigSource
from agentconnect.keystore import DataDirAccessError, DataDirLockedError

if TYPE_CHECKING:
    from agentconnect.runtime import Options


async def to_its_end(work: Awaitable[None]) -> None:
    """Await ``work`` until it is done even if the caller is cancelled
    meanwhile; that cancellation propagates then."""
    task = asyncio.ensure_future(work)
    cancelled: asyncio.CancelledError | None = None
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError as e:
            if task.cancelled():
                raise
            cancelled = e
    task.result()
    if cancelled is not None:
        raise cancelled


def open_node(
    config: Config, source: ConfigSource, clock: Clock, options: Options, *, holder: str
) -> ac.Node:
    """The node on the config's data directory, holding its lock as
    ``holder``. When the node can't take it, the error is the lock's own
    (:class:`~agentconnect.keystore.DataDirLock`): ``DataDirLockedError``
    naming the runtime that holds it, ``DataDirAccessError`` for another
    user's directory, or an ``OSError`` that says what is wrong with the lock
    file. A config the node refuses is a ``ValueError``."""
    try:
        node = _open_once(config, source, clock, options, holder)
    except ac.DataDirLockedError as e:
        raise DataDirLockedError(str(e), e.holder) from None
    except ac.DataDirAccessError as e:
        raise DataDirAccessError(str(e)) from None
    log.node_opened()
    return node


def _open_once(
    config: Config, source: ConfigSource, clock: Clock, options: Options, holder: str
) -> ac.Node:
    tables = json.dumps(source.tables, default=str)
    if options.testing is None:
        return ac.Node.open(
            tables,
            config_path=source.path,
            root_owned=source.root_owned,
            environ=dict(source.environ),
            holder=holder,
        )
    # The test-hooks build only (host_options refused it elsewhere).
    return ac.Node._open_for_testing(
        tables,
        config_path=source.path,
        root_owned=source.root_owned,
        environ=dict(source.environ),
        seed=options.testing.seed,
        now_secs=clock.now().timestamp(),
        holder=holder,
        relay_rest_url=config.relay_rest_url,
    )
