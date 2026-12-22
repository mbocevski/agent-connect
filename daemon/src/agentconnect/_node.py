"""Opening and stopping the Rust node (``agentconnect_core.Node``), as every
Python host of it does: the MCP host (:mod:`agentconnect.mcp`) and the
runtime over the node (:mod:`agentconnect.runtime.node`)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable
from typing import TYPE_CHECKING

import agentconnect_core as ac
from agentconnect.clock import Clock
from agentconnect.config import Config, ConfigSource
from agentconnect.keystore import DataDirLock, DataDirLockedError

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
    (:class:`DataDirLock`): ``DataDirLockedError`` naming the runtime that
    holds it, or what is wrong with the directory or the lock file. A hold
    that ended meanwhile is tried again, once. A config the node refuses is
    a ``ValueError``."""
    try:
        return _open_once(config, source, clock, options, holder)
    except ac.DataDirLockedError:
        # The node's error doesn't say why.
        DataDirLock(config.data_dir, note=False).release()
    try:
        return _open_once(config, source, clock, options, holder)
    except ac.DataDirLockedError:
        msg = f"another runtime holds {config.data_dir}"
        raise DataDirLockedError(msg, None) from None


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
