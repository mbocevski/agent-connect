"""The rows a node keeps, read from its files while it is stopped: for a check
of what no route of the local API shows."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import agentconnect_core as ac
from agentconnect.keystore import FileKeystore
from agentconnect_harness.cluster import WAIT, Node
from agentconnect_harness.waits import limit_running


async def stored(node: Node, *tables: str) -> dict[str, list[dict[str, Any]]]:
    """The rows of ``tables`` that ``node`` keeps. It is stopped to read them
    (``node.start()`` starts it again), so nothing else has its files open."""
    await node.stop()
    await node.proxy.wait_no_sessions()
    return dump(node.data_dir, tables)


async def kept_until(
    node: Node, predicate: Callable[[dict[str, list[dict[str, Any]]]], bool], *tables: str
) -> dict[str, list[dict[str, Any]]]:
    """:func:`stored`, once ``predicate`` holds for it: for what a node
    writes on its own and no route shows. While it doesn't hold, the node is
    started again to go on, and runs longer each time, so the stop can't cut
    the same work off for ever. The node is left stopped."""
    runs = 0.01
    async with limit_running(WAIT):
        while not predicate(kept := await stored(node, *tables)):
            await node.start()
            await asyncio.sleep(runs)
            runs *= 2
        return kept


def dump(data_dir: Path, tables: Iterable[str]) -> dict[str, list[dict[str, Any]]]:
    """The rows of ``tables`` in the daemon database of ``data_dir``, in
    row order. MLS state, and its randomness, is in the core's own
    database, which isn't read."""
    key = FileKeystore(data_dir / "keys").get("db_key")
    if key is None:
        msg = f"no database key in {data_dir}"
        raise RuntimeError(msg)
    db = ac.Database(str(data_dir / "daemon.sqlite3"), key)
    try:
        out: dict[str, list[dict[str, Any]]] = {}
        for table in tables:
            columns = [str(c[1]) for c in db.query(f"PRAGMA table_info({table})", [])]
            rows = db.query(f"SELECT * FROM {table} ORDER BY rowid", [])  # noqa: S608 - our table names
            out[table] = [{c: _cell(v) for c, v in zip(columns, row, strict=True)} for row in rows]
        return out
    finally:
        db.close()


def _cell(value: Any) -> Any:
    """A column's value: bytes by their length only."""
    if isinstance(value, bytes | bytearray):
        return f"<blob {len(value)} bytes>"
    return value
