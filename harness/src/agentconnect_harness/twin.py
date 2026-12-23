"""Differential checks (ADR-011 phase 2; harness/CONTRACT.md): one scenario,
run on two hosts with the same seed, seeded keys and ids, and the same fake
clock, must leave the same trace.

A trace is what a host did that the port must not change: per node, the
events and deliveries its adapter got, and a dump of the tables the ported
paths own, read from the data directory once the nodes have stopped (the
format is the same on every host: ADR-011, "no data migration"). Each run
has a relay of its own, so the seeded group ids of one run don't meet the
other's. A mismatch fails as a diff of the two traces.

Keys, identities, instances, group, mailbox and invite ids come from the
seed, and are compared as they are. Message, event and request ids are
random on every host: the trace finds them by field (``msg_id``,
``event_id``, ``request_id``, in JSON text columns too) and renames each to
``<idN>`` in order of first appearance, wherever it appears. Two runs match
when they use the same ids in the same places, whatever the random values.
Byte columns are compared by length (``<blob N bytes>``): what is in them is
ciphertext or keys, random by design.
"""

from __future__ import annotations

import asyncio
import difflib
import json
import random
import re
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import agentconnect_core as ac
from agentconnect.keystore import FileKeystore
from agentconnect_harness.cluster import WAIT, Cluster, Node
from agentconnect_harness.relay import run_relay

Scenario = Callable[[Cluster], Awaitable[None]]

#: The tables a differential scenario compares unless it names its own: what
#: a group and its messages leave behind.
TABLES = ("groups", "members", "inbox", "outbox", "transcript", "events", "audit", "kv")

#: The fields whose values are random on every host.
RANDOM_FIELDS = frozenset({"msg_id", "event_id", "request_id"})

#: A token that could be an id, standing alone.
_TOKEN = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])")


@dataclass
class Trace:
    """What one host did: per node, adapter events and deliveries, and the
    rows of each compared table."""

    host: str
    nodes: dict[str, dict[str, Any]] = field(default_factory=dict)

    def lines(self) -> list[str]:
        """One line per item, in a stable order, for a readable diff, with
        each random id renamed in order of first appearance."""
        out: list[str] = []
        random_ids: set[str] = set()
        for name in sorted(self.nodes):
            for section, items in self.nodes[name].items():
                if isinstance(items, dict):
                    for table, rows in items.items():
                        out.extend(f"{name} {table}: {_line(r)}" for r in rows)
                        random_ids.update(_random_ids(rows))
                else:
                    out.extend(f"{name} {section}: {_line(i)}" for i in items)
                    random_ids.update(_random_ids(items))
        names: dict[str, str] = {}

        def rename(m: re.Match[str]) -> str:
            token = m.group(0)
            if token not in random_ids:
                return token
            return names.setdefault(token, f"<id{len(names) + 1}>")

        return [_TOKEN.sub(rename, line) for line in out]


def _random_ids(value: Any) -> Iterable[str]:
    """The values of :data:`RANDOM_FIELDS` anywhere in ``value``, JSON text
    included."""
    if isinstance(value, dict):
        for k, v in value.items():
            if k in RANDOM_FIELDS and isinstance(v, str):
                yield v
            else:
                yield from _random_ids(v)
    elif isinstance(value, list):
        for v in value:
            yield from _random_ids(v)
    elif isinstance(value, str) and value[:1] in "{[":
        try:
            yield from _random_ids(json.loads(value))
        except ValueError:
            return


def _line(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def diff(a: Trace, b: Trace) -> list[str]:
    """The unified diff of two traces (empty when they match)."""
    return list(
        difflib.unified_diff(a.lines(), b.lines(), fromfile=a.host, tofile=b.host, lineterm="")
    )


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
    async with asyncio.timeout(WAIT):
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
    """A column's value as compared: bytes by their length only."""
    if isinstance(value, bytes | bytearray):
        return f"<blob {len(value)} bytes>"
    return value


class Twin:
    """Runs a scenario on two hosts and compares their traces."""

    def __init__(self, tmp: Path, seed: int, start: datetime) -> None:
        self.tmp = tmp
        self.seed = seed
        self.start = start
        self.runs = 0

    async def run(self, host: str, scenario: Scenario, tables: Iterable[str] = TABLES) -> Trace:
        """The trace of ``scenario`` on ``host``, on a relay of its own."""
        self.runs += 1
        tmp = self.tmp / f"run{self.runs}-{host}"
        tmp.mkdir(parents=True)
        with run_relay(tmp) as relay:
            cluster = Cluster(
                relay,
                tmp,
                random.Random(self.seed),  # noqa: S311 - a test seed
                host=host,
                start=self.start,
                python_nodes=True,
            )
            try:
                await scenario(cluster)
            finally:
                await cluster.close()
        trace = Trace(host)
        for node in cluster.nodes:
            trace.nodes[node.name] = {
                "event": [asdict(e) for e in node.adapter.events],
                "delivery": [d.to_json() for d in node.adapter.deliveries],
                "tables": dump(node.config.data_dir, tables),
            }
        return trace

    async def compare(
        self,
        scenario: Scenario,
        hosts: tuple[str, str] = ("daemon", "rust"),
        tables: Iterable[str] = TABLES,
    ) -> tuple[Trace, Trace]:
        """Run ``scenario`` on both ``hosts``; fail with the diff of their
        traces if they differ."""
        tables = tuple(tables)
        a = await self.run(hosts[0], scenario, tables)
        b = await self.run(hosts[1], scenario, tables)
        changed = diff(a, b)
        if changed:
            msg = "the hosts' traces differ:\n" + "\n".join(changed)
            raise AssertionError(msg)
        return a, b
