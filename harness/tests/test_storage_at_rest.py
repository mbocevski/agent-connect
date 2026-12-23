"""Nothing a daemon writes to its data directory is readable without the
keystore (SPEC §12, ADR-003), and plaintext is dropped once it is no longer
needed."""

from __future__ import annotations

import contextlib
import random
import sqlite3
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.adapter import RecordingAdapter
from agentconnect.keystore import DataDirLockedError, FileKeystore, KeystoreError
from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.rust_node import RustNode
from agentconnect_sdk import errors as sdk_errors

pytestmark = pytest.mark.rust_wired

MARKERS = (
    "PLAINTEXT-MARKER-message",
    "PLAINTEXT-MARKER-group",
    "PLAINTEXT-MARKER-purpose",
    "PLAINTEXT-MARKER-card",
)


def data_bytes(node: Node) -> bytes:
    """Every file under the data directory except the keystore."""
    keys = node.data_dir / "keys"
    return b"".join(
        p.read_bytes()
        for p in sorted(node.data_dir.rglob("*"))
        if p.is_file() and keys not in p.parents
    )


def inbox_pending(node: Node) -> int:
    """How many inbound messages ``node`` holds for later."""
    if isinstance(node, RustNode):
        return int((node.api_now("GET", "/v0/status") or {})["inbox_pending"])
    return len(node.daemon.store.pending_deliveries())


async def groups(node: Node) -> list[dict[str, Any]]:
    """The groups ``node`` holds."""
    if isinstance(node, RustNode):
        return list((await node.api("GET", "/v0/groups"))["groups"])
    return node.daemon.list_groups()


async def test_the_data_directory_holds_no_plaintext(cluster: Cluster, tmp_path: Path) -> None:
    a = await cluster.node("a")
    carded = RecordingAdapter(card={"name": MARKERS[3]})
    b = await cluster.node("b", python_adapter=carded)
    b.adapter._card = {"name": MARKERS[3]}  # a Python host has its own adapter
    gid = await a.create_group(MARKERS[1], MARKERS[2])
    await a.idle()
    await cluster.invite(a, b, gid)
    await a.send(gid, {"text": MARKERS[0]})
    assert await b.wait_texts(gid, 1) == [MARKERS[0]]
    await a.wait(lambda: MARKERS[3] in str(a.group_info(gid)))
    await a.idle()
    await b.idle()
    # The plaintext was there to be found: both nodes still answer with it.
    for node in (a, b):
        assert MARKERS[1] in str(node.group_info(gid))
    # idle() waits for the outbox only: an inbox row (B's card message to
    # everyone, say) stays pending until its adapter has taken it.
    for node in (a, b):
        await node.wait(lambda node=node: not inbox_pending(node))
    # Plaintext retention: answered outbox rows and delivered inbox rows
    # keep only their ids. The Rust node's rows can't be read from here: its
    # own tests check them.
    for node in (n for n in (a, b) if not isinstance(n, RustNode)):
        for row in node.daemon.store.outbox("done") + node.daemon.store.outbox("failed"):
            assert set(row.payload) <= {"msg_id", "t"}, row.payload
        assert node.daemon.store.pending_deliveries() == []
    for node in (a, b):
        raw = data_bytes(node)
        assert len(raw) > 8192, "the databases were written"
        for marker in MARKERS:
            assert marker.encode() not in raw, (node.name, marker)
        # Plain SQLite can't read the daemon database.
        path = node.data_dir / "daemon.sqlite3"
        with (
            pytest.raises(sqlite3.DatabaseError),
            contextlib.closing(sqlite3.connect(path)) as db,
        ):
            db.execute("SELECT name FROM sqlite_master").fetchall()
    # Control: the same scan does find the markers in a cleartext SQLite
    # file holding the same kind of rows.
    plain = tmp_path / "plain.sqlite3"
    with contextlib.closing(sqlite3.connect(plain)) as db:
        db.execute("CREATE TABLE outbox (payload TEXT)")
        db.executemany("INSERT INTO outbox VALUES (?)", [(m,) for m in MARKERS])
        db.commit()
    assert all(m.encode() in plain.read_bytes() for m in MARKERS)


async def test_a_wrong_or_missing_key_fails_cleanly(cluster: Cluster, rng: random.Random) -> None:
    node = await cluster.node("k")
    await node.create_group("g", "p")
    await node.idle()
    await node.stop()
    keys = FileKeystore(node.data_dir / "keys")
    original = keys.get("db_key")
    assert original is not None
    keys.put("db_key", rng.randbytes(32))
    with pytest.raises(
        (ac.AgentConnectError, RuntimeError), match=r"wrong database key|a database didn't open"
    ):
        await node.start()
    keys.delete("db_key")
    with pytest.raises(
        (KeystoreError, ValueError), match=r"database key (is missing|isn't among the keys)"
    ):
        await node.start()
    assert keys.get("db_key") is None, "no replacement key was written"
    keys.put("db_key", original)
    await node.start()
    assert [g["name"] for g in await groups(node)] == ["g"]


async def test_a_second_daemon_on_the_same_data_dir_fails_fast(cluster: Cluster) -> None:
    node = await cluster.node("solo")
    second = replace(node, native=None) if isinstance(node, RustNode) else replace(node)
    with pytest.raises(
        (DataDirLockedError, ac.DataDirLockedError, sdk_errors.DataDirLockedError),
        match=r"another (agentconnect )?runtime",
    ):
        await second.start()
    # The running daemon is unaffected, and its keys weren't touched.
    gid = await node.create_group("still mine", "")
    await node.idle()
    await node.restart()  # stop releases the lock
    assert [g["group_id"] for g in await groups(node)] == [gid]
