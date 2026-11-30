"""A database from before standing rules (ADR-007) gains the columns they need,
and what it already holds claims nothing it never recorded."""

from __future__ import annotations

import random
from pathlib import Path

from agentconnect.store import Store

ADDED = {
    "approvals": ("possession_proven",),
    "knock_requests": ("rule", "anchor", "rule_hash"),
    "auto_connections": (
        "expires_at",
        "display_name",
        "note",
        "directory",
        "name",
        "ending",
        "instances",
    ),
}


def columns(store: Store, table: str) -> set[str]:
    rows = store._all("SELECT name FROM pragma_table_info(?)", table)
    return {str(r[0]) for r in rows}


def test_an_older_database_gains_the_rule_columns_and_keeps_its_rows(
    tmp_path: Path, rng: random.Random
) -> None:
    path, key = tmp_path / "old.sqlite3", rng.randbytes(32)
    store = Store(path, key)
    current = {table: columns(store, table) for table in ADDED}
    store.add_approval(
        {
            "request_id": "r1",
            "invite_id": "i1",
            "group_id": "g1",
            "request": b"request",
            "identity": "ac:v0:peer",
            "display_name": "peer",
            "mailbox_id": "m1",
            "received_at": 1,
            "possession_proven": True,
        }
    )
    for table, added in ADDED.items():
        for column in added:
            store._db.execute(f"ALTER TABLE {table} DROP COLUMN {column}")
        assert columns(store, table) == current[table] - set(added)
    store.close()

    store = Store(path, key)
    try:
        assert {table: columns(store, table) for table in ADDED} == current
        approval = store.approval("r1")
        assert approval is not None
        assert approval["identity"] == "ac:v0:peer"
        # Nothing recorded a proof, so there was none: no rule may count on it.
        assert not approval["possession_proven"]
        assert store.auto_connections("g1") == {}
        assert store.knock_requests() == []
    finally:
        store.close()
    Store(path, key).close()  # a second open finds nothing left to add
