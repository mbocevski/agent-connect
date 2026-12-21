"""The daemon's retention pass retires settled held messages, join
approvals and sends once the relay can no longer redeliver their messages,
and a group it leaves takes its held messages, approvals and per-group keys
with it (Store.purge_settled, Store.delete_group_data)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from agentconnect.runtime.engine import HOP_MEMORY_SECS
from agentconnect_harness.cluster import Node

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]

# Every scenario here seeds and reads the Python daemon's store; the Rust
# store's are checked against the Python's in runtime/tests: the retention
# pass's in retention_vectors.rs
# (settled_rows_are_retired_as_the_python_retires_them), a group's data
# going in groups_vectors.rs (a_groups_records_are_written_as_the_python_writes_them,
# its delete_group_data step), and a leave reaching it in group_members_vectors.rs
# (a_leave_proposal_and_the_commit_of_pending_leaves_are_followed_as_the_python_does).
pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("daemon", "embedded")]


def count(node: Node, table: str) -> int:
    row = node.daemon.store._one(f"SELECT COUNT(*) FROM {table}")  # noqa: S608 - fixed names
    assert row is not None
    return int(row[0])


async def test_the_retention_pass_retires_settled_rows(
    group: GroupFixture, advance: Advance
) -> None:
    (a, _b), gid = await group(2)
    store = a.daemon.store
    now = a.daemon.now()
    store.add_held(
        {
            "hold_id": "h1",
            "group_id": gid,
            "direction": "in",
            "sender": "ac:v0:peer",
            "msg_id": "m1",
            "kind": "a2a.message",
            "size": 1,
            "created_at": now,
            "expires_at": now + 3600,
        }
    )
    store.set_held_status("h1", "approved")
    sent = count(a, "outbox")
    assert sent > 0  # the group's own sends, all done
    await advance(HOP_MEMORY_SECS + 60)
    a.daemon._trimmed_at = -HOP_MEMORY_SECS  # the next expire() trims
    await a.daemon.expire()
    assert count(a, "held") == 0
    assert count(a, "outbox") == 0


async def test_a_group_left_takes_its_rows_and_keys(group: GroupFixture) -> None:
    (a, b), gid = await group(2)
    store = b.daemon.store
    store.kv_set(f"trigger_from/{gid}/{a.me}", "x")
    await b.daemon.leave(gid)

    def ended() -> bool:
        row = b.daemon.store.group(gid)
        return row is not None and row.status != "active"

    await b.wait(ended)
    assert store.kv_get(f"trigger_from/{gid}/{a.me}") is None
    assert store.kv_get(f"leaving/{gid}") is None
    # The rejoin's check still has the group's creator and roster.
    assert store.kv_get(f"group_roster/{gid}") is not None
