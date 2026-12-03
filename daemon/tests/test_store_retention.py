"""Settled rows of the held, approvals and outbox tables are retired after
a retention, and a group's rows and per-group keys go with it, so no table
grows with every message or request for good (the inbox's own rows:
test_inbox_retention.py)."""

from __future__ import annotations

import json
import random
from collections.abc import Iterator
from pathlib import Path

import pytest

from agentconnect.store import GroupRow, Store

OLD, CUTOFF = 100, 1_000


@pytest.fixture
def store(tmp_path: Path, rng: random.Random) -> Iterator[Store]:
    s = Store(tmp_path / "d.sqlite3", rng.randbytes(32))
    s.add_group(GroupRow("g1", "n", "p", {}, "rec", "active", False, None, 0, 1, 1, 0))
    yield s
    s.close()


def held(store: Store, hold_id: str, status: str, created_at: int, group_id: str = "g1") -> None:
    store.add_held(
        {
            "hold_id": hold_id,
            "group_id": group_id,
            "direction": "in",
            "sender": "ac:v0:peer",
            "msg_id": hold_id,
            "kind": "a2a.message",
            "size": 1,
            "created_at": created_at,
            "expires_at": created_at + 3600,
        }
    )
    if status != "pending":
        assert store.set_held_status(hold_id, status)


def approval(
    store: Store, request_id: str, status: str, invite_id: str = "inv", group_id: str = "g1"
) -> None:
    store.add_approval(
        {
            "request_id": request_id,
            "invite_id": invite_id,
            "group_id": group_id,
            "request": "{}",
            "identity": f"ac:v0:{request_id}",
            "display_name": request_id,
            "mailbox_id": request_id,
            "received_at": OLD,
        }
    )
    if status != "pending":
        store.set_approval_status(request_id, status)


def ids(store: Store, sql: str) -> set[str]:
    return {str(r[0]) for r in store._all(sql)}


def test_settled_held_rows_go_after_the_retention(store: Store) -> None:
    held(store, "pending-old", "pending", OLD)
    held(store, "approved-old", "approved", OLD)
    held(store, "dropped-old", "dropped", OLD)
    held(store, "rejected-new", "rejected", CUTOFF + 1)
    store.purge_settled(CUTOFF)
    assert ids(store, "SELECT hold_id FROM held") == {"pending-old", "rejected-new"}


def test_decided_approvals_go_once_their_invite_is_closed(store: Store) -> None:
    store.add_invite("inv", "g1", 10**9, 5, OLD)
    store.add_invite("closed", "g1", 10**9, 5, OLD)
    store.set_invite_status("closed", "expired")
    for request_id, status, invite in (
        ("open-approved", "approved", "inv"),  # counts as a use of an open invite
        ("closed-approved", "approved", "closed"),
        ("closed-rejected", "rejected", "closed"),
        ("closed-expired", "expired", "closed"),
        ("closed-failed", "failed", "closed"),
        ("closed-pending", "pending", "closed"),
        ("closed-approving", "approving", "closed"),
        ("gone-approved", "approved", "gone"),  # its invite row is gone
        ("auto-approved", "approved", "closed"),
    ):
        approval(store, request_id, status, invite)
    store.add_auto_connection(
        {
            "group_id": "g1",
            "identity": "ac:v0:auto",
            "rule": "r",
            "anchor": "pinned",
            "via": "join",
            "request_id": "auto-approved",
            "rule_hash": "h",
            "approved_at": OLD,
        }
    )
    store.purge_settled(CUTOFF)
    assert ids(store, "SELECT request_id FROM approvals") == {
        "open-approved",
        "closed-pending",
        "closed-approving",
        "auto-approved",
    }


def test_settled_outbox_rows_go_after_the_retention(store: Store) -> None:
    queued = store.enqueue("app", "g1", {"msg_id": "q"}, OLD)
    done = store.enqueue("app", "g1", {"msg_id": "d"}, OLD)
    failed = store.enqueue("app", "g1", {"msg_id": "f"}, OLD)
    grant = store.enqueue("app", "g1", {"msg_id": "grant", "floor": True}, OLD)
    recent = store.enqueue("app", "g1", {"msg_id": "r"}, CUTOFF + 1)
    for seq, state in ((done, "done"), (failed, "failed"), (grant, "done"), (recent, "done")):
        store.update_outbox(seq, state=state)
    # A grant floor control still waits to confirm reads its row at start.
    store.set_floor("g1", None, {"pending": {"grant": {}}})
    store.purge_settled(CUTOFF)
    left = {int(r[0]) for r in store._all("SELECT seq FROM outbox")}
    assert left == {queued, grant, recent}


def test_a_groups_rows_and_keys_go_with_it(store: Store) -> None:
    store.add_group(GroupRow("g2", "n", "p", {}, "rec", "active", False, None, 0, 1, 1, 0))
    held(store, "h1", "pending", OLD)
    held(store, "h2", "approved", OLD)
    held(store, "other", "pending", OLD, group_id="g2")
    approval(store, "a1", "pending")
    approval(store, "b1", "pending", group_id="g2")
    keys = [
        "close_pending/g1",
        "card_held/g1",
        "trigger_msg/g1",
        "trigger_hop/g1",
        "trigger_from/g1/ac:v0:x",
        "loop_paused/g1",
        "introductions/agent_sent/g1",
        "leaving/g1",
        "leaving_since/g1",
        "leave_blocked/g1",
        "leave_seen/g1",
    ]
    for key in keys:
        store.kv_set(key, "1")
    store.kv_set("group_creator/g1", "ac:v0:c")
    store.kv_set("group_roster/g1", json.dumps(["ac:v0:c"]))
    store.kv_set("trigger_from/g10/ac:v0:x", "1")  # another group's, sharing a prefix
    store.delete_group_data("g1")
    assert ids(store, "SELECT hold_id FROM held") == {"other"}
    assert ids(store, "SELECT request_id FROM approvals") == {"b1"}
    assert all(store.kv_get(k) is None for k in keys)
    # Kept for a rejoin's check while the group's row stays (SPEC 9.1).
    assert store.kv_get("group_creator/g1") == "ac:v0:c"
    assert store.kv_get("trigger_from/g10/ac:v0:x") == "1"
    store.delete_group("g1")
    assert store.kv_get("group_creator/g1") is None
    assert store.kv_get("group_roster/g1") is None
