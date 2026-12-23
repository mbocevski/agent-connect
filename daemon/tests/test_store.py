"""The durable queues and group tables of the daemon database."""

import random
import stat
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

from agentconnect.runtime.engine import _own_confirmed_key
from agentconnect.store import GroupRow, OpenConnectionError, SqlParam, Store

Opener = Callable[[Path], Store]


@pytest.fixture
def db_key(rng: random.Random) -> bytes:
    return rng.randbytes(32)


@pytest.fixture
def opened(db_key: bytes) -> Iterator[Opener]:
    stores: list[Store] = []

    def open_store(path: Path) -> Store:
        stores.append(Store(path, db_key))
        return stores[-1]

    yield open_store
    for s in stores:
        s.close()


def group(gid: str = "g1") -> GroupRow:
    return GroupRow(gid, "n", "p", {"floor": "free"}, "rec", "active", False, None, 0, 1, 1, 0)


def test_outbox_is_ordered_and_survives_reopen(tmp_path: Path, opened: Opener) -> None:
    db = tmp_path / "d.sqlite3"
    s = opened(db)
    first = s.enqueue("app", "g1", {"n": 1}, 10)
    s.enqueue("app", "g1", {"n": 2}, 11)
    s.close()
    s = opened(db)
    row = s.next_outbox()
    assert row is not None
    assert row.seq == first
    assert row.payload == {"n": 1}
    s.update_outbox(first, payload={"n": 1, "env": {}})
    s.update_outbox(first, state="done")
    row = s.next_outbox()
    assert row is not None
    assert row.payload == {"n": 2}
    # An answered row keeps only its ids.
    assert [r.payload for r in s.outbox("done")] == [{}]
    s.enqueue("frame", None, {"frame": {"t": "join", "env": {"ct": "x"}}, "msg_id": "m"}, 12)
    s.enqueue("commit", "g1", {"intent": {}, "env": {"msg_id": "c", "ct": "x"}}, 13)
    for r in s.outbox():
        s.update_outbox(r.seq, state="failed")
    assert [r.payload for r in s.outbox("failed")] == [
        {},
        {"msg_id": "m", "t": "join"},
        {"msg_id": "c"},
    ]
    assert s.outbox_row(first) is not None
    assert s.outbox_row(9999) is None
    assert stat.S_IMODE(db.stat().st_mode) == 0o600


def test_inbox_deduplicates_and_forgets_delivered_plaintext(tmp_path: Path, opened: Opener) -> None:
    s = opened(tmp_path / "d.sqlite3")
    assert s.inbox_state("mb", "m1") is None
    s.record_inbox("mb", "m1", "g1", "pending", 1, delivery={"x": 1})
    s.record_inbox("mb", "m1", "g1", "done", 2)  # a replay changes nothing
    s.record_inbox("other", "m1", "g1", "done", 2)  # same msg_id, other sender
    assert s.inbox_state("mb", "m1") == "pending"
    assert s.inbox_state("other", "m1") == "done"
    (row,) = s.pending_deliveries()
    assert row.delivery == {"x": 1}
    s.set_inbox_state(row.seq, "done")
    assert s.pending_deliveries() == []
    s.record_inbox("mb", "m2", "g1", "pending", 3, delivery={"y": 2})
    (row,) = s.pending_deliveries()
    s.set_inbox_state(row.seq, "pending")
    assert s.pending_deliveries()[0].delivery == {"y": 2}


def test_a_sender_is_gone_with_its_membership_or_this_nodes(tmp_path: Path, opened: Opener) -> None:
    s = opened(tmp_path / "daemon.db")
    s.add_group(GroupRow("g", "n", "p", {}, "rec", "active", False, None, 0, 1, 1, 0))
    s.set_members("g", {"ac:v0:a": ("member", [])})
    assert not s.sender_gone("g", "ac:v0:a")
    assert s.sender_gone("g", "ac:v0:b")
    assert not s.sender_gone("another", "ac:v0:b")
    for status, ended in (("left", True), ("active", False), ("removed", True)):
        s.update_group("g", status=status)
        assert s.sender_gone("g", "ac:v0:a") is ended, status


def test_groups_members_and_cards(tmp_path: Path, opened: Opener) -> None:
    s = opened(tmp_path / "d.sqlite3")
    s.add_group(group())
    s.update_group("g1", epoch=3, out_of_sync=True, policy={"floor": "mention"})
    s.update_group("g1")
    g = s.group("g1")
    assert g is not None
    assert (g.epoch, g.out_of_sync, g.policy) == (3, True, {"floor": "mention"})
    assert s.group("nope") is None
    assert [x.group_id for x in s.groups()] == ["g1"]
    with pytest.raises(ValueError, match="unknown group column"):
        s.update_group("g1", bogus="x")
    s.bump_messages("g1")
    assert (s.group("g1") or group()).msgs_since_commit == 1

    joined, gone = s.set_members("g1", {"a": ("owner", [{"i": 1}]), "b": ("member", [])})
    assert (joined, gone) == ({"a", "b"}, set())
    s.set_display_name("g1", "b", "bob")
    assert s.set_verified("g1", "b", True)
    assert not s.set_verified("g1", "zed", True)
    joined, gone = s.set_members("g1", {"b": ("admin", [])})
    assert (joined, gone) == (set(), {"a"})
    (b,) = s.members("g1")
    assert (b.display_name, b.role, b.verified) == ("bob", "admin", True)
    s.put_card("g1", "b", {"name": "Bob"})
    assert s.cards("g1") == {"b": {"name": "Bob"}}
    for gid in ("g1", "g2"):
        s.kv_set(_own_confirmed_key(gid), "msg")
    s.delete_group_data("g1")
    assert s.members("g1") == []
    assert s.cards("g1") == {}
    assert s.kv_get(_own_confirmed_key("g1")) is None
    assert s.kv_get(_own_confirmed_key("g2")) == "msg"


def test_invites_approvals_joins_events_kv(tmp_path: Path, opened: Opener) -> None:
    s = opened(tmp_path / "d.sqlite3")
    s.add_invite("i1", "g1", 100, 2, 1)
    assert s.invite("i1") == {
        "invite_id": "i1",
        "group_id": "g1",
        "expires_at": 100,
        "max_uses": 2,
        "status": "open",
        "replica": False,
        "instance": None,
        "pinned_only": False,
        "no_fallback": False,
        "or_introduced": False,
    }
    s.add_invite("i2", "g1", 100, 1, 2, replica=True)
    assert [(i["invite_id"], i["replica"]) for i in s.invites("open")] == [
        ("i1", False),
        ("i2", True),
    ]
    s.set_invite_status("i1", "revoked")
    assert (s.invite("i1") or {})["status"] == "revoked"
    assert s.invite("nope") is None

    row = {
        "request_id": "r1",
        "invite_id": "i1",
        "group_id": "g1",
        "request": "x",
        "identity": "ac:v0:x",
        "display_name": "x",
        "mailbox_id": "m",
        "received_at": 5,
        "instance_id": f"{3:016x}",
    }
    assert s.add_approval(row)
    assert (s.approval("r1") or {})["instance_id"] == row["instance_id"]
    assert not s.add_approval(row)
    assert [a["request_id"] for a in s.approvals()] == ["r1"]
    s.set_approval_status("r1", "approved")
    assert s.approvals() == []
    assert (s.approval("r1") or {})["status"] == "approved"
    assert s.approval("nope") is None

    s.add_join("i1", {"group_name": "n"}, "me", 1)
    assert s.pending_joins() == [
        {"invite_id": "i1", "meta": {"group_name": "n"}, "display_name": "me"}
    ]
    assert s.join_status("i1") == ("pending", None)
    s.finish_join("i1", "joined", "g1")
    assert s.join_status("i1") == ("joined", "g1")
    assert s.join_status("nope") is None
    assert s.pending_joins() == []

    assert s.add_event("g1", "joined", {"a": 1}, 7, "e1")
    assert s.add_event(None, "x", {}, 8, "e2")
    # The same event id again (regenerated after a crash) is recorded once.
    assert not s.add_event(None, "x", {}, 9, "e2")
    first = s.events()[0]["seq"]
    assert [(e["type"], e["event_id"]) for e in s.events()] == [("joined", "e1"), ("x", "e2")]
    assert [e["type"] for e in s.events(after=first)] == ["x"]
    assert [e["event_id"] for e in s.unnotified_events()] == ["e1", "e2"]
    assert not s.event_notified("e1")
    s.mark_notified("e1")
    assert s.event_notified("e1")
    assert not s.event_notified("nope")
    assert [e["event_id"] for e in s.unnotified_events()] == ["e2"]

    assert s.kv_get("k") is None
    s.kv_set("k", "v")
    s.kv_set("k", "w")
    assert s.kv_get("k") == "w"
    assert [s.next_seq() for _ in range(3)] == [1, 2, 3]


def test_transactions_roll_back(tmp_path: Path, opened: Opener) -> None:
    s = opened(tmp_path / "d.sqlite3")

    def boom() -> None:
        with s.tx():
            s.kv_set("k", "v")
            raise RuntimeError

    with pytest.raises(RuntimeError):
        boom()
    assert s.kv_get("k") is None


def test_an_action_after_commit_waits_for_the_outermost_commit(
    tmp_path: Path, opened: Opener
) -> None:
    """For effects outside the database (the core's state): they happen
    only if what led to them is kept."""
    s = opened(tmp_path / "d.sqlite3")
    ran: list[str] = []

    def fails(name: str) -> None:
        with s.tx():
            s.after_commit(lambda: ran.append(name))
            raise RuntimeError

    s.after_commit(lambda: ran.append("now"))
    assert ran == ["now"]  # outside a transaction: at once
    with s.tx():
        with s.tx():
            s.after_commit(lambda: ran.append("inner"))
        assert ran == ["now"]  # a savepoint's release isn't the commit
        with pytest.raises(RuntimeError):
            fails("rolled back")
    assert ran == ["now", "inner"]
    with pytest.raises(RuntimeError):
        fails("outer rolled back")
    with s.tx():
        pass
    assert ran == ["now", "inner"]


def test_an_action_after_commit_that_raises_stops_neither_the_others_nor_the_caller(
    tmp_path: Path, opened: Opener
) -> None:
    """The transaction committed: its exit doesn't raise, and the actions
    after a failing one still run."""
    s = opened(tmp_path / "d.sqlite3")
    ran: list[str] = []

    def fails() -> None:
        raise RuntimeError

    with s.tx():
        s.kv_set("k", "v")
        s.after_commit(lambda: ran.append("first"))
        s.after_commit(fails)
        s.after_commit(lambda: ran.append("last"))
    assert ran == ["first", "last"]
    assert s.kv_get("k") == "v"


def test_transactions_nest_as_savepoints(tmp_path: Path, opened: Opener) -> None:
    s = opened(tmp_path / "d.sqlite3")

    def inner_fails() -> None:
        with s.tx():
            s.kv_set("inner", "1")
            raise RuntimeError

    def outer_fails() -> None:
        with s.tx():
            with s.tx():
                s.kv_set("gone", "1")
            raise RuntimeError

    with s.tx():
        s.kv_set("outer", "1")
        with pytest.raises(RuntimeError):
            inner_fails()
        with s.tx():
            s.kv_set("kept", "1")
    assert (s.kv_get("outer"), s.kv_get("inner"), s.kv_get("kept")) == ("1", None, "1")
    # A failure in the outer transaction undoes the committed inner one too.
    with pytest.raises(RuntimeError):
        outer_fails()
    assert s.kv_get("gone") is None


def test_invites_and_joins_bookkeeping(tmp_path: Path, opened: Opener) -> None:
    s = opened(tmp_path / "d.sqlite3")
    s.add_invite("i1", "g1", 100, 1, 10, status="registering")
    assert [i["invite_id"] for i in s.invites("registering")] == ["i1"]
    s.delete_invite("i1")
    assert s.invite("i1") is None
    s.add_join("j1", {}, "me", 10)
    assert s.join_name("j1") == "me"
    assert s.join_name("j2") is None
    assert s.joined_invites() == []
    s.finish_join("j1", "joined", "g1")
    assert s.joined_invites() == ["j1"]


def test_pending_deliveries_and_events_filter_by_group_in_sql(
    tmp_path: Path, opened: Opener
) -> None:
    s = opened(tmp_path / "d.sqlite3")
    for gid in ("g1", "g2"):
        s.add_group(group(gid))
    for n, gid in enumerate(["g1", "g2", "g1", "g1"]):
        s.record_inbox("ac:v0:x", f"m{n}", gid, "pending", 0, delivery={"n": n})
    assert s.pending_groups() == ["g1", "g2"]
    rows = s.pending_deliveries(group_id="g1", limit=2)
    assert [r.msg_id for r in rows] == ["m0", "m2"]
    assert [r.msg_id for r in s.pending_deliveries(group_id="g2")] == ["m1"]
    s.adapter_event_add("sdk", "e1", {"group": {"id": "g1"}})
    s.adapter_event_add("sdk", "e2", {"group": None})
    s.adapter_event_add("sdk", "e3", {"group": {"id": "g1"}})
    assert s.adapter_event_groups("sdk") == ["g1", None]
    assert [p["group"] for _, p in s.adapter_events("sdk", group_id=None)] == [None]
    assert len(s.adapter_events("sdk", group_id="g1", limit=1)) == 1


def test_old_handled_ids_are_cleared_once(tmp_path: Path, opened: Opener, db_key: bytes) -> None:
    path = tmp_path / "h.sqlite3"
    s = opened(path)
    s.handled_add("bare-before", keep=10)
    # As a database from before the keys were namespaced: no marker yet.
    s._db.execute("DELETE FROM kv WHERE key = 'schema/handled_keys'")
    s.close()
    s = Store(path, db_key)
    assert not s.handled_has("bare-before")  # cleared on the first open
    s.handled_add("bare-after", keep=10)
    s.close()
    s = Store(path, db_key)
    assert s.handled_has("bare-after")  # not on every open
    s.close()


def test_an_invite_from_before_replica_invites_is_a_plain_one(
    tmp_path: Path, opened: Opener, db_key: bytes
) -> None:
    path = tmp_path / "i.sqlite3"
    s = opened(path)
    s.add_invite("i1", "g1", 100, 2, 1)
    # The old schema: no replica flag, no instance pin, no approval instance.
    s._db.execute("ALTER TABLE invites DROP COLUMN replica")
    s._db.execute("ALTER TABLE invites DROP COLUMN instance")
    s._db.execute("ALTER TABLE approvals DROP COLUMN instance_id")
    s.close()
    s = Store(path, db_key)
    assert ((s.invite("i1") or {})["replica"], (s.invite("i1") or {})["instance"]) == (
        False,
        None,
    )
    pin = f"{7:016x}"
    s.add_invite("i2", "g1", 100, 1, 2, replica=True, instance=pin)
    assert ((s.invite("i2") or {})["replica"], (s.invite("i2") or {})["instance"]) == (
        True,
        pin,
    )
    s.close()


def test_a_verification_from_before_its_epoch_was_recorded_reads_as_unknown(
    tmp_path: Path, opened: Opener, db_key: bytes
) -> None:
    """Review 52 F3: a members table from before `verified_epoch` gets the
    column on open, NULL (unknown) for the rows verified then, not filled in
    with an epoch the human never compared."""
    path = tmp_path / "m.sqlite3"
    s = opened(path)
    s.add_group(group())
    s.set_members("g1", {"b": ("member", []), "c": ("member", [])})
    assert s.set_verified("g1", "b", True, 3)
    s._db.execute("ALTER TABLE members DROP COLUMN verified_epoch")  # the old schema
    s.close()
    s = Store(path, db_key)
    b, c = s.members("g1")
    assert (b.verified, b.verified_epoch) == (True, None)
    assert (c.verified, c.verified_epoch) == (False, None)
    assert s.set_verified("g1", "b", True, 7)
    assert s.members("g1")[0].verified_epoch == 7
    s.close()


def test_a_tasks_requester_is_the_sender_of_the_request_it_answers(
    tmp_path: Path, opened: Opener, db_key: bytes
) -> None:
    """SPEC 7.2: the requester of a task this instance runs is who sent the
    request its first update answered; a request from before the sender was
    kept has none, so no cancel of its task has standing."""
    path = tmp_path / "r.sqlite3"
    s = opened(path)
    s.record_asked("g1", "m1", task_id=None, sender="alice", now=1)
    s.record_answered("g1", "job", "m1", 2)
    assert s.task_requester("g1", "job") == "alice"
    assert s.task_requester("g1", "other") is None
    assert s.task_requester("g2", "job") is None
    s._db.execute("ALTER TABLE asked_requests DROP COLUMN sender")  # the old schema
    s.close()
    s = Store(path, db_key)
    assert s.task_requester("g1", "job") is None
    s.record_asked("g1", "m2", task_id="next", sender="bob", now=3)
    s.record_answered("g1", "next", "m2", 4)
    assert s.task_requester("g1", "next") == "bob"
    s.close()


def test_an_update_keeps_a_live_tasks_requester_past_the_hop_memory(
    tmp_path: Path, opened: Opener
) -> None:
    """Each update of a task this instance runs refreshes it and its
    request, until the task ends; then the hop memory forgets them."""
    s = opened(tmp_path / "t.sqlite3")
    for task, msg in (("live", "m1"), ("done", "m2")):
        s.record_asked("g1", msg, task_id=None, sender="alice", now=1)
        s.record_answered("g1", task, msg, 2)
    s.answered_asked("g1", "m2", "done", "TASK_STATE_COMPLETED", terminal=True)
    s.touch_task("g1", "live", 100)
    s.touch_task("g1", "done", 100)
    s.touch_task("g1", "unknown", 100)
    s.forget_hops(50)
    assert s.task_requester("g1", "live") == "alice"
    assert s.task_requester("g1", "done") is None
    s.close()


# -- per-adapter delivery (several adapters per group) ---------------------------


def test_existing_groups_follow_the_config_after_the_upgrade(
    tmp_path: Path, opened: Opener
) -> None:
    """A database from before per-group adapter lists: every group was bound
    to the adapter `default_adapter` named when it was created, and nothing
    else could set it. After the upgrade every group follows the config, and
    a message still pending goes to every adapter it delivers to."""
    db = tmp_path / "d.sqlite3"
    s = opened(db)
    s.add_group(group())
    s.record_inbox("ac:v0:bob", "m1", "g1", "pending", 5, delivery={"x": 1})
    s.add_event("g1", "member_joined", {}, 5, "ev-1")
    s.add_event("g1", "epoch_changed", {}, 5, "ev-2")
    s.mark_notified("ev-1")
    with s.tx() as raw:
        raw.execute("ALTER TABLE groups DROP COLUMN adapters")
        raw.execute("DROP TABLE inbox_acks")
        raw.execute("DROP TABLE event_acks")
    s.close()
    s = opened(db)
    g = s.group("g1")
    assert g is not None
    assert g.adapters is None
    for name in ("a2a", "webhook"):
        assert [r.msg_id for r in s.pending_deliveries("g1", adapter=name)] == ["m1"]
    # A notified event counts as notified to every adapter; the other to none.
    assert [e["event_id"] for e in s.unnotified_events()] == ["ev-2"]
    assert not s.event_marked("ev-2", "a2a")


def test_a_delivery_is_done_once_every_target_has_it(tmp_path: Path, opened: Opener) -> None:
    s = opened(tmp_path / "d.sqlite3")
    s.add_group(group())
    s.record_inbox("ac:v0:bob", "m1", "g1", "pending", 5, delivery={"x": 1})
    (row,) = s.pending_deliveries("g1")
    targets = ["a2a", "webhook"]
    assert not s.mark_delivered(row.seq, "a2a", targets)
    assert s.pending_deliveries("g1", adapter="a2a") == []
    assert [r.msg_id for r in s.pending_deliveries("g1", adapter="webhook")] == ["m1"]
    assert s.inbox_state("ac:v0:bob", "m1") == "pending"
    # The webhook leaves the group's list: what the others had is done.
    assert s.settle_deliveries("g1", ["a2a"]) == 1
    assert s.inbox_state("ac:v0:bob", "m1") == "done"
    assert s.pending_deliveries() == []
    s.record_inbox("ac:v0:bob", "m2", "g1", "pending", 6, delivery={"x": 2})
    (row,) = s.pending_deliveries("g1")
    assert s.settle_deliveries("g1", []) == 0, "no target: nothing is done"
    assert not s.mark_delivered(row.seq, "webhook", targets)
    assert s.mark_delivered(row.seq, "a2a", targets)
    assert s.inbox_state("ac:v0:bob", "m2") == "done"


def test_groups_pin_their_adapters(tmp_path: Path, opened: Opener) -> None:
    s = opened(tmp_path / "d.sqlite3")
    s.add_group(group())
    s.set_group_adapters("g1", ["webhook", "a2a"])
    g = s.group("g1")
    assert g is not None
    assert g.adapters == ["webhook", "a2a"]
    s.set_group_adapters("g1", None)
    g = s.group("g1")
    assert g is not None
    assert g.adapters is None


def test_events_are_notified_per_adapter(tmp_path: Path, opened: Opener) -> None:
    s = opened(tmp_path / "d.sqlite3")
    s.add_event("g1", "member_joined", {}, 5, "ev-1")
    s.mark_event("ev-1", "a2a")
    assert s.event_marked("ev-1", "a2a")
    assert not s.event_marked("ev-1", "webhook")
    assert not s.event_notified("ev-1")
    s.mark_notified("ev-1")
    assert s.event_notified("ev-1")
    assert s.unnotified_events() == []


def test_events_are_kept_for_their_retention_and_bounded(tmp_path: Path, opened: Opener) -> None:
    s = opened(tmp_path / "d.sqlite3")
    for n in range(6):
        s.add_event("g1", "member_joined", {}, 10 + n, f"ev-{n}")
    s.add_event("g1", "message_failed", {}, 1, "human-only", agent=False)
    for n in range(5):
        s.mark_notified(f"ev-{n}")
    # Older than the cutoff and handed over: gone. Not handed over yet, or
    # the human's and unread: kept.
    s.events_purge(before=13, keep=100)
    assert [e["event_id"] for e in s.events()] == ["ev-3", "ev-4", "ev-5", "human-only"]
    # Past the cap the oldest go, handed over or not; the agent's newest
    # number is kept, so its sequence never runs backwards.
    s.events_purge(before=0, keep=1)
    assert [e["event_id"] for e in s.events()] == ["ev-5", "human-only"]
    s.events_purge(before=100, keep=0)
    assert [e["event_id"] for e in s.events()] == ["ev-5"]
    s.add_event("g1", "member_joined", {}, 20, "ev-6")
    assert [e["seq"] for e in s.agent_events()] == [6, 7]


def test_the_restricted_tiers_events_have_their_own_sequence_and_purge(
    tmp_path: Path, opened: Opener
) -> None:
    s = opened(tmp_path / "d.sqlite3")
    for n in range(4):
        s.add_event("t1", "member_joined", {}, 10 + n, f"t-{n}", agent=False, restricted=True)
        s.add_event("g1", "member_joined", {}, 10 + n, f"a-{n}")
    assert [e["seq"] for e in s.restricted_events()] == [1, 2, 3, 4]
    assert [e["seq"] for e in s.agent_events()] == [1, 2, 3, 4]
    assert s.agent_visible("t-0")
    assert set(s.unnotified_groups()) == {"t1", "g1"}
    for n in range(4):
        s.mark_notified(f"t-{n}")
    # Handed over and old: gone, but the tier's newest number stays, so its
    # sequence never runs backwards; the highest one gone is kept.
    s.events_purge(before=100, keep=100)
    assert [e["event_id"] for e in s.restricted_events()] == ["t-3"]
    assert s.restricted_purged() == 3
    assert s.restricted_events(after=3)[0]["seq"] == 4


def test_human_only_events_stay_until_read_and_gaps_are_marked(
    tmp_path: Path, opened: Opener
) -> None:
    s = opened(tmp_path / "d.sqlite3")
    s.add_event("g1", "message_failed", {}, 1, "human-1", agent=False)
    s.add_event("g1", "member_joined", {}, 2, "agent-1")
    s.mark_notified("agent-1")
    s.add_event("g1", "message_held", {}, 3, "human-2", agent=False)
    s.add_event("g1", "member_joined", {}, 4, "agent-2")
    assert s.events_purged() == (0, 0)
    # Past retention, but the human hasn't read them: human-only events stay.
    s.events_purge(before=100, keep=100)
    assert [e["event_id"] for e in s.events()] == ["human-1", "human-2", "agent-2"]
    assert s.events_purged() == (2, 1)
    s.events_read(1)
    s.events_read(0)  # a cursor never moves back
    s.events_purge(before=100, keep=100)
    assert [e["event_id"] for e in s.events()] == ["human-2", "agent-2"]
    assert s.events_purged() == (2, 1)  # the highest gone, by each sequence
    s.events_read(3)
    s.events_purge(before=100, keep=100)
    assert [e["event_id"] for e in s.events()] == ["agent-2"]
    assert s.events_purged() == (3, 1)
    # The cap takes unread ones too.
    s.add_event("g1", "message_held", {}, 5, "human-3", agent=False)
    s.events_purge(before=0, keep=0)
    assert [e["event_id"] for e in s.events()] == ["agent-2"]
    assert s.events_purged() == (5, 1)


def test_attempts_are_counted_per_key_and_forgotten(tmp_path: Path, opened: Opener) -> None:
    db = tmp_path / "d.sqlite3"
    s = opened(db)
    assert [s.attempt("a", 10) for _ in range(3)] == [1, 2, 3]
    assert s.attempt("b", 20) == 1
    s.close()
    s = opened(db)
    assert s.attempt("a", 30) == 4  # across restarts
    s.attempts_purge(before=25)  # untouched since: gone
    assert s.attempt("b", 40) == 1
    assert s.attempt("a", 40) == 5
    assert s.attempt_count("a") == 5
    s.attempt_clear("a")
    assert (s.attempt_count("a"), s.attempt_count("never")) == (0, 0)


def _plans(s: Store, call: Callable[[], object]) -> list[list[str]]:
    """The query plans of the statements ``call`` runs: what SQLite reads
    for them (an index search or a scan, and a sort or not), which doesn't
    depend on the time they take."""
    seen: list[tuple[str, list[SqlParam]]] = []
    execute = s._db.execute

    def spy(sql: str, params: Sequence[SqlParam] = ()) -> Any:
        seen.append((sql, list(params)))
        return execute(sql, params)

    s._db.execute = spy  # type: ignore[method-assign]
    try:
        call()
    finally:
        s._db.execute = execute  # type: ignore[method-assign]
    return [
        [str(row[3]) for row in s._db._db.query("EXPLAIN QUERY PLAN " + sql, values)]
        for sql, values in seen
    ]


def test_a_wake_costs_the_same_however_much_is_pending(tmp_path: Path, opened: Opener) -> None:
    """With one adapter far behind, what a delivery wake reads (the next
    rows the healthy adapter has not taken, after the last it took, and the
    group's pending load) doesn't grow with what is pending: SQLite searches
    the (state, group_id, seq) index for the rows after ``last``, takes them
    in its order without a sort, and the plans are the same at either size.
    That is the plan, not a time, so it holds on a loaded machine too."""
    s = opened(tmp_path / "d.sqlite3")
    s.add_group(group())
    plans = {}
    seq = 0
    for n in (100, 3000):
        with s.tx():
            while seq < n:
                seq += 1
                s.record_inbox("ac:v0:bob", f"m{seq}", "g1", "pending", 5, delivery={"x": seq})
        last = 0
        for row in s.pending_deliveries("g1"):
            s.mark_delivered(row.seq, "a2a", ["a2a", "webhook"])
            last = row.seq

        def wake(last: int = last) -> None:
            assert s.pending_deliveries("g1", limit=100, adapter="a2a", after=last) == []
            assert s.pending_load("g1")[1] == 5

        plans[n] = _plans(s, wake)
    assert s.pending_load("g1")[0] > 0
    assert plans[100] == plans[3000]
    rows_query = plans[3000][0]
    assert any(
        "USING INDEX inbox_pending (state=? AND group_id=? AND seq>?)" in d for d in rows_query
    ), rows_query
    assert not any("TEMP B-TREE" in d or d.startswith("SCAN inbox") for d in rows_query), rows_query
    for plan in plans[3000][1:]:
        assert not any(d.startswith("SCAN") for d in plan), plan


# The query pending_deliveries ran before it was split by whether a group is
# given: the reference the new one has to agree with, row for row.
_OLD_PENDING_DELIVERIES = (
    "SELECT seq, sender, msg_id, group_id, delivery, state FROM inbox "
    "WHERE state = 'pending' AND (? IS NULL OR (group_id = ? AND delivery IS NOT NULL)) "
    "AND seq > ? AND (? IS NULL OR NOT EXISTS (SELECT 1 FROM inbox_acks a "
    "WHERE a.inbox_seq = inbox.seq AND a.adapter = ?)) "
    "ORDER BY seq LIMIT ?"
)


def test_pending_deliveries_returns_the_rows_the_old_query_did(
    tmp_path: Path, opened: Opener
) -> None:
    """Every way of asking (a group, a group with none, no group; an adapter
    or none; from a seq; with a limit) gets exactly the rows the old single
    query gave, over rows of every state, group, delivery and adapter ack."""
    s = opened(tmp_path / "d.sqlite3")
    for gid in ("g1", "g2"):
        s.add_group(group(gid))
    seqs = []
    for n, (gid, state, has_delivery) in enumerate(
        (g, st, d)
        for g in ("g1", "g2", None)
        for st in ("pending", "done", "dropped")
        for d in (True, False)
        for _ in range(2)
    ):
        s.record_inbox(
            "ac:v0:bob",
            f"m{n}",
            gid,
            state,
            5,
            delivery={"x": n} if has_delivery else None,
        )
        seqs.append(n + 1)
    # Some pending rows taken by one adapter, some by the other, some by both.
    taken = [r for r in s.pending_deliveries() if r.group_id is not None]
    for i, row in enumerate(taken):
        if i % 3 != 2:
            s.mark_delivered(row.seq, "a2a", ["a2a", "webhook"])
        if i % 3 != 0:
            s.mark_delivered(row.seq, "webhook", ["a2a", "webhook", "extra"])
    asked = 0
    for group_id in ("g1", "g2", "nobody", None):
        for adapter in (None, "a2a", "webhook", "extra"):
            for after in (0, seqs[3], seqs[-1], seqs[-1] + 10):
                for limit in (-1, 0, 1, 3, 100):
                    got = s.pending_deliveries(group_id, limit, adapter=adapter, after=after)
                    want = s._all(
                        _OLD_PENDING_DELIVERIES, group_id, group_id, after, adapter, adapter, limit
                    )
                    assert [(r.seq, r.sender, r.msg_id, r.group_id, r.state) for r in got] == [
                        (w[0], w[1], w[2], w[3], w[5]) for w in want
                    ], (group_id, adapter, after, limit)
                    asked += 1
    assert asked == 4 * 4 * 4 * 5
    # The data isn't trivially empty, and an adapter's acks do hide rows.
    every = s.pending_deliveries("g1")
    assert every
    assert len(s.pending_deliveries("g1", adapter="a2a")) < len(every)
    assert s.pending_deliveries("g1", adapter="extra") == every
    assert s.pending_deliveries(None)


def test_the_purge_keeps_a_human_revoke_while_its_group_is_known(
    tmp_path: Path, opened: Opener
) -> None:
    """A revoke is the human's decision about an identity in a group: its
    row outlives the audit retention, while the group is known, until the
    human lets the identity back. Other ended connections go as before."""
    store = opened(tmp_path / "d.sqlite3")
    store.add_group(group("g"))
    base = {"rule": "partners", "anchor": "pinned", "via": "join", "rule_hash": "h"}
    for gid, who, ending in (
        ("g", "ac:v0:bob", "revoked"),
        ("g", "ac:v0:carol", "lifetime"),
        ("gone", "ac:v0:bob", "revoked"),
    ):
        store.add_auto_connection(
            {**base, "group_id": gid, "identity": who, "request_id": gid + who, "approved_at": 1}
        )
        store.set_auto_ending(gid, who, ending)
        assert store.end_auto_connection(gid, who, 2)
    store.purge_auto_connections(3)
    assert list(store.auto_connections("g")) == ["ac:v0:bob"]
    assert store.auto_connections("gone") == {}
    store.forget_revoked("g", "ac:v0:bob")
    assert store.auto_connections("g") == {}


def test_a_rules_connection_never_replaces_one_that_hasnt_ended(
    tmp_path: Path, opened: Opener
) -> None:
    store = opened(tmp_path / "d.sqlite3")
    row = {
        "group_id": "g",
        "identity": "ac:v0:bob",
        "rule": "partners",
        "anchor": "pinned",
        "via": "join",
        "request_id": "r1",
        "rule_hash": "h",
        "approved_at": 1,
    }
    store.add_auto_connection(row)
    assert store.open_auto_connection("g", "ac:v0:bob")
    with pytest.raises(OpenConnectionError):
        store.add_auto_connection({**row, "rule": "other", "request_id": "r2"})
    assert store.auto_connections("g")["ac:v0:bob"]["request_id"] == "r1"
    assert store.end_auto_connection("g", "ac:v0:bob", 2)
    assert not store.open_auto_connection("g", "ac:v0:bob")
    store.add_auto_connection({**row, "rule": "other", "request_id": "r2"})
    assert store.auto_connections("g")["ac:v0:bob"]["rule"] == "other"


def test_deleting_a_groups_data_forgets_its_invites_and_join_history(
    tmp_path: Path, opened: Opener
) -> None:
    """A deleted group leaves none of its ended invites, their join
    requests or this instance's finished joins of it. An open or revoking
    invite stays until it is revoked at the relay (its secret goes first),
    a join in progress (no group yet) stays, and another group's rows stay."""
    s = opened(tmp_path / "d.sqlite3")
    statuses = ("open", "revoking", "revoked", "expired", "exhausted")
    for gid in ("g1", "g2"):
        for status in statuses:
            invite_id = f"{gid}-{status}"
            s.add_invite(invite_id, gid, 100, 5, 1, status=status)
            s.ledger_add(
                f"r-{invite_id}", f"kp-{invite_id}", 100, ledger="join", invite_id=invite_id
            )
        for state in ("joined", "failed"):
            s.add_join(f"j-{gid}-{state}", {"inviter_name": "x"}, "me", 1)
            s.finish_join(f"j-{gid}-{state}", state, gid)
    s.add_join("j-pending", {"inviter_name": "x"}, "me", 1)
    s.delete_group_data("g1")
    kept = {i["invite_id"] for status in statuses for i in s.invites(status)}
    assert kept == {"g1-open", "g1-revoking"} | {f"g2-{status}" for status in statuses}
    ledger = {r[0] for r in s._db.execute("SELECT invite_id FROM join_ledger")}
    assert ledger == kept
    assert s.join_status("j-g1-joined") is None
    assert s.join_status("j-g1-failed") is None
    assert s.join_status("j-g2-joined") == ("joined", "g2")
    assert s.join_status("j-pending") == ("pending", None)


def test_deleting_a_groups_data_forgets_its_succession_votes(
    tmp_path: Path, opened: Opener
) -> None:
    """The votes name the voter and both owners: they go with the group's
    data, not at their expiry. Another group's stay."""
    s = opened(tmp_path / "d.sqlite3")
    for gid in ("g1", "g2"):
        s.put_succession_vote(
            {
                "group_id": gid,
                "voter": "ac:v0:a",
                "old_owner": "ac:v0:o",
                "new_owner": "ac:v0:a",
                "round": 1,
                "seq": 1,
                "expires_at": 100,
                "vote": b"v",
                "received_at": 1,
            }
        )
    s.delete_group_data("g1")
    assert s.succession_votes("g1") == []
    assert len(s.succession_votes("g2")) == 1
