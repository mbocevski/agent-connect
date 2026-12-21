"""Settled inbox rows are kept only while the relay can redeliver their
message (its 7-day queue TTL, the hop memory's horizon): any member's
messages would otherwise grow the receiver's database for good. Pending and
held rows are never purged, nor one the relay still has to be acked for, nor
one a journal entry still pending relies on."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

import agentconnect_core as ac
from agentconnect.runtime.engine import HOP_MEMORY_SECS
from agentconnect_harness.cluster import Node

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]

pytestmark = pytest.mark.rust_wired

# The store's own rows, seeded and counted, and a stand-in core client: the
# Python daemon's. The Rust store purges the same rows by the same rules,
# the journal's keys and a journal that can't be read included, checked
# against the Python's in runtime/tests/retention_vectors.rs
# (settled_inbox_rows_are_purged_as_the_python_purges_them).
PYTHON_STORE = pytest.mark.hosts("daemon", "embedded")


def rows(node: Node) -> dict[str, int]:
    return dict(node.daemon.store._all("SELECT state, COUNT(*) FROM inbox GROUP BY state"))


async def trim(node: Node) -> None:
    node.daemon._trimmed_at = -HOP_MEMORY_SECS  # the next expire() trims
    await node.daemon.expire()


@PYTHON_STORE
async def test_settled_inbox_rows_go_after_the_horizon(
    group: GroupFixture, advance: Advance
) -> None:
    (a, b), gid = await group(2)
    for i in range(5):
        a.daemon.send_message(gid, {"text": f"m{i}"})
    assert await b.wait_texts(gid, 5)
    await b.idle()
    store = b.daemon.store
    old = b.daemon.now()
    for seq, state in enumerate(("pending", "held"), start=1):
        store.record_inbox(
            "box", f"kept-{seq}", gid, state, old, delivery={"inner": {"kind": "a2a.message"}}
        )
    # Settled, but its relay copy isn't acked yet: kept until it is.
    store.record_inbox("box", "unacked", gid, "done", old)
    store.mark_unacked("box", "unacked")
    before = rows(b)
    assert before["done"] >= 5
    # Inside the horizon nothing goes.
    await advance(HOP_MEMORY_SECS - 60)
    await trim(b)
    assert rows(b) == before
    await advance(120)
    await trim(b)
    after = rows(b)
    assert after == {"pending": 1, "held": 1, "done": 1}
    assert store.inbox_state("box", "unacked") == "done"
    acks = store._one(
        "SELECT COUNT(*) FROM inbox_acks a LEFT JOIN inbox i ON i.seq = a.inbox_seq "
        "WHERE i.seq IS NULL"
    )
    assert acks is not None
    assert acks[0] == 0


async def test_a_redelivery_inside_the_horizon_is_still_deduplicated(
    group: GroupFixture, advance: Advance
) -> None:
    """Just inside the horizon, the settled row is still there to tell a
    copy the relay delivers again from a new message: the copy is delivered
    no second time. The receiver's housekeeping, the trim with it, runs
    before the copy is handled."""
    (a, b), gid = await group(2)
    await a.send(gid, {"text": "once"})
    assert await b.wait_texts(gid, 1) == ["once"]
    frame = json.loads(json.dumps(b.proxy.last_delivered("application")))
    await advance(HOP_MEMORY_SECS - 3600)
    await b.proxy.inject(frame)
    # A message sent after the copy is handled after it: once it is in, so
    # is whatever the copy did.
    await a.send(gid, {"text": "after"})
    assert await b.wait_texts(gid, 2) == ["once", "after"]
    assert b.adapter.texts(gid) == ["once", "after"]


@PYTHON_STORE
async def test_a_row_a_pending_journal_entry_relies_on_is_kept(
    group: GroupFixture, advance: Advance
) -> None:
    """A row recorded, its journal entry not yet consumed (a crash between
    the two): the replay reads the row to know it is recorded already."""
    (a, b), gid = await group(2)
    a.daemon.send_message(gid, {"text": "x"})
    assert await b.wait_texts(gid, 1) == ["x"]
    env = b.proxy.last_delivered("application")["env"]
    sender, msg_id = env["sender"], env["msg_id"]
    real = b.daemon.client

    class Pending:
        """The core's client, with this message's entry still pending."""

        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        def journal_pending(self) -> list[dict[str, Any]]:
            return [*real.journal_pending(), {"key": f"{sender}/{msg_id}"}]

    b.daemon.client = Pending()  # ty: ignore[invalid-assignment]
    await advance(HOP_MEMORY_SECS + 60)
    await trim(b)
    assert b.daemon.store.inbox_state(sender, msg_id) == "done"
    b.daemon.client = real
    await trim(b)
    assert b.daemon.store.inbox_state(sender, msg_id) is None


@PYTHON_STORE
async def test_nothing_is_purged_when_the_journal_cant_be_read(
    group: GroupFixture, advance: Advance
) -> None:
    """Which rows a pending journal entry needs comes from the journal: if
    it can't be read, the pass purges no inbox row rather than all of them."""
    (a, b), gid = await group(2)
    a.daemon.send_message(gid, {"text": "x"})
    assert await b.wait_texts(gid, 1) == ["x"]
    env = b.proxy.last_delivered("application")["env"]
    real = b.daemon.client

    class Unreadable:
        """The core's client, its journal failing to read."""

        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        def journal_pending(self) -> list[dict[str, Any]]:
            msg = "the core panicked"
            raise ac.CoreError(msg)

    b.daemon.client = Unreadable()  # ty: ignore[invalid-assignment]
    await advance(HOP_MEMORY_SECS + 60)
    await trim(b)
    assert b.daemon.store.inbox_state(env["sender"], env["msg_id"]) == "done"
    b.daemon.client = real
    await trim(b)
    assert b.daemon.store.inbox_state(env["sender"], env["msg_id"]) is None
