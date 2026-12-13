"""A decided held message's content leaves the store's write-ahead log at
the decision, not at the next retention pass: an idle daemon may not run
that pass for a long time (it runs before an inbound frame or on a
reconnect). Each way a hold is decided checkpoints once its transaction
has committed, and a checkpoint that fails never undoes the decision."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from agentconnect_harness.cluster import Node

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]


def _watch(node: Node, hold_id: str) -> list[tuple[bool, str | None]]:
    """Each checkpoint call of a decision: whether it ran inside a
    transaction, and the hold's status then (its decision is committed by
    that point). The retention pass, which checkpoints too and may run
    whenever the clock moves, is held off, so every call counted is a
    decision's."""

    def no_pass(now: int) -> None:
        del now

    node.daemon._trim_tables = no_pass  # type: ignore[method-assign]
    store = node.daemon.store
    calls: list[tuple[bool, str | None]] = []
    real = store.checkpoint

    def counting() -> bool:
        item = store.held(hold_id)
        calls.append((store.in_transaction, None if item is None else str(item["status"])))
        return real()

    store.checkpoint = counting  # type: ignore[method-assign]
    return calls


async def _held_send(group: GroupFixture, ttl: int = 3600) -> tuple[Node, str]:
    (a, _b), gid = await group(2)
    a.daemon.update_safety(gid, {"require_approval": "outbound", "approval_ttl_secs": ttl})
    a.daemon.send_message(gid, {"text": "held"})
    await a.wait(lambda: bool(a.daemon.held_messages()))
    (item,) = a.daemon.held_messages()
    return a, str(item["hold_id"])


@pytest.mark.parametrize("cluster", ["daemon"], indirect=True)
async def test_an_approval_empties_the_log_at_once(group: GroupFixture) -> None:
    a, hold_id = await _held_send(group)
    calls = _watch(a, hold_id)
    a.daemon.approve_message(hold_id)
    assert calls == [(False, "approved")]


@pytest.mark.parametrize("cluster", ["daemon"], indirect=True)
async def test_a_rejection_empties_the_log_at_once(group: GroupFixture) -> None:
    a, hold_id = await _held_send(group)
    calls = _watch(a, hold_id)
    await a.daemon.reject_message(hold_id)
    assert calls == [(False, "rejected")]


@pytest.mark.parametrize("cluster", ["daemon"], indirect=True)
async def test_an_expiry_on_an_idle_daemon_empties_the_log(
    group: GroupFixture, advance: Advance
) -> None:
    a, hold_id = await _held_send(group, ttl=60)
    calls = _watch(a, hold_id)
    # No frame arrives and nothing reconnects: only the hold's own timer.
    await advance(61)
    await a.wait(lambda: bool(calls))
    assert calls == [(False, "expired")]


@pytest.mark.parametrize("cluster", ["daemon"], indirect=True)
async def test_a_withdrawn_send_empties_the_log(group: GroupFixture) -> None:
    a, hold_id = await _held_send(group)
    calls = _watch(a, hold_id)
    await a.daemon.withdraw_send(hold_id)
    assert calls == [(False, "cancelled")]


@pytest.mark.parametrize("cluster", ["daemon"], indirect=True)
async def test_a_removal_empties_the_log_once_its_entry_commits(group: GroupFixture) -> None:
    """The group's holds are dropped inside the removal's journal entry:
    the checkpoint waits for that transaction to commit."""
    (a, b), gid = await group(2)
    b.daemon.update_safety(gid, {"require_approval": "outbound"})
    b.daemon.send_message(gid, {"text": "held"})
    await b.wait(lambda: bool(b.daemon.held_messages()))
    (item,) = b.daemon.held_messages()
    calls = _watch(b, str(item["hold_id"]))
    a.daemon.remove_member(gid, b.me)
    await b.wait(lambda: bool(calls))
    assert calls
    assert not any(in_tx for in_tx, _status in calls)


@pytest.mark.parametrize("cluster", ["daemon"], indirect=True)
async def test_a_failing_checkpoint_never_undoes_the_decision(group: GroupFixture) -> None:
    a, hold_id = await _held_send(group)

    def failing() -> bool:
        raise RuntimeError

    a.daemon.store.checkpoint = failing  # type: ignore[method-assign]
    out = a.daemon.approve_message(hold_id)
    assert out["status"] == "approved"
    item = a.daemon.store.held(hold_id)
    assert item is not None
    assert item["status"] == "approved"
