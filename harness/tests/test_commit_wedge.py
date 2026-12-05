"""A relay epoch that passed every member (SPEC 7.1, 8.3): a ``commit``
envelope that holds no commit, or a winning commit that never comes, marks the
group out of sync instead of leaving every later commit to be refused for
ever."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect.runtime.engine import NO_WINNER_LIMIT, REBUILD_WAIT_SECS, no_winner_key
from agentconnect_harness.cluster import WAIT, Node
from agentconnect_harness.proxy import Frame, RelayProxy

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]
Proxy = Callable[[Node], RelayProxy]


def reason(node: Node, gid: str) -> str | None:
    found = node.daemon.group_info(gid)["out_of_sync_reason"]
    return None if found is None else str(found)


def missed(node: Node, gid: str) -> int:
    return int(node.daemon.store.kv_get(no_winner_key(gid)) or "0")


async def rounds(node: Node, advance: Advance, done: Callable[[], bool]) -> None:
    """Let the waits for a winning commit run out until ``done``."""
    for _ in range(200):
        await node.wait(lambda: done() or node.clock.sleepers > 0)
        if done():
            return
        await advance(REBUILD_WAIT_SECS + 1)
    assert done()


def as_commit(sent: list[str]) -> Callable[[Frame], list[Frame]]:
    """A member's own software labelling its next message ``commit``."""

    def relabel(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if not sent and frame.get("t") == "send" and env.get("kind") == "application":
            sent.append(env["msg_id"])
            return [{**frame, "env": {**env, "kind": "commit", "routing": {}}}]
        return [frame]

    return relabel


async def test_a_message_sent_as_a_commit_puts_the_others_out_of_sync(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    """The relay takes it as a commit and moves on; nobody can merge it."""
    (a, b, c), gid = await group(3)
    sent: list[str] = []
    malicious_relay(b).client_filters.append(as_commit(sent))
    epoch = a.epoch(gid)
    b.daemon.send_message(gid, {"text": "not a commit"})
    for node in (a, c):
        await node.wait(lambda node=node: reason(node, gid) is not None)
        assert reason(node, gid) == "kind_mismatch"
        (alert,) = node.adapter.of_type("relay_misbehaviour")
        assert alert.data["reason"] == "kind_mismatch"
        assert node.epoch(gid) == epoch
    # A commit asked for now fails; none waits and loops.
    a.daemon.update(gid)
    await a.wait(lambda: not a.daemon.store.outbox())
    assert a.epoch(gid) == epoch


async def test_old_traffic_relabelled_as_a_commit_only_raises_the_alert(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)
    a.daemon.send_message(gid, {"text": "old"})
    await b.wait_texts(gid, 1)
    proxy = malicious_relay(b)
    old = proxy.last_delivered("application")
    epoch = a.epoch(gid)
    a.daemon.update(gid)
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    env = {**old["env"], "kind": "commit", "routing": {}, "msg_id": "C" * 22}
    await proxy.replay({**old, "env": env})
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("relay_misbehaviour")))
    assert reason(b, gid) is None
    a.daemon.send_message(gid, {"text": "still here"})
    assert await b.wait_texts(gid, 2) == ["old", "still here"]


async def test_a_commit_no_winner_ever_comes_for_puts_the_group_out_of_sync(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance
) -> None:
    """The relay withholds a commit, says only application messages were
    lost, and the group stays silent: the first commit of the member left
    behind is refused with no winner, and after a few rounds it knows."""
    (a, b), gid = await group(2)
    proxy = malicious_relay(b)
    proxy.drop_deliveries(lambda env: env.get("kind") == "commit")
    epoch = b.epoch(gid)
    a.daemon.update(gid)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    await proxy.inject(
        {
            "t": "queue_overflow",
            "group_id": gid,
            "msg_id": "A" * 22,
            "epoch": epoch,
            "lost": "application",
        }
    )
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("application_gap")))
    b.daemon.update(gid)
    await rounds(b, advance, lambda: reason(b, gid) is not None)
    assert reason(b, gid) == "no_winning_commit"
    assert missed(b, gid) == NO_WINNER_LIMIT
    await b.wait(lambda: not b.daemon.store.outbox())
    assert b.epoch(gid) == epoch


async def test_refusals_short_of_the_bound_are_forgotten_once_the_group_moves(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance
) -> None:
    (a, b), gid = await group(2)
    malicious_relay(a).fail_next("send", "epoch_conflict", kind="commit", times=NO_WINNER_LIMIT - 1)
    epoch = a.epoch(gid)
    a.daemon.update(gid)
    await rounds(a, advance, lambda: a.epoch(gid) == epoch + 1)
    assert reason(a, gid) is None
    assert a.daemon.store.kv_get(no_winner_key(gid)) is None
    await b.wait(lambda: b.epoch(gid) == epoch + 1)


async def test_the_count_survives_a_restart(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance
) -> None:
    (a, _b), gid = await group(2)
    malicious_relay(a).fail_next("send", "epoch_conflict", kind="commit", times=10)
    a.daemon.update(gid)
    await rounds(a, advance, lambda: missed(a, gid) == NO_WINNER_LIMIT - 1)
    await a.restart()
    assert missed(a, gid) == NO_WINNER_LIMIT - 1
    await rounds(a, advance, lambda: reason(a, gid) is not None)
    assert reason(a, gid) == "no_winning_commit"


async def test_a_wait_spent_cut_off_from_the_relay_doesnt_count(
    group: GroupFixture,
    malicious_relay: Proxy,
    advance: Advance,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (a, b), gid = await group(2)
    waiting, counted = asyncio.Event(), asyncio.Event()
    wait_for_winner = a.daemon._await_epoch
    count = a.daemon._count_missing_winner

    async def waits(group_id: str, built_epoch: int) -> None:
        waiting.set()
        await wait_for_winner(group_id, built_epoch)

    async def counts(group_id: str, built_epoch: int) -> None:
        await count(group_id, built_epoch)
        counted.set()

    monkeypatch.setattr(a.daemon, "_await_epoch", waits)
    monkeypatch.setattr(a.daemon, "_count_missing_winner", counts)
    malicious_relay(a).fail_next("send", "epoch_conflict", kind="commit")
    epoch = a.epoch(gid)
    a.daemon.update(gid)
    await asyncio.wait_for(waiting.wait(), WAIT)
    await a.proxy.cut()  # partitioned until healed
    await a.wait(lambda: not a.daemon.link.connected)
    await rounds(a, advance, counted.is_set)
    assert missed(a, gid) == 0
    a.proxy.heal()
    await rounds(a, advance, lambda: a.epoch(gid) == epoch + 1)
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    assert reason(a, gid) is None
