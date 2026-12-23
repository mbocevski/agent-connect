"""Crash consistency (ADR-004) of what only the Python daemon has: what an
older daemon left in the journal, and steps the daemon is stopped at from
the inside. The steps both runtimes have are in ``test_crash_steps.py`` and
``test_crash_recovery.py``."""

from __future__ import annotations

import asyncio
import base64
import json
from collections import deque
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any

import pytest

from agentconnect.failpoints import SimulatedCrash
from agentconnect.runtime import engine as engine_mod
from agentconnect_harness.cluster import WAIT, Cluster, Node, status
from agentconnect_harness.proxy import RelayProxy

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]
Proxy = Callable[[Node], RelayProxy]
Cut = Callable[[Node], Awaitable[None]]


def raw(gid: str) -> bytes:
    return base64.urlsafe_b64decode(gid + "=" * (-len(gid) % 4))


async def until(predicate: Callable[[], bool]) -> None:
    """Poll (yielding to the loop) until ``predicate`` holds: a crashed
    worker announces nothing, so the daemon's change pulses can't be used."""

    async def loop() -> None:
        while not predicate():  # noqa: ASYNC110 - nothing to wait on after a crash
            await asyncio.sleep(0.001)

    await asyncio.wait_for(loop(), WAIT)


async def recover(node: Node, advance: Advance, mode: str, fired: Callable[[], bool]) -> None:
    """Wait for the failpoint, then restart the node (crash, panic) or let
    the daemon's retry run (raise, error)."""
    await until(fired)
    if mode in ("crash", "panic"):
        await node.restart()
        return
    await until(lambda: node.clock.sleepers > 0)
    await advance(300)


def daemon_point(node: Node, point: str, mode: str) -> Callable[[], bool]:
    node.daemon.failpoints.arm(point, "crash" if mode == "crash" else "raise")
    return lambda: point in node.daemon.failpoints.fired


def events(node: Node, kind: str) -> list[dict[str, object]]:
    return [e["data"] for e in node.daemon.store.events() if e["type"] == kind]


async def settled(nodes: list[Node], gid: str) -> None:
    """Every node at the same epoch and SAS, nothing left in a journal.

    A commit still in flight (a removal, a rebuilt intent) can move one node
    on while the others are being checked, so this repeats until the epochs
    are still equal after every node went idle."""

    def epochs() -> set[int]:
        return {n.daemon.client.epoch(raw(gid)) for n in nodes}

    for _ in range(10):
        await until(lambda: len(epochs()) == 1)
        for n in nodes:
            await n.wait(lambda n=n: n.epoch(gid) == n.daemon.client.epoch(raw(gid)))
            await n.idle()
            await until(lambda n=n: n.daemon.client.journal_pending() == [])
        if len(epochs()) == 1:
            break
    assert len(epochs()) == 1
    assert len({n.state(gid) for n in nodes}) == 1
    for n in nodes:
        assert not n.daemon.group_info(gid)["out_of_sync"]


async def exactly(node: Node, gid: str, texts: list[str]) -> None:
    await node.adapter.wait_for(lambda: len(node.adapter.texts(gid)) >= len(texts), WAIT)
    await node.idle()
    assert node.adapter.texts(gid) == texts


async def test_a_welcome_journalled_by_an_older_daemon_joins_once(
    cluster: Cluster,
    group: GroupFixture,
    advance: Advance,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A daemon from before Welcomes had a key space of their own (SPEC 7.1)
    journalled the join under the envelope's sender alone, then crashed.
    This one finishes that entry under its old key, once."""
    (a,), gid = await group(1)
    c = await cluster.node("c")
    with monkeypatch.context() as old:
        old.setattr(engine_mod, "inbox_sender", lambda env: str(env.get("sender")))
        fired = daemon_point(c, "welcome.after_core", "crash")
        invite = await a.daemon.create_invite(gid)
        await c.daemon.accept_invite(invite["url"])
        await until(fired)
        (entry,) = c.daemon.client.journal_pending()
        assert not str(entry["key"]).startswith("welcome:")
    await recover(c, advance, "crash", fired)
    await until(lambda: status(c, gid) == "active")
    await settled([a, c], gid)
    assert len(events(c, "joined")) == 1
    assert c.daemon.client.journal_pending() == []
    a.daemon.send_message(gid, {"text": "welcome"})
    await exactly(c, gid, ["welcome"])


@pytest.mark.hosts("daemon")
@pytest.mark.parametrize("mode", ["crash", "raise"])
async def test_a_removal_replayed_from_an_older_daemons_journal_is_the_leave(
    group: GroupFixture,
    advance: Advance,
    malicious_relay: Proxy,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    """A journal entry written by a daemon from before the core reported
    leaves (no marker in its context) may hold a summary whose `left` reads
    back empty: a leaving instance reports a leave, whether the entry is
    replayed after a restart (crash) or the frame is processed again and the
    core hands back the journalled event (raise)."""
    (a, b, c), gid = await group(3)
    for n in (a, b):
        malicious_relay(n).drop_deliveries(lambda env: env.get("kind") == "proposal")
    await c.daemon.leave(gid)
    await c.idle()

    def older(
        env: dict[str, Any],
        *,
        from_relay: bool,
        invite_id: str | None = None,
        knock_id: str | None = None,
    ) -> bytes:
        ctx = json.loads(real(env, from_relay=from_relay, invite_id=invite_id, knock_id=knock_id))
        del ctx[engine_mod.SUMMARY_REPORTS_LEAVES]
        return engine_mod.canonical(ctx)

    real = engine_mod.journal_context
    monkeypatch.setattr(engine_mod, "journal_context", older)
    fired = daemon_point(c, "receive.after_core", mode)
    a.daemon.remove_member(gid, c.me)
    await until(fired)
    monkeypatch.setattr(engine_mod, "journal_context", real)
    await recover(c, advance, mode, fired)
    await until(lambda: status(c, gid) == "left")
    assert [e["confirmed"] for e in events(c, "left")] == [True]
    assert events(c, "removed") == []


# -- floor control (docs/groups.md#floor-control) ---------------------------------------------


def holder_of(node: Node, gid: str) -> str | None:
    floor = node.daemon.group_info(gid)["floor"]
    return None if floor["holder"] is None else str(floor["holder"])


async def moderated_by(nodes: list[Node], gid: str, moderator: Node) -> None:
    owner = nodes[0]
    changes = {"floor": "moderated", "floor_moderator": moderator.me}
    assert owner.daemon.change_policy(gid, changes) == "committing"
    await settled(nodes, gid)


async def _floor_of(node: Node, gid: str) -> dict[str, Any]:
    row = node.daemon.store.floor(gid)
    assert row is not None
    return row[1]


class HeldInbound:
    """Holds a node's inbound worker at the next delivery until released: a
    frame the relay delivered then waits in the queue, unread."""

    def __init__(self, node: Node) -> None:
        self.release = asyncio.Event()
        self.holding = True
        real = node.daemon._process_frame

        async def process(frame: dict[str, Any], backoff: Any) -> None:
            if self.holding and frame.get("t") == "deliver":
                await self.release.wait()
            await real(frame, backoff)

        node.daemon._process_frame = process

    def let_go(self) -> None:
        self.holding = False
        self.release.set()


@pytest.mark.hosts("daemon")
async def test_a_crash_while_an_own_commit_waits_for_earlier_frames_recovers(
    group: GroupFixture, advance: Advance
) -> None:
    (a, b, c), gid = await group(3)
    epoch = a.epoch(gid)
    fired = daemon_point(a, "confirm.waiting", "crash")
    HeldInbound(a)
    b.daemon.send_message(gid, {"text": "m"})
    await until(lambda: a.daemon._frames_in > a.daemon._frames_done)
    assert a.daemon.change_policy(gid, {"max_agent_turns": 10}) == "committing"
    await recover(a, advance, "crash", fired)
    await settled([a, b, c], gid)
    assert a.epoch(gid) == epoch + 1
    assert [e["epoch"] for e in events(a, "epoch_changed")].count(epoch + 1) == 1
    await exactly(a, gid, ["m"])


@pytest.mark.hosts("daemon")
async def test_a_commit_that_waits_too_long_for_earlier_frames_is_tried_again(
    group: GroupFixture, advance: Advance, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the frames aren't all handled in time the row is a transient failure
    and runs again: nothing is merged out of order, and nothing is lost."""
    (a, b, c), gid = await group(3)
    held = HeldInbound(a)
    b.daemon.send_message(gid, {"text": "m"})
    await until(lambda: a.daemon._frames_in > a.daemon._frames_done)
    monkeypatch.setattr(engine_mod, "CONFIRM_WAIT_SECS", 0.05)  # real seconds: the wait's guard
    assert a.daemon.change_policy(gid, {"max_agent_turns": 10}) == "committing"
    await until(lambda: a.daemon.confirms_waiting > 0)
    await until(lambda: a.daemon.confirms_waiting == 0)  # timed out, postponed
    held.let_go()
    await until(lambda: a.clock.sleepers > 0)
    await advance(300)  # the row's backoff
    await settled([a, b, c], gid)
    await exactly(a, gid, ["m"])


async def test_a_frame_that_fails_still_counts_as_handled_for_an_own_commit() -> None:
    """An own commit waits for the frames queued before its answer; one whose
    handling raised is no longer being handled, so it can't be waited for."""
    engine = object.__new__(engine_mod.Engine)
    engine.options = SimpleNamespace(backoff_rng=None)  # ty: ignore[invalid-assignment]
    engine._frames = asyncio.Queue()
    engine._followups = deque()
    engine._frames_done = 0
    engine._pulse = lambda: None

    async def housekeeping() -> None:
        return None

    async def failing(_frame: dict[str, Any], _backoff: Any) -> None:
        raise RuntimeError("the frame failed")

    engine._housekeeping = housekeeping
    engine._process_frame = failing  # ty: ignore[invalid-assignment]
    engine._frames.put_nowait({"t": "deliver"})
    with pytest.raises(RuntimeError):
        await engine._inbound()
    assert engine._frames_done == 1


@pytest.mark.hosts("daemon")
async def test_a_failed_grant_is_taken_back_with_its_row_after_a_crash(group: GroupFixture) -> None:
    """The row of b's refused grant is marked failed and the grant taken
    back in one transaction: a crash in between leaves both as they were,
    so b sends it again after the restart and every member agrees. Old
    epochs then fold away as usual."""
    (a, b, c), gid = await group(3)
    await moderated_by([a, b, c], gid, b)
    b.daemon.grant_floor(gid, a.me)
    await until(lambda: holder_of(a, gid) == holder_of(b, gid) == holder_of(c, gid) == a.me)
    fired: list[str] = []

    def crashing(_group_id: str, msg_id: str) -> None:
        fired.append(msg_id)
        raise SimulatedCrash

    b.daemon.floor.unsent = crashing  # ty: ignore[invalid-assignment]
    b.proxy.fail_next("send", "not_member", kind="application")
    b.daemon.grant_floor(gid, c.me)
    await until(lambda: bool(fired))
    await b.restart()
    await b.connected()
    for turns in (10, 11, 12):
        assert a.daemon.change_policy(gid, {"max_agent_turns": turns}) == "committing"
        await until(lambda: a.daemon.store.outbox() == [])
    await settled([a, b, c], gid)
    assert {holder_of(n, gid) for n in (a, b, c)} == {c.me}
    state = await _floor_of(b, gid)
    assert state["pending"] == {}
    epoch = b.epoch(gid)
    assert sorted(int(e) for e in state["facts"]) == [epoch - 1, epoch]


@pytest.mark.hosts("daemon")
async def test_a_pending_grant_whose_send_failed_is_taken_back_at_start(
    group: GroupFixture,
) -> None:
    """A database an earlier build left with a failed row and its grant
    still pending: at start the grant is taken back, and old epochs fold."""
    (a, b, c), gid = await group(3)
    await moderated_by([a, b, c], gid, b)
    b.daemon.grant_floor(gid, a.me)
    await until(lambda: holder_of(a, gid) == holder_of(b, gid) == holder_of(c, gid) == a.me)
    b.daemon.floor.unsent = lambda _gid, _msg_id: None  # ty: ignore[invalid-assignment]
    b.proxy.fail_next("send", "not_member", kind="application")
    b.daemon.grant_floor(gid, c.me)
    await until(lambda: bool(b.adapter.of_type("send_failed")))
    assert holder_of(b, gid) == c.me  # the earlier build's state
    await b.restart()
    await b.connected()
    assert holder_of(b, gid) == a.me
    for turns in (10, 11, 12):
        assert a.daemon.change_policy(gid, {"max_agent_turns": turns}) == "committing"
        await until(lambda: a.daemon.store.outbox() == [])
    await settled([a, b, c], gid)
    assert {holder_of(n, gid) for n in (a, b, c)} == {a.me}
    state = await _floor_of(b, gid)
    assert state["pending"] == {}
    epoch = b.epoch(gid)
    assert sorted(int(e) for e in state["facts"]) == [epoch - 1, epoch]
