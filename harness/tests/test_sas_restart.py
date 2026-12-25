"""SAS runs across a restart (SPEC 11.3, "Commitments before the run"): the
peer's human started first, and the daemon that holds the peer's commitment
restarts before its own human starts, or before it answered."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import Node, advance_until
from agentconnect_harness.limits import APP_HOLD_SECS, SAS_RUN_TIMEOUT_SECS

from .test_sas_runs import act, committed, ended, last, moved_on, sent_out, start, view

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]
Cut = Callable[[Node], Awaitable[None]]
Frame = dict[str, Any]


async def started(node: Node, gid: str, peer: Node) -> str:
    return str((await start(node, gid, peer.me))["run"])


async def both_done(gid: str, *sides: tuple[Node, str]) -> None:
    """Both runs show the same code, and nobody was warned."""
    seen = [await ended(node, gid, run_id) for node, run_id in sides]
    assert [(v["state"], v["reason"], v["warnings"]) for v in seen] == [("done", None, 0)] * 2
    assert seen[0]["sas"] == seen[1]["sas"]


class Queue:
    """What the relay had queued for ``node``, kept back with the ``drained``
    that ends it, and what the node sends meanwhile."""

    def __init__(self, node: Node, *, only_the_end: bool = False) -> None:
        self.node = node
        self.kept: list[Frame] = []
        self.sent: list[Frame] = []
        self._kinds = {"drained"} if only_the_end else {"deliver", "drained"}
        self._on = True
        node.proxy.server_filters.append(self._keep)
        node.proxy.client_filters.append(self._see)

    def _keep(self, frame: Frame) -> list[Frame]:
        if self._on and frame.get("t") in self._kinds:
            self.kept.append(frame)
            return []
        return [frame]

    def _see(self, frame: Frame) -> list[Frame]:
        if (frame.get("env") or {}).get("kind") == "application":
            self.sent.append(frame)
        return [frame]

    @property
    def ended(self) -> bool:
        return any(f.get("t") == "drained" for f in self.kept)

    async def release(self) -> None:
        self._on = False
        for frame in self.kept:
            await self.node.proxy.inject(frame)


async def partition_stopped(node: Node) -> None:
    """Refuse the connections of a node that isn't running."""
    await node.proxy.wait_no_sessions()
    await node.proxy.cut()


async def test_a_restart_keeps_the_commitment_the_peer_sent(group: GroupFixture) -> None:
    (a, b), gid = await group(2)
    run_b = await sent_out(b, gid, a)
    for _ in range(2):
        await a.restart()
        await a.connected()
    await both_done(gid, (a, await started(a, gid, b)), (b, run_b))


async def test_a_restart_between_the_pairing_and_the_reveal(
    group: GroupFixture, advance: Advance, partition: Cut
) -> None:
    """Offline, a's run pairs with b's commitment and can't answer it. The
    restart ends the run, and the next one answers."""
    (a, b), gid = await group(2)
    run_b = await sent_out(b, gid, a)
    await partition(a)
    first = await started(a, gid, b)
    assert view(a, gid, first)["state"] == "exchanging"
    await a.stop()
    await a.start(offline=True)
    run_a = await started(a, gid, b)
    assert view(a, gid, run_a)["state"] == "exchanging"
    a.proxy.heal()
    await advance_until(advance, 1, lambda: view(a, gid, run_a)["state"] != "exchanging")
    await both_done(gid, (a, run_a), (b, run_b))


@pytest.mark.parametrize("ends", ["cancel", "commit"])
async def test_what_ended_the_commitment_meanwhile_counts_first(
    group: GroupFixture, advance: Advance, ends: str
) -> None:
    """While a is down, b gives its run up or commits. a's human starts before
    a is back online, so its run pairs with what a held. a sends nothing of
    the run until it has handled what the relay had queued, so it never
    answers a run that is over, and nobody is warned."""
    (b, a), gid = await group(2)  # b owns the group, so it may commit
    run_b = await sent_out(b, gid, a)
    await a.stop()
    await partition_stopped(a)
    epoch = b.epoch(gid)
    if ends == "cancel":
        await act(b, gid, run_b, "cancel")
    else:
        await committed(b, gid)
        await moved_on([b], gid, epoch)
    await b.idle()
    await a.start(offline=True)
    run_a = await started(a, gid, b)
    assert view(a, gid, run_a)["state"] == "exchanging"
    queue = Queue(a)
    a.proxy.heal()
    await advance_until(advance, 1, lambda: queue.ended)
    await a.connected()  # signed in: the step below is longer than a sign-in may take
    await advance(APP_HOLD_SECS / 2)
    assert a.outbox_queued > 0
    assert not queue.sent, "the run's messages wait for the relay's queue"
    await queue.release()
    seen = await ended(a, gid, run_a)
    if ends == "cancel":
        assert (seen["reason"], seen["warnings"]) == ("peer_cancelled", 0)
    else:
        assert (seen["reason"], seen["warnings"]) == ("epoch_changed", 0)
        seen_a, seen_b = await last(a, gid, run_a), await last(b, gid, run_b)
        assert seen_a["state"] == seen_b["state"] == "done"
        assert seen_a["sas"] == seen_b["sas"]
        assert seen_a["warnings"] == seen_b["warnings"] == 0


async def test_a_commitment_the_peer_revealed_is_spent(group: GroupFixture) -> None:
    """a's commitment reached b, which revealed, but a restarts before it hears
    that the relay took it. b's run can only end in a warning. b's commitment is
    spent, so a's next run waits for b to start again, and then both are done."""
    (a, b), gid = await group(2)
    run_b = await sent_out(b, gid, a)
    lost: list[str] = []
    losing = True

    def lose(frame: Frame) -> list[Frame]:
        if losing and frame.get("t") in {"accepted", "deliver"}:
            lost.append(str(frame["t"]))
            return []
        return [frame]

    a.proxy.server_filters.append(lose)
    await started(a, gid, b)
    await a.wait(lambda: {"accepted", "deliver"} <= set(lost))  # b's reveal is out
    await a.stop()
    losing = False
    await a.start()
    await a.idle()
    # b's reveal came before b's next message.
    await b.send(gid, {"text": "after the reveal"})
    await a.wait_texts(gid, 1)
    run_a = await started(a, gid, b)
    assert view(a, gid, run_a)["state"] == "waiting"
    gone = await ended(b, gid, run_b)
    assert (gone["reason"], gone["warnings"]) == ("peer_restarted", 1)
    again = await started(b, gid, a)
    seen = [await ended(node, gid, run) for node, run in ((a, run_a), (b, again))]
    assert [(v["state"], v["warnings"]) for v in seen] == [("done", 0), ("done", 1)]
    assert seen[0]["sas"] == seen[1]["sas"]


async def test_a_queue_that_never_ends_holds_the_run_for_a_minute(
    group: GroupFixture, advance: Advance
) -> None:
    (a, b), gid = await group(2)
    run_b = await sent_out(b, gid, a)
    await a.stop()
    queue = Queue(a, only_the_end=True)
    await a.start()
    run_a = await started(a, gid, b)
    await a.wait(lambda: queue.ended)
    await advance(APP_HOLD_SECS / 2)
    assert not queue.sent
    await advance(APP_HOLD_SECS / 2 + 1)
    await both_done(gid, (a, run_a), (b, run_b))


async def test_a_commitment_is_too_old_after_a_long_stop(
    group: GroupFixture, advance: Advance
) -> None:
    (a, b), gid = await group(2)
    run_b = await sent_out(b, gid, a)
    await a.stop()
    await partition_stopped(a)
    await advance(SAS_RUN_TIMEOUT_SECS + 1)
    seen = await ended(b, gid, run_b)
    assert (seen["reason"], seen["warnings"]) == ("timed_out", 0)
    await a.start(offline=True)
    # b's cancel hasn't arrived: what a held is over by its age alone.
    run_a = await started(a, gid, b)
    assert view(a, gid, run_a)["state"] == "waiting"


async def test_a_commitment_the_relay_withheld_still_warns_after_a_restart(
    group: GroupFixture, advance: Advance
) -> None:
    """The restart excuses nothing: a never got b's commitment, so b's reveal
    is out of order, and b's run ends without a's."""
    (a, b), gid = await group(2)
    for node, peer in ((a, b), (b, a)):  # nothing older is on its way to a
        await node.send(gid, {"text": "before"})
        await peer.wait_texts(gid, 1)
    sent: list[Frame] = []
    withheld: list[str] = []
    collecting = True

    def see(frame: Frame) -> list[Frame]:
        if (frame.get("env") or {}).get("kind") == "application":
            sent.append(frame)
        return [frame]

    def withhold(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "application":
            return [frame]
        this = json.dumps(env, sort_keys=True)
        if collecting:
            withheld.append(this)
        return [] if this in withheld else [frame]

    b.proxy.client_filters.append(see)
    a.proxy.server_filters.append(withhold)
    run_b = await started(b, gid, a)
    await b.wait(lambda: bool(sent) and len(withheld) >= len(sent))
    collecting = False
    await a.restart()
    await a.connected()
    assert not a.human_events(gid, "sas_requested")
    run_a = await started(a, gid, b)
    seen = await ended(a, gid, run_a)
    assert (seen["reason"], seen["warnings"]) == ("out_of_order", 1)
    await advance(SAS_RUN_TIMEOUT_SECS + 1)
    seen = await ended(b, gid, run_b)
    assert (seen["reason"], seen["warnings"]) == ("timed_out", 1)
