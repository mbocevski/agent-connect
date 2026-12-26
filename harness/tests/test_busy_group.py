"""A person's change in a group that many members change at the same time, as
after an outage of the relay (SPEC 8.3): one commit wins each epoch, and the
change is built again until the others are done."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import Node, advance_until, on_the_store, status
from agentconnect_harness.proxy import Frame

Advance = Callable[[float], Awaitable[None]]
GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]

pytestmark = pytest.mark.hosts("rust")

OTHERS = 2
ROUNDS = 5
# More than the eight tries of a commit.
COMMITS = OTHERS * ROUNDS


class OneByOne:
    """The node hears of the others' commits one at a time, each only once a
    commit of its own was refused: every one of them wins an epoch from it."""

    def __init__(self, node: Node) -> None:
        self.on = True
        self.lost = 0
        self.frames: list[Frame] = []
        node.proxy.server_filters.append(self._filter)

    def _filter(self, frame: Frame) -> list[Frame]:
        if not self.on:
            return [frame]
        if frame.get("t") == "deliver":
            self.frames.append(frame)
            return []
        if frame.get("code") != "epoch_conflict":
            return [frame]
        self.lost += 1
        out = [frame]
        while self.frames:
            out.append(self.frames.pop(0))
            if out[-1]["env"]["kind"] == "commit":
                break
        self.on = bool(self.frames)
        return out


async def everybody_commits(
    nodes: list[Node], gid: str, advance: Advance, rounds: int = ROUNDS
) -> None:
    """Each of ``nodes`` sends a message a day, which begins with a key update
    (SPEC 3.1)."""
    for _ in range(rounds):
        await advance(25 * 3600)
        for n, after in zip(nodes, [*nodes[1:], nodes[0]], strict=True):
            epoch = n.epoch(gid)
            await n.send(gid, {"text": "good morning"})
            await n.idle()
            assert n.epoch(gid) == epoch + 1
            await after.wait(lambda after=after, n=n: after.epoch(gid) == n.epoch(gid))


def events(n: Node, gid: str, *kinds: str) -> list[dict[str, Any]]:
    return [e for e in n.event_rows(gid) if e["type"] in kinds]


async def test_a_removal_outlasts_more_commits_than_it_has_tries(
    group: GroupFixture, advance: Advance
) -> None:
    (a, gone, *others), gid = await group(2 + OTHERS)
    await a.idle()
    queue = OneByOne(a)
    await everybody_commits(others, gid, advance)
    await a.remove_member(gid, gone.me)
    # After eight lost epochs the other groups have a turn first.
    await advance_until(
        advance,
        1,
        lambda: status(gone, gid) == "removed" or bool(events(a, gid, "removal_failed")),
    )
    assert not events(a, gid, "removal_failed", "commit_failed")
    assert queue.lost == COMMITS
    assert status(gone, gid) == "removed"


async def test_a_removal_that_lost_epochs_goes_on_after_a_restart(
    group: GroupFixture, advance: Advance
) -> None:
    (a, gone, *others), gid = await group(2 + OTHERS)
    await a.idle()
    queue = OneByOne(a)
    await everybody_commits(others, gid, advance)

    def cut_off(frame: Frame) -> list[Frame]:
        return [] if queue.on and queue.lost > COMMITS // 3 else [frame]

    a.proxy.client_filters.append(cut_off)
    await a.remove_member(gid, gone.me)
    await a.wait(lambda: queue.lost > COMMITS // 3)
    await a.stop()
    queue.on = False
    await a.restart()
    # Eight more epochs lost: here too the other groups have a turn first.
    await advance_until(advance, 1, lambda: status(gone, gid) == "removed")
    await a.idle()
    assert not events(a, gid, "removal_failed", "commit_failed")


async def test_a_removal_that_loses_epochs_for_ten_minutes_ends(
    group: GroupFixture, advance: Advance
) -> None:
    """The ten minutes go on over a restart, and the human hears once. They are
    the last ones here, as after two outages: this jump would begin new ones."""
    (a, gone, *others), gid = await group(2 + OTHERS)
    await a.idle()
    queue = OneByOne(a)
    await everybody_commits(others, gid, advance, 9)
    await a.remove_member(gid, gone.me)
    await a.wait(lambda: queue.lost == 8)
    assert not events(a, gid, "removal_failed", "commit_failed")
    await a.stop()
    queue.frames.clear()  # the relay sends them again
    on_the_store(a, "UPDATE outbox SET payload = json_set(payload, '$.outrun_times', 3)")
    await a.restart()
    await advance(600)
    await advance_until(advance, 1, lambda: bool(events(a, gid, "removal_failed")))
    await advance(3600)
    (told,) = events(a, gid, "removal_failed")
    assert told["data"]["code"] == "attempts_exhausted"
    assert told["data"]["still_member"] is True
    assert len(events(a, gid, "commit_failed")) == 1
    assert status(gone, gid) == "active"


async def test_an_outage_between_lost_epochs_doesnt_end_a_removal(
    group: GroupFixture, advance: Advance
) -> None:
    """The removal loses an epoch, and then its relay is gone for longer than
    ten minutes: those don't use up the time it has."""
    (a, gone, *others), gid = await group(2 + OTHERS)
    await a.idle()
    queue = OneByOne(a)
    await everybody_commits(others, gid, advance)

    def cut_off(frame: Frame) -> list[Frame]:
        return [] if queue.on and queue.lost > 0 else [frame]

    a.proxy.client_filters.append(cut_off)
    await a.remove_member(gid, gone.me)
    await a.wait(lambda: queue.lost == 1)
    await a.stop()
    a.proxy.client_filters.remove(cut_off)
    queue.frames.clear()  # the relay sends them again
    await advance(900)
    await a.restart()
    await advance_until(
        advance,
        1,
        lambda: status(gone, gid) == "removed" or bool(events(a, gid, "removal_failed")),
    )
    assert not events(a, gid, "removal_failed", "commit_failed")
    assert status(gone, gid) == "removed"
