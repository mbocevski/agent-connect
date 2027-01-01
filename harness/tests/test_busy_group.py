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

# More than the eight tries of a commit.
COMMITS = 9


class OneByOne:
    """The node hears of the others' commits one at a time, each only once a
    commit of its own was refused: every one of them wins an epoch from it."""

    def __init__(self, node: Node) -> None:
        self.node = node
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
            env = out[-1]["env"]
            # The relay sends one again that the node has, if its ack was cut off.
            if env["kind"] == "commit" and env["epoch"] >= self.node.epoch(env["group_id"]):
                break
        self.on = bool(self.frames)
        return out


async def commit_often(a: Node, n: Node, gid: str, advance: Advance, commits: int) -> None:
    """``n`` sends a message a day while ``a`` is off, which begins with a key
    update (SPEC 3.1). To ``a``, one member's commits are as good as many's. It
    is off because it would renew its own key each day, and lose those epochs
    before the test begins; back again, it does that only after its change."""
    await a.stop()
    for _ in range(commits):
        await advance(25 * 3600)
        epoch = n.epoch(gid)
        await n.send(gid, {"text": "good morning"})
        await n.idle()
        assert n.epoch(gid) == epoch + 1
    await a.restart()


def events(n: Node, gid: str, *kinds: str) -> list[dict[str, Any]]:
    return [e for e in n.event_rows(gid) if e["type"] in kinds]


async def test_a_removal_outlasts_more_commits_than_it_has_tries(
    group: GroupFixture, advance: Advance
) -> None:
    (a, gone, other), gid = await group(3)
    await advance(5)
    for n in (a, gone, other):
        await n.idle()
    queue = OneByOne(a)
    await commit_often(a, other, gid, advance, COMMITS)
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


async def test_a_removal_that_loses_epochs_for_ten_minutes_ends(
    group: GroupFixture, advance: Advance
) -> None:
    """The ten minutes go on over a restart, and the human hears once. They are
    the last ones here, as after two outages: this jump would begin new ones."""
    (a, gone, other), gid = await group(3)
    await advance(5)
    for n in (a, gone, other):
        await n.idle()
    queue = OneByOne(a)
    await commit_often(a, other, gid, advance, 2 * COMMITS)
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


@pytest.mark.parametrize("minutes", [9, 15])
async def test_an_outage_between_lost_epochs_doesnt_end_a_removal(
    group: GroupFixture, advance: Advance, minutes: int
) -> None:
    """The removal loses an epoch, and then the node is off for most of the ten
    minutes or longer: that doesn't use up the time it has."""
    (a, gone, other), gid = await group(3)
    await advance(5)
    for n in (a, gone, other):
        await n.idle()
    queue = OneByOne(a)
    await commit_often(a, other, gid, advance, COMMITS)

    def cut_off(frame: Frame) -> list[Frame]:
        return [] if queue.on and queue.lost > 0 else [frame]

    a.proxy.client_filters.append(cut_off)
    await a.remove_member(gid, gone.me)
    await a.wait(lambda: queue.lost == 1)
    await a.stop()
    a.proxy.client_filters.remove(cut_off)
    queue.frames.clear()  # the relay sends them again
    await advance(minutes * 60)
    await a.restart()
    await advance_until(
        advance,
        1,
        lambda: status(gone, gid) == "removed" or bool(events(a, gid, "removal_failed")),
    )
    assert not events(a, gid, "removal_failed", "commit_failed")
    assert status(gone, gid) == "removed"


async def test_a_link_cut_after_each_lost_epoch_doesnt_keep_a_removal_going(
    group: GroupFixture,
    advance: Advance,
    partition: Callable[[Node], Awaitable[None]],
    heal: Callable[[Node], Awaitable[None]],
) -> None:
    """Each cut is long enough for new minutes, which begin three times only."""
    (a, gone, other), gid = await group(3)
    await advance(5)
    for n in (a, gone, other):
        await n.idle()
    queue = OneByOne(a)
    await commit_often(a, other, gid, advance, 2 * COMMITS)
    before, cuts = a.epoch(gid), 0

    def one_a_link(frame: Frame) -> list[Frame]:
        is_commit = (frame.get("env") or {}).get("kind") == "commit"
        return [] if is_commit and queue.lost > cuts else [frame]

    a.proxy.client_filters.append(one_a_link)
    await a.remove_member(gid, gone.me)
    while not events(a, gid, "removal_failed"):
        lost = cuts + 1
        await advance_until(advance, 1, lambda lost=lost: a.epoch(gid) == before + lost)
        assert queue.lost == lost
        await partition(a)
        queue.frames.clear()  # the relay sends them again
        await advance(300)
        cuts += 1
        await heal(a)
        assert cuts < COMMITS * 2, "it goes on"
    (told,) = events(a, gid, "removal_failed")
    assert told["data"]["still_member"] is True
    assert status(gone, gid) == "active"
