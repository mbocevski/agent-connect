"""A commit the relay says it refused (SPEC 8.3): only the relay's word says
that nobody got it, so it stays pending. The member's messages go on, its human
hears that the outcome isn't known, and a commit that turns out to have landed
is finished."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node, advance_until, status
from agentconnect_harness.crash import arm, cut_off
from agentconnect_harness.proxy import Frame
from agentconnect_harness.wire import new_msg_id

Advance = Callable[[float], Awaitable[None]]
GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]

pytestmark = pytest.mark.hosts("rust")

# After how long the human hears that a change waits. The tests go most of the
# way in one step: each step takes real time, and many take most of a wait's.
TOLD_AFTER = 600
# For how long, at least, the relay gives no answer to a change before it ends.
GIVEN_UP_AFTER = 900


class Lie:
    """The relay takes the node's next commit and tells the node that it
    refused it. The commit's own copy is kept back."""

    def __init__(self, n: Node, code: str = "bad_request") -> None:
        self.node = n
        self.code = code
        self.sent: list[str] = []
        self.answers = 0
        self.copy: Frame | None = None
        n.proxy.client_filters.append(self._note)
        n.proxy.server_filters.append(self._answer)

    def _note(self, frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if not self.sent and env.get("kind") == "commit":
            self.sent.append(env["msg_id"])
        return [frame]

    def _answer(self, frame: Frame) -> list[Frame]:
        about = frame.get("msg_id") or (frame.get("env") or {}).get("msg_id")
        if about not in self.sent:
            return [frame]
        if frame.get("t") == "deliver":
            self.copy = frame
            return []
        self.answers += 1
        return [{"t": "error", "msg_id": about, "code": self.code, "detail": ""}]

    async def next_answer(
        self, advance: Advance, step: float, over: Callable[[], bool] = lambda: False
    ) -> None:
        """Advance until the node's next try has its answer, or ``over`` holds.
        An answer still on its way when the clock moves may come too late to
        count."""
        before = self.answers
        await advance_until(advance, step, lambda: self.answers > before or over())

    async def hand_on(self) -> None:
        await self.node.wait(lambda: self.copy is not None)
        assert self.copy is not None
        await self.node.proxy.inject(self.copy)


def events(n: Node, gid: str, kind: str) -> list[dict[str, Any]]:
    return [e for e in n.event_rows(gid) if e["type"] == kind]


def members(n: Node, gid: str) -> set[str]:
    held = n.group_info(gid)
    assert held is not None
    return {m["identity"] for m in held["members"]}


async def test_a_refused_removal_that_landed_is_corrected(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    lie = Lie(a)
    await a.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    await a.wait(lambda: bool(events(a, gid, "commit_failed")))
    (failed,) = events(a, gid, "commit_failed")
    assert failed["data"]["outcome"] == "unknown"
    assert c.me in members(a, gid)
    (told,) = events(a, gid, "removal_failed")
    assert (told["data"]["outcome"], told["data"]["still_member"]) == ("unknown", True)

    # Its messages go on, in the epoch it knows.
    await a.send(gid, {"text": "still here"})
    await a.wait(lambda: a.outbox_queued == 0)
    assert not events(a, gid, "send_failed")

    await lie.hand_on()
    await a.wait(lambda: bool(events(a, gid, "change_landed")))
    (landed,) = events(a, gid, "change_landed")
    assert landed["data"]["commit_failed_event_id"] == failed["event_id"]
    assert c.me not in members(a, gid)
    await b.wait(lambda: a.epoch(gid) == b.epoch(gid))
    await a.wait(lambda: a.outbox_queued == 0)
    await a.send(gid, {"text": "in step"})
    await b.wait(lambda: "in step" in b.adapter.texts(gid))


async def test_a_removal_asked_for_again_goes_out_as_the_same_commit(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    lie = Lie(a)
    await a.remove_member(gid, c.me)
    await a.wait(lambda: bool(events(a, gid, "commit_failed")))
    epoch = a.epoch(gid) + 1
    await b.wait(lambda: b.epoch(gid) == epoch)
    await a.remove_member(gid, c.me)
    await a.wait(lambda: len(events(a, gid, "commit_failed")) == 2)
    await lie.hand_on()
    await a.wait(lambda: a.epoch(gid) == epoch)
    await a.wait(lambda: a.outbox_queued == 0)
    # One commit, however often it was asked for.
    assert b.epoch(gid) == epoch


async def test_another_members_commit_settles_a_refused_one(
    cluster: Cluster, group: GroupFixture
) -> None:
    """The relay refused it and nobody has it: the next commit replaces it."""
    (a, b, _c), gid = await group(3)
    epoch = a.epoch(gid)
    assert await a.set_role(gid, b.me, "admin") == "committing"
    await cluster.settle(gid, epoch + 1)
    a.proxy.fail_next("send", "bad_request", kind="commit")
    await a.change_policy(gid, {"max_agent_turns": 7})
    await a.wait(lambda: bool(events(a, gid, "commit_failed")))
    await b.change_policy(gid, {"floor_pinned": True})
    await a.wait(lambda: a.epoch(gid) == epoch + 2)
    assert not events(a, gid, "change_landed")
    await a.change_policy(gid, {"max_agent_turns": 7})
    await cluster.settle(gid, epoch + 3)


@pytest.mark.parametrize("revoked", [False, True])
async def test_a_refused_add_that_landed_lets_the_joiner_in_only_if_still_wanted(
    cluster: Cluster, group: GroupFixture, advance: Advance, revoked: bool
) -> None:
    (a, b), gid = await group(2)
    joiner = await cluster.node("joiner")
    lie = Lie(a)
    invite = await a.create_invite(gid)
    await joiner.accept_invite(invite["url"])
    await b.wait(lambda: joiner.me in members(b, gid))
    await a.wait(lambda: bool(events(a, gid, "commit_failed")))
    if revoked:
        await a.api("DELETE", f"/v0/invites/{invite['invite_id']}")
    await lie.hand_on()
    await a.wait(lambda: bool(events(a, gid, "change_landed")))
    if revoked:
        await b.wait(lambda: joiner.me not in members(b, gid))
        assert not joiner.has_group(gid)
    else:
        await joiner.wait(lambda: joiner.has_group(gid))
        assert joiner.me in members(a, gid)


async def test_not_now_holds_the_groups_messages(group: GroupFixture, advance: Advance) -> None:
    """While the answer is open, nothing is sealed beside the commit."""
    (a, b, c), gid = await group(3)
    await advance(5)
    for n in (a, b, c):
        await n.idle()
    lie = Lie(a, "internal")
    await a.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    await a.send(gid, {"text": "later"})
    await a.wait(lambda: lie.answers > 0)
    await advance(TOLD_AFTER - 20)
    await lie.next_answer(advance, 1)
    assert not events(a, gid, "change_waiting")
    await advance_until(advance, 30, lambda: bool(events(a, gid, "change_waiting")))
    (told,) = events(a, gid, "change_waiting")
    assert told["at"] - told["data"]["since"] >= TOLD_AFTER
    assert not events(a, gid, "commit_failed")
    assert "later" not in b.adapter.texts(gid)
    await lie.hand_on()
    await advance_until(advance, 30, lambda: "later" in b.adapter.texts(gid))
    assert len(events(a, gid, "change_waiting")) == 1


async def test_a_commit_the_relay_never_answers_doesnt_hold_the_group_for_good(
    group: GroupFixture, advance: Advance
) -> None:
    """The human hears that it waits, and then that it failed. The rest goes on."""
    (a, b, c), gid = await group(3)
    await advance(5)
    for n in (a, b, c):
        await n.idle()
    lie = Lie(a, "internal")
    await a.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    await a.send(gid, {"text": "later"})
    await a.wait(lambda: lie.answers > 0)
    while not events(a, gid, "commit_failed"):
        await lie.next_answer(advance, 60, lambda: bool(events(a, gid, "commit_failed")))
    (told,) = events(a, gid, "change_waiting")
    (failed,) = events(a, gid, "commit_failed")
    assert failed["at"] - told["data"]["since"] >= GIVEN_UP_AFTER
    assert failed["data"] == {
        "intent": "remove",
        "code": "attempts_exhausted",
        "outcome": "unknown",
    }
    await advance_until(advance, 30, lambda: "later" in b.adapter.texts(gid))
    await lie.hand_on()
    await a.wait(lambda: bool(events(a, gid, "change_landed")))
    assert c.me not in members(a, gid)
    assert not events(a, gid, "relay_misbehaviour")


async def test_a_key_update_without_an_answer_holds_up_only_its_own_group(
    group: GroupFixture, advance: Advance
) -> None:
    (a, b), gid = await group(2)
    (c, d), other = await group(2)
    await a.accept_invite((await c.create_invite(other))["url"])
    await a.wait(lambda: a.has_group(other))
    await d.wait(lambda: d.epoch(other) == a.epoch(other))
    await a.idle()
    held = True

    def not_now(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if held and env.get("kind") == "commit" and env["group_id"] == gid:
            error = {"t": "error", "msg_id": env["msg_id"], "code": "internal", "detail": ""}
            a.proxy._forged.append(error)
            return []
        return [frame]

    a.proxy.client_filters.append(not_now)
    # Long enough for the group's next message to begin with a key update.
    await advance(8 * 24 * 3600)
    texts = ["one", "two", "three"]
    for text in texts:
        await a.send(gid, {"text": text})
    await a.send(other, {"text": "elsewhere"})
    await d.wait_texts(other, 1)
    await advance(TOLD_AFTER - 20)
    await a.send(other, {"text": "meanwhile"})
    assert await d.wait_texts(other, 2) == ["elsewhere", "meanwhile"]
    assert not events(a, gid, "change_waiting")
    await advance_until(advance, 30, lambda: bool(events(a, gid, "change_waiting")))
    (told,) = events(a, gid, "change_waiting")
    assert (told["data"]["intent"], told["data"]["messages_waiting"]) == ("update", 3)
    assert told["at"] - told["data"]["since"] >= TOLD_AFTER
    assert not events(a, other, "change_waiting")
    assert b.adapter.texts(gid) == []

    held = False
    await advance_until(advance, 30, lambda: len(b.adapter.texts(gid)) == 3)
    assert b.adapter.texts(gid) == texts
    assert not events(a, gid, "send_failed")


async def test_messages_that_waited_for_nothing_are_told_as_never_sent(
    group: GroupFixture, advance: Advance
) -> None:
    """The group goes out of sync while the relay's answer is still open."""
    (a, b, c), gid = await group(3)
    Lie(a, "internal")
    await a.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    await a.send(gid, {"text": "never"})
    lost = {"t": "queue_overflow", "group_id": gid, "msg_id": new_msg_id()}
    await a.proxy.inject({**lost, "epoch": a.epoch(gid), "lost": "handshake"})
    await advance_until(advance, 30, lambda: bool(events(a, gid, "send_failed")))
    (failed,) = events(a, gid, "send_failed")
    assert failed["data"]["sent"] is False
    assert b.adapter.texts(gid) == []


@pytest.mark.parametrize("step", ["in_tx", "after_tx"])
async def test_a_crash_as_a_removal_ends_loses_no_news(group: GroupFixture, step: str) -> None:
    """The row ends and the human is told in one step: after a restart both
    are there, or the removal is tried again."""
    (a, _b, c), gid = await group(3)
    a.proxy.fail_next("send", "bad_request", kind="commit", times=2)
    arm(a, f"outbox_end.{step}")
    await a.remove_member(gid, c.me)
    await cut_off(a, f"outbox_end.{step}")
    await a.wait(lambda: bool(events(a, gid, "removal_failed")))
    await a.idle()
    assert a.outbox_queued == 0
    (failed,) = events(a, gid, "commit_failed")
    (told,) = events(a, gid, "removal_failed")
    assert told["data"]["commit_failed_event_id"] == failed["event_id"]


async def update_refused_then_removal(
    group: GroupFixture, advance: Advance, *, landed: bool
) -> tuple[list[Node], str, Lie | None, set[str]]:
    """a's daily key update is refused, and then a's human removes c, which takes
    the update's place. ``landed``: the relay lied, and the others have it. The
    last is the ``msg_id`` of each commit that a sends."""
    nodes, gid = await group(3)
    a, b, c = nodes
    epoch = a.epoch(gid)
    commits: set[str] = set()

    def note(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if env.get("kind") == "commit":
            commits.add(env["msg_id"])
        return [frame]

    a.proxy.client_filters.append(note)
    lie = Lie(a) if landed else None
    if not landed:
        a.proxy.fail_next("send", "bad_request", kind="commit")
    # The owner renews its key by itself, up to an hour after a day that it
    # missed (SPEC 3.1).
    await advance(24 * 3600)
    await advance_until(advance, 600, lambda: bool(commits))
    await a.wait(lambda: a.outbox_queued == 0)
    # The update was the runtime's own: nobody is told that it was refused.
    assert not events(a, gid, "commit_failed")
    assert a.epoch(gid) == epoch
    if landed:
        await b.wait(lambda: b.epoch(gid) == c.epoch(gid) == epoch + 1)
    await a.remove_member(gid, c.me)
    return nodes, gid, lie, commits


async def test_a_removal_in_place_of_a_refused_key_update_goes_through(
    group: GroupFixture, advance: Advance
) -> None:
    (a, b, c), gid, _, commits = await update_refused_then_removal(group, advance, landed=False)
    await c.wait(lambda: status(c, gid) == "removed")
    await b.wait(lambda: c.me not in members(b, gid))
    await a.wait(lambda: c.me not in members(a, gid))
    await a.idle()
    assert [e["data"]["identity"] for e in events(a, gid, "member_removed")] == [c.me]
    assert not events(a, gid, "commit_failed")
    assert not events(a, gid, "removal_failed")
    assert len(commits) == 2


async def test_a_removal_in_place_of_a_key_update_that_landed_is_told_as_failed(
    group: GroupFixture, advance: Advance
) -> None:
    """The relay gave the refused update to the others: a gave its key up for the
    removal, which comes an epoch too late, and a is out of sync. a's human hears
    of both, and whom the removal was for."""
    (a, b, c), gid, lie, commits = await update_refused_then_removal(group, advance, landed=True)
    assert lie is not None
    # Handed on before the removal is built, the update would be merged after all,
    # and the removal would go through.
    await a.wait(lambda: len(commits) == 2)
    await lie.hand_on()
    await advance_until(advance, 30, lambda: bool(events(a, gid, "removal_failed")))
    await a.idle()
    held = a.group_info(gid)
    assert held is not None
    assert held["out_of_sync_reason"] is not None
    assert events(a, gid, "out_of_sync")
    (failed,) = events(a, gid, "commit_failed")
    (told,) = events(a, gid, "removal_failed")
    assert told["data"]["commit_failed_event_id"] == failed["event_id"]
    assert told["data"]["identity"] == c.me
    # Out of sync, a can't tell who is in the group now.
    assert told["data"]["outcome"] == "unknown"
    assert "still_member" not in told["data"]
    assert c.me in members(b, gid)
    assert status(c, gid) == "active"
    assert a.outbox_queued == 0


async def test_a_commit_the_relay_took_and_forgot_is_finished_after_a_restart(
    group: GroupFixture,
) -> None:
    """The relay takes a commit and its answer is lost. After a restart the
    same commit goes out again, and the relay, which has forgotten it, refuses
    it. The commit's own copy still finishes it."""
    (a, b), gid = await group(2)
    epoch = a.epoch(gid)
    sent: list[str] = []
    copies: list[Frame] = []
    repeats: list[Frame] = []

    def client(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if frame.get("t") != "send" or env.get("kind") != "commit":
            return [frame]
        sent.append(env["msg_id"])
        if len(sent) == 1:
            return [frame]
        repeats.append({"t": "error", "msg_id": env["msg_id"], "code": "epoch_conflict"})
        repeats[-1] |= {"detail": "", "current_epoch": epoch + 1}
        a.proxy._forged.append(repeats[-1])
        return []

    def server(frame: Frame) -> list[Frame]:
        if frame.get("t") == "deliver" and frame["env"]["kind"] == "commit":
            copies.append(frame)
            return []
        return [] if frame.get("t") == "accepted" and frame["msg_id"] in sent else [frame]

    a.proxy.client_filters.append(client)
    a.proxy.server_filters.append(server)
    assert await a.change_policy(gid, {"max_agent_turns": 7}) == "committing"
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    await a.restart()
    await a.wait(lambda: bool(repeats) and bool(copies))
    assert a.epoch(gid) == epoch
    a.proxy.server_filters.remove(server)
    await a.proxy.inject(copies[0])
    await a.wait(lambda: a.epoch(gid) == epoch + 1 and a.outbox_queued == 0)
    assert len(set(sent)) == 1
    held = a.group_info(gid)
    assert held is not None
    assert held["out_of_sync_reason"] is None
    assert not events(a, gid, "commit_failed")
    await a.send(gid, {"text": "in step"})
    await b.wait(lambda: "in step" in b.adapter.texts(gid))
