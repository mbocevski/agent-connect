"""A commit the relay says it refused (SPEC 8.3): only the relay's word says
that nobody got it, so it stays pending. The member's messages go on, its human
hears that the outcome isn't known, and a commit that turns out to have landed
is finished."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node, advance_until, status
from agentconnect_harness.proxy import Frame

Advance = Callable[[float], Awaitable[None]]
GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]

pytestmark = pytest.mark.hosts("rust")


class Lie:
    """The relay takes the node's next commit and tells the node that it
    refused it. The commit's own copy is kept back."""

    def __init__(self, n: Node, code: str = "bad_request") -> None:
        self.node = n
        self.code = code
        self.sent: list[str] = []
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
        return [{"t": "error", "msg_id": about, "code": self.code, "detail": ""}]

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

    # Its messages go on, in the epoch it knows.
    await a.send(gid, {"text": "still here"})
    await a.wait(lambda: a.outbox_queued == 0)
    assert not events(a, gid, "send_failed")

    await lie.hand_on()
    await a.wait(lambda: bool(events(a, gid, "change_landed")))
    (landed,) = events(a, gid, "change_landed")
    assert landed["data"]["commit_failed_event_id"] == failed["event_id"]
    assert c.me not in members(a, gid)
    assert a.epoch(gid) == b.epoch(gid)
    await a.wait(lambda: a.outbox_queued == 0)
    await a.send(gid, {"text": "in step"})
    await b.wait(lambda: "in step" in b.adapter.texts(gid))


async def test_a_removal_asked_for_again_goes_out_as_the_same_commit(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    lie = Lie(a)
    await a.remove_member(gid, c.me)
    await a.wait(lambda: bool(events(a, gid, "commit_failed")))
    epoch = b.epoch(gid)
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
    lie = Lie(a, "internal")
    await a.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    await a.send(gid, {"text": "later"})
    await advance_until(advance, 30, lambda: bool(events(a, gid, "change_waiting")))
    assert not events(a, gid, "commit_failed")
    assert "later" not in b.adapter.texts(gid)
    await lie.hand_on()
    await advance_until(advance, 30, lambda: "later" in b.adapter.texts(gid))
    assert len(events(a, gid, "change_waiting")) == 1
