"""A commit that lands while its group is out of sync at a member: the member
applies it and stays out of sync. What the human hears of the member's own
depends on what the node has seen of it."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import WAIT, Cluster, Node, advance_until, status
from agentconnect_harness.proxy import Frame
from agentconnect_harness.wire import new_msg_id

Advance = Callable[[float], Awaitable[None]]
GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]

pytestmark = pytest.mark.hosts("rust")


def info(n: Node, gid: str) -> dict[str, Any]:
    held = n.group_info(gid)
    assert held is not None
    return held


def identities(n: Node, gid: str) -> set[str]:
    return {m["identity"] for m in info(n, gid)["members"]}


def told(n: Node, gid: str) -> list[str]:
    """What the node said of the group from the loss of sync on."""
    types = [str(e["type"]) for e in n.event_rows(gid)]
    return types[types.index("out_of_sync") + 1 :]


async def lose_sync(n: Node, gid: str) -> None:
    """The relay tells the node that it dropped a commit meant for it."""
    lost = {"t": "queue_overflow", "group_id": gid, "msg_id": new_msg_id()}
    await n.proxy.inject({**lost, "epoch": n.epoch(gid), "lost": "handshake"})
    await n.wait(lambda: bool(info(n, gid)["out_of_sync"]))


class Kept:
    """What the relay sends the node of its next commit: the commit's own copy
    and the answer, kept back for good unless the test hands them on."""

    def __init__(self, n: Node) -> None:
        self.node = n
        self.frames: dict[str, Frame] = {}
        self._sent: str | None = None
        n.proxy.client_filters.append(self._note)
        n.proxy.server_filters.append(self._keep)

    def _note(self, frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if self._sent is None and env.get("kind") == "commit":
            self._sent = env["msg_id"]
        return [frame]

    def _keep(self, frame: Frame) -> list[Frame]:
        about = frame.get("msg_id") or (frame.get("env") or {}).get("msg_id")
        if self._sent is None or about != self._sent:
            return [frame]
        self.frames["commit" if frame.get("t") == "deliver" else str(frame["t"])] = frame
        return []

    async def all(self) -> None:
        async def come() -> None:
            while len(self.frames) < 2:  # noqa: ASYNC110 - the relay's frames
                await asyncio.sleep(0.005)

        await asyncio.wait_for(come(), WAIT)

    async def hand_on(self, name: str) -> None:
        await self.node.proxy.inject(self.frames[name])


@pytest.mark.parametrize(
    "seen", [["accepted"], ["commit"], ["commit", "accepted"], []], ids=lambda s: "+".join(s) or "-"
)
async def test_a_removal_seen_to_land_isnt_reported_as_failed(
    group: GroupFixture, advance: Advance, seen: list[str]
) -> None:
    (a, b, c), gid = await group(3)
    kept = Kept(a)
    await a.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    await kept.all()
    await lose_sync(a, gid)
    for name in seen:
        await kept.hand_on(name)
    if seen:
        await a.wait(lambda: "epoch_changed" in told(a, gid))
    else:
        await advance_until(advance, 30, lambda: "removal_failed" in told(a, gid))
    await advance_until(advance, 30, lambda: a.outbox_queued == 0)
    await a.idle()

    if seen:
        assert told(a, gid) == ["member_removed", "epoch_changed"]
        await b.wait(lambda: b.epoch(gid) == a.epoch(gid))
    else:
        assert told(a, gid) == ["commit_failed", "removal_failed"]
        (failed,) = a.human_events(gid, "removal_failed")
        assert (failed["identity"], failed["outcome"]) == (c.me, "unknown")
    assert (c.me in identities(a, gid)) is not bool(seen)
    # The relay said that a commit was lost: seeing this one doesn't undo it.
    assert info(a, gid)["out_of_sync"]


async def test_a_policy_change_seen_to_land_isnt_reported_as_failed(
    group: GroupFixture, advance: Advance
) -> None:
    (a, b), gid = await group(2)
    kept = Kept(a)
    await a.change_policy(gid, {"max_agent_turns": 7})
    await b.wait(lambda: b.epoch(gid) == a.epoch(gid) + 1)
    await kept.all()
    await lose_sync(a, gid)
    await kept.hand_on("commit")
    await a.wait(lambda: "epoch_changed" in told(a, gid))
    await advance_until(advance, 30, lambda: a.outbox_queued == 0)
    await a.idle()
    assert told(a, gid) == ["policy_changed", "epoch_changed"]


async def test_a_joiner_whose_add_was_seen_to_land_still_gets_in(
    cluster: Cluster, group: GroupFixture, advance: Advance
) -> None:
    (a, b), gid = await group(2)
    joiner = await cluster.node("joiner")
    kept = Kept(a)
    await joiner.accept_invite((await a.create_invite(gid))["url"])
    await b.wait(lambda: joiner.me in identities(b, gid))
    await kept.all()
    await lose_sync(a, gid)
    await kept.hand_on("commit")
    await a.wait(lambda: "epoch_changed" in told(a, gid))
    await advance_until(advance, 30, lambda: a.outbox_queued == 0)
    await a.idle()
    assert "commit_failed" not in told(a, gid)
    await joiner.wait(lambda: joiner.has_group(gid))
    assert info(a, gid)["out_of_sync"]


async def test_a_forged_copy_doesnt_pass_for_the_removal(
    group: GroupFixture, advance: Advance
) -> None:
    """The relay chooses the sender and the message id that a copy comes
    under. Other bytes under the removal's own say nothing of it."""
    (a, b, c), gid = await group(3)
    kept = Kept(a)
    await a.remove_member(gid, c.me)
    await c.wait(lambda: status(c, gid) == "removed")
    await kept.all()
    await lose_sync(a, gid)
    epoch = a.epoch(gid)
    env = kept.frames["commit"]["env"]
    other = next(f["env"]["ct"] for f in b.proxy.delivered if f["env"]["kind"] == "commit")
    assert other != env["ct"]
    await a.proxy.inject({"t": "deliver", "env": {**env, "ct": other}})
    await advance_until(advance, 30, lambda: "removal_failed" in told(a, gid))
    (failed,) = a.human_events(gid, "removal_failed")
    assert (failed["identity"], failed["outcome"]) == (c.me, "unknown")
    assert (a.epoch(gid), c.me in identities(a, gid)) == (epoch, True)


async def test_a_member_out_of_sync_applies_another_members_commit(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    await lose_sync(b, gid)
    await a.remove_member(gid, c.me)
    await b.wait(lambda: "epoch_changed" in told(b, gid))
    assert told(b, gid) == ["member_removed", "epoch_changed"]
    assert c.me not in identities(b, gid)
    # Alice merges it once the relay's answer reaches her, which may be later.
    await a.wait(lambda: a.epoch(gid) == b.epoch(gid))
    assert info(b, gid)["out_of_sync"]


async def test_a_removal_still_queued_at_a_rejoin_has_an_unknown_outcome(
    cluster: Cluster, group: GroupFixture
) -> None:
    """The relay hands the owner's removal on and answers that it can't now.
    Before the owner's node tries again (no time passes), another instance of
    the owner takes it out and invites it back."""
    (a, b, c), gid = await group(3)
    second = await cluster.node(identity_of=a)
    await cluster.invite(a, second, gid)
    await cluster.settle(gid, a.epoch(gid))
    kept = Kept(a)
    await a.remove_member(gid, c.me)
    await second.wait(lambda: c.me not in identities(second, gid))
    await kept.all()
    msg_id = kept.frames["accepted"]["msg_id"]
    await a.proxy.inject({"t": "error", "msg_id": msg_id, "code": "internal", "detail": ""})
    await lose_sync(a, gid)
    epoch = second.epoch(gid)
    path = f"/v0/groups/{gid}/members/{a.me}/remove"
    await second.api("POST", path, {"instances": [a.instance_id]})
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    assert "removal_failed" not in told(a, gid), "the removal still waits"
    # As the human adds a device of one's own: by a replica invite pinned to it.
    invite = await second.create_invite(gid, replica=True, instance=a.instance_id)
    await a.accept_invite(invite["url"], rejoin=gid)
    await a.wait(lambda: bool(a.human_events(gid, "removal_failed")))
    (failed,) = a.human_events(gid, "removal_failed")
    assert (failed["identity"], failed["code"]) == (c.me, "rejoined")
    assert failed["outcome"] == "unknown"
