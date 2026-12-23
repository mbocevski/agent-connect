"""A message whose sender is several commits behind the group (SPEC 8.3): it
waits for them and is sent in the epoch they lead to, and holds up only its own
group meanwhile, never for good."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

import pytest

from agentconnect_harness.cluster import WAIT, Cluster, Node, advance_until
from agentconnect_harness.crash import members
from agentconnect_harness.proxy import Frame

Advance = Callable[[float], Awaitable[None]]

# The Python runtime gives such a message up.
pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("rust")]

COMMITS = 3
#: How long a message waits for one commit, and a little more.
WAIT_SECS = 61
#: The most tries a message gets.
TRIES = 8


def sealed(node: Node, gid: str) -> list[tuple[str, int]]:
    """Each message the node sends to the group from now on, and its epoch."""
    sent: list[tuple[str, int]] = []

    def client(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if (env.get("kind"), env.get("group_id")) == ("application", gid):
            sent.append((env["msg_id"], env["epoch"]))
        return [frame]

    node.proxy.client_filters.append(client)
    return sent


def hold_commits(node: Node) -> tuple[Callable[[], Awaitable[None]], Callable[[], None]]:
    """Keep back every delivery from the first commit on, in order. The first
    call returned hands the next one over; the second lets those of later
    connections through."""
    held: list[Frame] = []

    def server(frame: Frame) -> list[Frame]:
        kind = (frame.get("env") or {}).get("kind")
        if frame.get("t") == "deliver" and (held or kind == "commit"):
            held.append(frame)
            return []
        return [frame]

    node.proxy.server_filters.append(server)

    async def release() -> None:
        await node.proxy.inject(held.pop(0))

    return release, lambda: node.proxy.server_filters.remove(server)


async def behind(a: Node, b: Node, gid: str) -> None:
    """The group moves on by :data:`COMMITS` commits, which ``b`` doesn't get."""
    epoch = a.epoch(gid)
    for n in range(COMMITS):
        await a.change_policy(gid, {"max_agent_turns": 60 + n})
        await a.wait(lambda n=n: a.epoch(gid) == epoch + n + 1)
    assert b.epoch(gid) == epoch


def refuse_sends(node: Node, gid: str) -> tuple[list[int], Callable[[], None]]:
    """A relay that refuses each message of the node to the group as of two
    epochs before its own: the epoch of each, and what ends it."""
    refused: list[int] = []

    def refuse(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        if (frame.get("t"), env.get("kind"), env.get("group_id")) != ("send", "application", gid):
            return [frame]
        refused.append(env["epoch"])
        node.proxy._forged.append(
            {
                "t": "error",
                "msg_id": env["msg_id"],
                "code": "epoch_conflict",
                "detail": "",
                "current_epoch": env["epoch"] + 2,
            }
        )
        return []

    node.proxy.client_filters.append(refuse)
    return refused, lambda: node.proxy.client_filters.remove(refuse)


async def second_group(cluster: Cluster, a: Node, b: Node) -> str:
    """Another group of the two."""
    other = await b.create_group("Other", "Goes on")
    await b.idle()
    await cluster.invite(b, a, other)
    return other


async def test_a_message_waits_for_the_commits_its_sender_is_behind(
    cluster: Cluster, advance: Advance
) -> None:
    """An honest relay whose deliveries come late: three commits are at the
    relay, the sender has none of them."""
    (a, b), gid = await members(cluster, 2)
    other = await second_group(cluster, a, b)
    epoch = b.epoch(gid)
    release, _ = hold_commits(b)
    sent = sealed(b, gid)
    await behind(a, b, gid)
    for text in ("one", "two"):
        await b.send(gid, {"text": text})
    await b.wait(lambda: bool(sent))
    # The outbox sends one row at a time: it has left "one" for now.
    await b.send(other, {"text": "meanwhile"})
    assert await a.wait_texts(other, 1) == ["meanwhile"]
    for n in range(COMMITS):
        assert b.adapter.of_type("send_failed") == []
        await release()
        await b.wait(lambda n=n: b.epoch(gid) == epoch + n + 1)
    # A commit that merges just as the message is sealed postpones it for a
    # second.
    await advance_until(advance, 1, lambda: b.outbox_queued == 0)
    assert await a.wait_texts(gid, 2) == ["one", "two"]
    assert b.adapter.of_type("send_failed") == []
    # Sealed again at most once per epoch, not over and over.
    assert len(sent) == len(set(sent)), sent


async def test_a_relay_that_refuses_every_epoch_holds_a_message_up_for_a_while_only(
    cluster: Cluster, advance: Advance
) -> None:
    """A relay that names a later epoch each time and never delivers a
    commit: the message fails in the end, and another group's messages go out
    before that."""
    (a, b), gid = await members(cluster, 2)
    other = await second_group(cluster, a, b)
    refused, end = refuse_sends(b, gid)
    lost = await b.send(gid, {"text": "never taken"})
    await b.wait(lambda: bool(refused))
    await b.send(other, {"text": "meanwhile"})
    assert await a.wait_texts(other, 1) == ["meanwhile"]
    assert b.adapter.of_type("send_failed") == []
    assert len(refused) == 1
    await advance_until(advance, WAIT_SECS, lambda: bool(b.adapter.of_type("send_failed")))
    (failed,) = b.adapter.of_type("send_failed")
    assert failed.data == {"msg_id": lost, "code": "attempts_exhausted"}
    assert len(refused) == TRIES
    end()
    await b.send(gid, {"text": "after"})
    assert await a.wait_texts(gid, 1) == ["after"]


async def test_a_restart_during_the_wait_neither_loses_a_message_nor_sends_it_twice(
    cluster: Cluster, advance: Advance
) -> None:
    """More restarts than a message has tries, the commits still missing: it
    waits again after each. Then they come."""
    (a, b), gid = await members(cluster, 2)
    _, let_through = hold_commits(b)
    sent = sealed(b, gid)
    await behind(a, b, gid)
    for text in ("one", "two"):
        await b.send(gid, {"text": text})
    await b.wait(lambda: bool(sent))
    for _ in range(TRIES + 1):
        before = len(sent)
        await b.restart()
        # The messages wait for the reconnect's drain, then try once more.
        await advance_until(advance, WAIT_SECS, lambda before=before: len(sent) > before)
    let_through()
    await b.restart()
    await advance_until(advance, 1, lambda: b.outbox_queued == 0)
    await a.wait_texts(gid, 2)
    await a.send(gid, {"text": "last"})
    assert await b.wait_texts(gid, 1) == ["last"]
    assert a.adapter.texts(gid) == ["one", "two"]
    assert b.adapter.of_type("send_failed") == []


async def test_a_waiting_message_doesnt_hold_up_a_stop(cluster: Cluster) -> None:
    (_, b), gid = await members(cluster, 2)
    refused, _ = refuse_sends(b, gid)
    await b.send(gid, {"text": "waits"})
    await b.wait(lambda: bool(refused))
    # No time passes on the node's clock, so nothing but the stop ends the wait.
    await asyncio.wait_for(b.stop(), WAIT)


async def test_a_message_whose_sender_is_removed_while_it_waits_fails_at_once(
    cluster: Cluster,
) -> None:
    """The commit it waits for removes its sender. No time passes."""
    (a, b), gid = await members(cluster, 2)
    refused, _ = refuse_sends(b, gid)
    lost = await b.send(gid, {"text": "never taken"})
    await b.wait(lambda: bool(refused))
    await a.remove_member(gid, b.me)
    await b.wait(lambda: bool(b.adapter.of_type("send_failed")))
    (failed,) = b.adapter.of_type("send_failed")
    assert failed.data == {"msg_id": lost, "code": "failed"}
    assert (b.group_info(gid) or {})["status"] == "removed"
    assert len(refused) == 1


async def test_a_message_behind_its_senders_removal_fails_at_the_next_commit(
    cluster: Cluster,
) -> None:
    """The removal comes after the commits it waits for: an honest relay says
    so once the next of them came."""
    (a, b), gid = await members(cluster, 2)
    release, _ = hold_commits(b)
    sent = sealed(b, gid)
    await behind(a, b, gid)
    lost = await b.send(gid, {"text": "never taken"})
    await b.wait(lambda: bool(sent))
    epoch = a.epoch(gid)
    await a.remove_member(gid, b.me)
    await a.wait(lambda: a.epoch(gid) == epoch + 1)
    assert b.adapter.of_type("send_failed") == []
    await release()
    await b.wait(lambda: bool(b.adapter.of_type("send_failed")))
    (failed,) = b.adapter.of_type("send_failed")
    assert failed.data == {"msg_id": lost, "code": "not_member"}
