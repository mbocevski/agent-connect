"""A relay epoch that passed every member (SPEC 7.1, 8.3): a ``commit``
envelope that holds no commit, or a winning commit that never comes, marks the
group out of sync instead of leaving every later commit to be refused for
ever."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect_harness.cluster import Cluster, Node, advance_until
from agentconnect_harness.ids import named_id
from agentconnect_harness.limits import NO_WINNER_LIMIT, REBUILD_WAIT_SECS, REQUEST_TIMEOUT
from agentconnect_harness.proxy import Frame, RelayProxy
from agentconnect_harness.rust_node import ApiCallError

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Advance = Callable[[float], Awaitable[None]]
Proxy = Callable[[Node], RelayProxy]


def reason(node: Node, gid: str) -> str | None:
    info = node.group_info(gid)
    assert info is not None
    found = info["out_of_sync_reason"]
    return None if found is None else str(found)


async def committed(node: Node, gid: str) -> None:
    """The human of ``node``, the owner or an admin, queues a commit that
    leaves the members as they are."""
    info = node.group_info(gid)
    assert info is not None
    pinned = info["policy"]["floor_pinned"]
    assert await node.change_policy(gid, {"floor_pinned": not pinned}) == "committing"


async def make_admin(cluster: Cluster, owner: Node, member: Node, gid: str) -> None:
    """The owner makes ``member`` an admin, whose human may commit too."""
    epoch = owner.epoch(gid)
    assert await owner.set_role(gid, member.me, "admin") == "committing"
    await cluster.settle(gid, epoch + 1)


def commits_sent(relay: RelayProxy) -> list[str]:
    """Each time the node sends a commit from now on. Call it before a filter that
    answers in the relay's place, which keeps the frame."""
    sent: list[str] = []

    def client(frame: Frame) -> list[Frame]:
        env = frame.get("env") or {}
        commit = frame.get("t") == "send" and env.get("kind") == "commit"
        if commit:
            sent.append(env["msg_id"])
        return [frame]

    relay.client_filters.append(client)
    return sent


async def rounds(advance: Advance, done: Callable[[], bool]) -> None:
    """Let the waits for a winning commit run out until ``done``."""
    await advance_until(advance, REBUILD_WAIT_SECS + 1, done)


async def refused(n: Node, sent: list[str], advance: Advance, tries: range) -> None:
    """Until ``n`` waits for the winner of the last of its ``tries``, which are
    numbered from 1, by ``sent``. The clock moves only in such a wait, once the
    node has its answer: a jump while the answer is on its way ends the request,
    and the commit goes out once more
    (test_a_commit_whose_answer_is_late_goes_out_again)."""
    for nth in tries:
        await n.wait(lambda nth=nth: len(sent) >= nth and waits_for_a_winner(n))
        assert len(sent) == nth
        if nth != tries[-1]:
            await advance(REBUILD_WAIT_SECS + 1)


def waits_for_a_winner(n: Node) -> bool:
    assert n.native is not None
    wake = n.native._next_wake_for_testing()
    return wake is not None and REQUEST_TIMEOUT < wake <= REBUILD_WAIT_SECS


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
    await b.send(gid, {"text": "not a commit"})
    for node in (a, c):
        await node.wait(lambda node=node: reason(node, gid) is not None)
        assert reason(node, gid) == "kind_mismatch"
        (alert,) = node.adapter.of_type("relay_misbehaviour")
        assert alert.data["reason"] == "kind_mismatch"
        assert node.epoch(gid) == epoch
    # A change is refused now, and a removal that is asked for fails: none waits
    # and loops.
    with pytest.raises(ApiCallError, match="out_of_sync"):
        await committed(a, gid)
    assert a.outbox_queued == 0
    await a.remove_member(gid, c.me)
    await a.wait(lambda: any(e["type"] == "commit_failed" for e in a.event_rows(gid)))
    await a.wait(lambda: a.outbox_queued == 0)
    assert a.epoch(gid) == epoch


async def test_old_traffic_relabelled_as_a_commit_only_raises_the_alert(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)
    await a.send(gid, {"text": "old"})
    await b.wait_texts(gid, 1)
    proxy = malicious_relay(b)
    old = proxy.last_delivered("application")
    epoch = a.epoch(gid)
    await committed(a, gid)
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    env = {**old["env"], "kind": "commit", "routing": {}, "msg_id": named_id("c")}
    await proxy.replay({**old, "env": env})
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("relay_misbehaviour")))
    assert reason(b, gid) is None
    await a.send(gid, {"text": "still here"})
    assert await b.wait_texts(gid, 2) == ["old", "still here"]


async def test_a_commit_no_winner_ever_comes_for_puts_the_group_out_of_sync(
    cluster: Cluster, group: GroupFixture, malicious_relay: Proxy, advance: Advance
) -> None:
    """The relay withholds a commit, says only application messages were
    lost, and the group stays silent: the first commit of the member left
    behind is refused with no winner, and after a few rounds it knows."""
    (a, b), gid = await group(2)
    await make_admin(cluster, a, b, gid)
    proxy = malicious_relay(b)
    proxy.drop_deliveries(lambda env: env.get("kind") == "commit")
    epoch = b.epoch(gid)
    await committed(a, gid)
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
    sent = commits_sent(proxy)
    await committed(b, gid)
    await refused(b, sent, advance, range(1, NO_WINNER_LIMIT + 1))
    assert reason(b, gid) is None
    await rounds(advance, lambda: reason(b, gid) is not None)
    assert reason(b, gid) == "no_winning_commit"
    assert len(sent) == NO_WINNER_LIMIT
    await b.wait(lambda: b.outbox_queued == 0)
    assert b.epoch(gid) == epoch


async def test_refusals_short_of_the_bound_are_forgotten_once_the_group_moves(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance
) -> None:
    """Twice in a row: the second time would pass the bound if the first
    one's refusals still counted."""
    (a, b), gid = await group(2)
    proxy = malicious_relay(a)
    for _ in range(2):
        proxy.fail_next("send", "epoch_conflict", kind="commit", times=NO_WINNER_LIMIT - 1)
        epoch = a.epoch(gid)
        await committed(a, gid)
        await rounds(advance, lambda epoch=epoch: a.epoch(gid) == epoch + 1)
        assert reason(a, gid) is None
        await b.wait(lambda epoch=epoch: b.epoch(gid) == epoch + 1)


async def test_the_count_survives_a_restart(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance
) -> None:
    (a, _b), gid = await group(2)
    proxy = malicious_relay(a)
    sent = commits_sent(proxy)
    proxy.fail_next("send", "epoch_conflict", kind="commit", times=10)
    await committed(a, gid)
    # The last try goes out only once the refusals before it are counted.
    await refused(a, sent, advance, range(1, NO_WINNER_LIMIT + 1))
    assert reason(a, gid) is None
    await a.restart()
    # Counted from nothing, it would take as many tries again.
    await refused(a, sent, advance, range(NO_WINNER_LIMIT + 1, NO_WINNER_LIMIT + 2))
    await rounds(advance, lambda: reason(a, gid) is not None)
    assert reason(a, gid) == "no_winning_commit"
    assert len(sent) == NO_WINNER_LIMIT + 1


async def test_a_wait_spent_cut_off_from_the_relay_doesnt_count(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance
) -> None:
    """The bound's last wait runs out while the node is cut off: it says
    nothing about a winner, and the commit goes through afterwards."""
    (a, b), gid = await group(2)
    proxy = malicious_relay(a)
    sent = commits_sent(proxy)
    proxy.fail_next("send", "epoch_conflict", kind="commit", times=NO_WINNER_LIMIT)
    epoch = a.epoch(gid)
    await committed(a, gid)
    await refused(a, sent, advance, range(1, NO_WINNER_LIMIT + 1))
    await proxy.cut()  # partitioned until healed
    await a.wait(lambda: not a.link_connected)
    for _ in range(NO_WINNER_LIMIT):
        await advance(REBUILD_WAIT_SECS + 1)
    assert reason(a, gid) is None
    proxy.heal()
    await rounds(advance, lambda: a.epoch(gid) == epoch + 1)
    # The steps above, with nothing waited for between them, can make b take
    # its own connection for dead: its reconnect waits on the clock.
    await rounds(advance, lambda: b.epoch(gid) == epoch + 1)
    assert reason(a, gid) is None


def answers_held(relay: RelayProxy, sent: list[str]) -> list[Frame]:
    """The relay's first answer to one of the commits ``sent``, kept back. Those after
    it pass."""
    held: list[Frame] = []

    def server(frame: Frame) -> list[Frame]:
        if frame.get("t") in ("accepted", "error") and frame.get("msg_id") in sent and not held:
            held.append(frame)
            return []
        return [frame]

    relay.server_filters.append(server)
    return held


@pytest.mark.parametrize("late", [False, True])
async def test_a_commit_whose_answer_is_late_goes_out_again(
    group: GroupFixture, malicious_relay: Proxy, advance: Advance, late: bool
) -> None:
    """The node gives up on the answer after ``REQUEST_TIMEOUT``. It sends the same
    commit, which the relay accepts as the one it has."""
    (a, b), gid = await group(2)
    proxy = malicious_relay(a)
    sent = commits_sent(proxy)
    held = answers_held(proxy, sent)
    # Its own copy would settle the commit without an answer.
    proxy.drop_deliveries(lambda env: env.get("kind") == "commit")
    epoch = a.epoch(gid)
    await committed(a, gid)
    await a.wait(lambda: bool(held))
    assert held[0]["t"] == "accepted"
    await advance(REQUEST_TIMEOUT + (1 if late else -1))
    if late:
        await a.wait(lambda: len(sent) > 1)
    await proxy.inject(held[0])
    await a.wait(lambda: a.epoch(gid) == epoch + 1 and a.outbox_queued == 0)
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    assert len(sent) == (2 if late else 1)
    assert len(set(sent)) == 1
    assert not a.adapter.of_type("commit_failed")


async def test_a_commit_whose_answer_never_comes_counts_after_others_commits(
    cluster: Cluster, group: GroupFixture, malicious_relay: Proxy, advance: Advance
) -> None:
    """The relay accepted it, its answer is lost, and another member has
    committed on top of it before it goes out again."""
    (a, b), gid = await group(2)
    await make_admin(cluster, a, b, gid)
    proxy = malicious_relay(a)
    sent = commits_sent(proxy)
    held = answers_held(proxy, sent)
    kept: list[Frame] = []

    def keep(frame: Frame) -> list[Frame]:
        if frame.get("t") == "deliver" and frame["env"]["kind"] == "commit":
            kept.append(frame)
            return []
        return [frame]

    proxy.server_filters.append(keep)
    epoch = a.epoch(gid)
    await committed(a, gid)
    await a.wait(lambda: bool(held))
    await b.wait(lambda: b.epoch(gid) == epoch + 1)
    await committed(b, gid)
    await b.wait(lambda: b.epoch(gid) == epoch + 2)
    await advance(REQUEST_TIMEOUT + 1)
    await a.wait(lambda: len(sent) > 1)
    proxy.server_filters.remove(keep)
    for frame in kept:
        await proxy.inject(frame)
    await a.wait(lambda: a.epoch(gid) == epoch + 2 and a.outbox_queued == 0)
    assert len(set(sent)) == 1
    assert not a.adapter.of_type("commit_failed")
    assert reason(a, gid) is None
