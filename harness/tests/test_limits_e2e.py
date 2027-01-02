"""SPEC §10.2 and §7.2 between real nodes: a peer that ignores the limits
gets nothing past them, and the daemon refuses to break them itself."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import pytest

from agentconnect.limits import MAX_MESSAGE_BYTES, SENDER_PER_MINUTE
from agentconnect_harness.cluster import Cluster, Node, names_sent
from agentconnect_harness.rust_node import ApiCallError

Advance = Callable[[float], Awaitable[None]]


async def decided(node: Node, sender: Node, msg_ids: list[str]) -> list[bool]:
    """Whether ``node`` took each of ``sender``'s messages, once it decided
    the last: False for one it dropped."""
    await node.wait(lambda: node.inbox_state(sender.mailbox, msg_ids[-1]) is not None)
    return [node.inbox_state(sender.mailbox, m) not in (None, "dropped") for m in msg_ids]


async def test_receivers_drop_what_breaks_the_limits(cluster: Cluster) -> None:
    (a, b), gid = await cluster.group(2)
    ids = [
        a.queue_inner(gid, "x.evil", {"text": "unknown kind"}),
        a.queue_inner(gid, "a2a.message", {"parts": [{"file": {"uri": "file:///etc/passwd"}}]}),
        a.queue_inner(gid, "a2a.message", {"text": "x" * (MAX_MESSAGE_BYTES + 1)}),
        a.queue_inner(gid, "a2a.message", {"text": "ok", "parts": [{"text": "ok"}]}),
    ]
    assert await b.wait_texts(gid, 1) == ["ok"]
    assert await decided(b, a, ids) == [False, False, False, True]
    reasons = {r["msg_id"]: r["reason"] for r in b.audit() if r["decision"] == "drop"}
    assert [reasons[m] for m in ids[:3]] == ["unknown_kind", "part_kind", "too_large"]
    assert [d.kind for d in b.adapter.deliveries if d.kind != "a2a.agent_card"] == ["a2a.message"]


async def test_receivers_rate_limit_a_flooding_sender(cluster: Cluster, advance: Advance) -> None:
    (a, b), gid = await cluster.group(2)
    await a.idle()
    await b.idle()
    await advance(60)
    ids = [
        a.queue_inner(gid, "a2a.message", {"text": str(i)}) for i in range(SENDER_PER_MINUTE + 5)
    ]
    await a.idle()
    assert await decided(b, a, ids) == SENDER_PER_MINUTE * [True] + 5 * [False]
    assert len(await b.wait_texts(gid, SENDER_PER_MINUTE)) == SENDER_PER_MINUTE
    await advance(60)
    a.queue_inner(gid, "a2a.message", {"text": "next minute"})
    texts = await b.wait_texts(gid, SENDER_PER_MINUTE + 1)
    assert texts[-1] == "next minute"


async def test_senders_refuse_to_break_the_limits(cluster: Cluster, advance: Advance) -> None:
    (a, _b), gid = await cluster.group(2)
    await names_sent(cluster, gid)
    await advance(60)  # a's name card counts as well
    with pytest.raises(ApiCallError, match="unknown message kind"):
        await a.post(gid, kind="control.nope", body={})
    with pytest.raises(ApiCallError, match="text and data"):
        await a.post(gid, body={"parts": [{"file": {"uri": "x"}}]})
    with pytest.raises(ApiCallError, match="256 KiB"):
        await a.post(gid, body={"text": "x" * MAX_MESSAGE_BYTES})
    for _ in range(SENDER_PER_MINUTE):
        await a.post(gid, body={"text": "x"})
    with pytest.raises(ApiCallError, match="rate") as err:
        await a.post(gid, body={"text": "one too many"})
    assert err.value.code == "rate_limited"
    await advance(60)
    await a.post(gid, body={"text": "fine again"})


async def test_messages_queued_during_an_outage_are_exempt_but_a_live_flood_is_not(
    cluster: Cluster,
    partition: Callable[[Node], Awaitable[None]],
    heal: Callable[[Node], Awaitable[None]],
) -> None:
    (a, b), gid = await cluster.group(2)
    await a.idle()
    await b.idle()
    await cluster.advance(60)
    # A lower per-sender rate (the group's policy) keeps the test under the
    # relay's own 50/s.
    limit = 5
    await b.set_safety(gid, {"sender_per_minute": limit})
    await partition(b)
    # Twice the limit queues at the relay while b is away.
    queued = [a.queue_inner(gid, "a2a.message", {"text": f"q{i}"}) for i in range(2 * limit)]
    await a.idle()
    await heal(b)
    assert await decided(b, a, queued) == 2 * limit * [True], "the drain is not rate limited"
    assert len(await b.wait_texts(gid, 2 * limit)) == 2 * limit
    # Live traffic after the relay's "drained" is.
    live = [a.queue_inner(gid, "a2a.message", {"text": f"l{i}"}) for i in range(2 * limit)]
    await a.idle()
    assert await decided(b, a, live) == limit * [True] + limit * [False]
    assert len(await b.wait_texts(gid, 3 * limit)) == 3 * limit
