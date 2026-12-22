"""SPEC §6.2 step 1 and §4.3: an invite admits at most ``max_uses`` joiners,
counted at approval time, and a joiner that loses the race is told the link
was already used."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect.keystore import FileKeystore
from agentconnect.relay import RelayError
from agentconnect.runtime.engine import INVITE_WARNING, JOIN_CLOSED_GRACE_SECS, new_msg_id
from agentconnect_harness.cluster import WAIT, Cluster, Node
from agentconnect_harness.rust_node import ApiCallError, RustNode
from agentconnect_harness.twin import stored

pytestmark = pytest.mark.rust_wired

Advance = Callable[[float], Awaitable[None]]


async def seen_closed(node: Node, invite: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Let ``node`` see the invite closed at the relay, which it notes in its
    store: what it keeps then, the node stopped. A rust node checks on each
    connect and says nothing when it has, so it reconnects until the note is
    there, each time asking the relay about the invite as the check does."""
    async with asyncio.timeout(WAIT):
        while True:
            if isinstance(node, RustNode):
                await node.restart()
                await node.api("POST", "/v0/invites/inspect", {"url": invite["url"]})
            else:
                await node.daemon.check_joins()
            kept = await stored(node, "kv", "joins")
            if any(r["key"] == f"join_closed/{invite['invite_id']}" for r in kept["kv"]):
                return kept
            await node.start()


def member_ids(node: Node, gid: str) -> set[str]:
    return {m["identity"] for m in (node.group_info(gid) or {})["members"]}


async def test_two_concurrent_redemptions_of_a_single_use_link(
    cluster: Cluster, advance: Advance
) -> None:
    a = await cluster.node("a", auto_approve=True)
    gid = await a.create_group("One use")
    await a.idle()
    b = await cluster.node("b")
    c = await cluster.node("c")
    invite = await a.create_invite(gid, max_uses=1)
    invite_id = invite["invite_id"]
    # The legitimate joiner and a link thief redeem it at the same time.
    await asyncio.gather(b.accept_invite(invite["url"]), c.accept_invite(invite["url"]))
    await a.wait(lambda: len(member_ids(a, gid)) == 2)
    winner, loser = (b, c) if b.me in member_ids(a, gid) else (c, b)
    won = winner.me
    loser_keys = FileKeystore(loser.data_dir / "keys")
    await winner.wait(lambda: winner.has_group(gid))
    await a.idle()
    # Exactly one was added.
    assert member_ids(a, gid) == {a.me, winner.me}
    assert not loser.has_group(gid)
    # The loser gets the "already used" warning once the invite has been
    # seen closed for the grace period.
    (join,) = (await seen_closed(loser, invite))["joins"]
    assert (join["status"], join["group_id"]) == ("pending", None)
    assert loser_keys.get(f"join/{invite_id}") is not None
    await advance(JOIN_CLOSED_GRACE_SECS)
    await loser.start()
    await loser.wait(lambda: bool(loser.adapter.of_type("join_failed")))
    (failed,) = loser.adapter.of_type("join_failed")
    assert failed.data["warning"] == INVITE_WARNING
    assert failed.data["reason"] == "invite_used"
    (join,) = (await stored(loser, "joins"))["joins"]
    assert (join["status"], join["group_id"]) == ("failed", None)
    assert loser_keys.get(f"join/{invite_id}") is None
    (join,) = (await stored(winner, "joins"))["joins"]
    assert (join["status"], join["group_id"]) == ("joined", gid)
    kept = await stored(a, "approvals", "invites")
    assert [r["identity"] for r in kept["approvals"] if r["status"] == "approved"] == [won]
    assert [i["status"] for i in kept["invites"]] == ["exhausted"]


async def test_a_human_cannot_approve_more_than_max_uses(cluster: Cluster) -> None:
    a = await cluster.node("a", auto_approve=False)
    gid = await a.create_group("One use")
    await a.idle()
    b = await cluster.node("b")
    c = await cluster.node("c")
    invite = await a.create_invite(gid, max_uses=1)
    await b.accept_invite(invite["url"])
    await c.accept_invite(invite["url"])
    await a.wait(lambda: len(a.approvals()) == 2)
    first, second = a.approvals()
    await a.approve(first["request_id"])
    with pytest.raises(ApiCallError, match="no uses left"):
        await a.approve(second["request_id"])
    assert second["request_id"] not in {r["request_id"] for r in a.approvals()}
    await a.wait(lambda: len(member_ids(a, gid)) == 2)
    await a.idle()
    assert member_ids(a, gid) == {a.me, first["identity"]}
    status = {r["request_id"]: r["status"] for r in (await stored(a, "approvals"))["approvals"]}
    assert status[second["request_id"]] == "rejected"


# The relay's answers are put in the Python client's place, which a node has
# no seam for. The node's check is held to the same answers by the cases of
# ``testdata/runtime-check-joins.json`` (``another_refusal_skips``,
# ``refused_not_open_reads_revoked``, ``inside_the_grace``,
# ``past_the_grace_fails``).
@pytest.mark.hosts("daemon", "embedded")
async def test_check_joins_tolerates_relay_trouble(
    cluster: Cluster, advance: Advance, monkeypatch: pytest.MonkeyPatch
) -> None:
    a = await cluster.node("a", auto_approve=False)
    gid = a.daemon.create_group("Slow", "")
    await a.idle()
    b = await cluster.node("b")
    invite = await a.daemon.create_invite(gid)
    await b.daemon.accept_invite(invite["url"])
    answers: list[Any] = [
        RelayError("relay_unreachable"),
        RelayError("internal"),
        {"status": "open"},
        RelayError("invite_not_open"),
    ]

    async def meta(_invite_id: str) -> dict[str, Any]:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(b.daemon.rest, "invite_meta", meta)
    for _ in range(3):
        await b.daemon.check_joins()
    assert b.daemon.store.join_status(invite["invite_id"]) == ("pending", None)
    # Unknown at the relay counts as closed: seen once, then failed after the grace.
    await b.daemon.check_joins()
    answers.append({"status": "revoked"})
    await advance(JOIN_CLOSED_GRACE_SECS - 1)
    await b.daemon.check_joins()
    assert b.daemon.store.join_status(invite["invite_id"]) == ("pending", None)
    answers.append({"status": "revoked"})
    await advance(1)
    await b.daemon.check_joins()
    assert b.daemon.store.join_status(invite["invite_id"]) == ("failed", None)


async def test_a_replayed_join_request_yields_one_approval(cluster: Cluster) -> None:
    a = await cluster.node("a", auto_approve=False)
    gid = await a.create_group("Replay")
    await a.idle()
    b = await cluster.node("b")
    invite = await a.create_invite(gid, max_uses=3)
    await b.accept_invite(invite["url"])
    await a.wait(lambda: len(a.approvals()) == 1)
    # The relay replays the JoinRequest under fresh msg_ids.
    original = a.proxy.last_delivered("join_request")
    for _ in range(3):
        frame = json.loads(json.dumps(original))
        frame["env"]["msg_id"] = new_msg_id()
        await a.proxy.inject(frame)
    last, sender = frame["env"]["msg_id"], f"join:{b.mailbox}"
    await a.wait(lambda: a.inbox_state(sender, last) is not None)
    assert len(a.approvals()) == 1
    assert len(a.human_events(gid, "pending_approval")) == 1
