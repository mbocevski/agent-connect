"""Invite and join secrets don't outlive their invites (SPEC §6.1, §4.3),
and frames parked for a pending join are bounded."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable

import pytest

from agentconnect.keystore import FileKeystore
from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.crash import arm, cut_off
from agentconnect_harness.limits import JOIN_CLOSED_GRACE_SECS
from agentconnect_harness.proxy import Frame
from agentconnect_harness.stored import stored
from agentconnect_harness.wire import new_msg_id

Advance = Callable[[float], Awaitable[None]]


async def housekept(node: Node, request: Frame) -> None:
    """Let ``node`` make its expiry pass: it does before each frame it
    handles, here a join request it has no invite for."""
    again = json.loads(json.dumps(request))
    again["env"]["msg_id"] = new_msg_id()
    await node.proxy.inject(again)
    sender, msg_id = f"join:{again['env']['sender']}", again["env"]["msg_id"]
    await node.wait(lambda: node.inbox_state(sender, msg_id) is not None)


async def test_expired_invites_and_joins_lose_their_secrets(
    cluster: Cluster, advance: Advance
) -> None:
    a = await cluster.node("a", auto_approve=False)
    b = await cluster.node("b")
    gid = await a.create_group("Short")
    await a.idle()
    invite = await a.create_invite(gid, ttl_secs=600)
    iid = invite["invite_id"]
    await b.accept_invite(invite["url"])
    await a.wait(lambda: len(a.approvals()) == 1)
    await b.idle()  # its request is answered: the clock moves
    request = a.proxy.last_delivered("join_request")
    a_keys, b_keys = (FileKeystore(n.data_dir / "keys") for n in (a, b))
    assert a_keys.get(f"invite/{iid}") is not None
    assert b_keys.get(f"join/{iid}") is not None
    # The core stamps expires_at from the system clock, a little ahead of
    # the cluster's fake clock: leave some slack.
    await advance(600 + 30)
    await housekept(a, request)
    assert a_keys.get(f"invite/{iid}") is None
    (row,) = (await stored(a, "invites"))["invites"]
    assert row["status"] == "expired"
    # The joiner waits out the grace period for an in-flight Welcome.
    await housekept(b, request)
    (join,) = (await stored(b, "joins"))["joins"]
    assert (join["status"], join["group_id"]) == ("pending", None)
    assert b_keys.get(f"join/{iid}") is not None
    await b.start()
    await advance(JOIN_CLOSED_GRACE_SECS)
    await b.wait(lambda: bool(b.adapter.of_type("join_failed")))
    assert b.adapter.of_type("join_failed")[0].data["reason"] == "expired"
    (join,) = (await stored(b, "joins"))["joins"]
    assert (join["status"], join["group_id"]) == ("expired", None)
    assert b_keys.get(f"join/{iid}") is None


@pytest.mark.hosts("rust")
@pytest.mark.parametrize("step", ["in_tx", "after_tx"])
async def test_a_crash_as_a_join_ends_loses_no_news(
    cluster: Cluster, advance: Advance, step: str
) -> None:
    """The join ends and the human is told in one step, and its secret goes
    after a restart too."""
    a = await cluster.node("a", auto_approve=False)
    b = await cluster.node("b")
    gid = await a.create_group("Short")
    await a.idle()
    invite = await a.create_invite(gid, ttl_secs=600)
    await b.accept_invite(invite["url"])
    await a.wait(lambda: len(a.approvals()) == 1)
    await b.idle()
    await b.stop()
    await advance(600 + 30 + JOIN_CLOSED_GRACE_SECS)
    await b.start()
    arm(b, f"join_end.{step}")
    await cut_off(b, f"join_end.{step}")

    await advance(JOIN_CLOSED_GRACE_SECS)
    await b.wait(lambda: bool(b.adapter.of_type("join_failed")))
    kept = await stored(b, "joins", "events")
    assert [j["status"] for j in kept["joins"]] == ["expired"]
    assert [e["type"] for e in kept["events"] if e["type"] == "join_failed"] == ["join_failed"]
    assert FileKeystore(b.data_dir / "keys").get(f"join/{invite['invite_id']}") is None
