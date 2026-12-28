"""An Add that the relay refuses for good, in a 1:1 (SPEC 8.3, ADR-014): the
two members' conversation goes on beside it, and the peer can still leave."""

from __future__ import annotations

import pytest

from agentconnect_harness.cluster import Cluster, Node, status

pytestmark = pytest.mark.hosts("rust")


def members(n: Node, gid: str) -> set[str]:
    held = n.group_info(gid)
    assert held is not None
    return {m["identity"] for m in held["members"]}


async def asked_to_join(a: Node, joiner: Node, gid: str) -> str:
    """``joiner``'s request, waiting for ``a``'s human."""
    await joiner.accept_invite((await a.create_invite(gid))["url"])
    await a.wait(lambda: len(a.approvals()) == 1)
    return str(a.approvals()[0]["request_id"])


async def test_a_one_to_one_goes_on_after_an_add_that_was_refused_for_good(
    cluster: Cluster,
) -> None:
    a = await cluster.node("alice", auto_approve=False)
    b, c = await cluster.node("bob"), await cluster.node("carol")
    gid = await a.create_group("Pair", "Two members")
    await a.idle()
    await a.approve(await asked_to_join(a, b, gid))
    await b.wait(lambda: b.has_group(gid))
    await a.idle()
    epoch = a.epoch(gid)

    request_id = await asked_to_join(a, c, gid)
    a.proxy.fail_next("send", "quota_exceeded", kind="commit")
    await a.approve(request_id)
    await a.wait(lambda: any(e["type"] == "commit_failed" for e in a.event_rows(gid)))

    await a.send(gid, {"text": "still here"})
    assert await b.wait_texts(gid, 1) == ["still here"]
    await b.send(gid, {"text": "me too"})
    assert await a.wait_texts(gid, 1) == ["me too"]
    assert (a.epoch(gid), b.epoch(gid)) == (epoch, epoch)

    # a's commit of the leave takes the place of the refused Add.
    await b.leave(gid)
    await b.wait(lambda: status(b, gid) == "left")
    await a.wait(lambda: members(a, gid) == {a.me})
    assert not c.has_group(gid)
