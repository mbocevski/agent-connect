"""One peer message can't stop an agent's MCP server (SPEC 7.2).

A lone surrogate (the JSON escape ``\\ud800``) is valid JSON and valid
UTF-8 on the wire, but no UTF-8 encoder takes the string it decodes to: the
MCP server's stdout writer died on it, the batch was never acknowledged, and
every restart died on the same message. Now the daemon drops it as
malformed; and a message that can't be written out anyway (one recorded
before this check) fails alone for that adapter, acked and reported."""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Any

import pytest

from agentconnect import limits
from agentconnect.deliveries import DeliveryQueue
from agentconnect.runtime.agent import a2a_text
from agentconnect.runtime.engine import new_msg_id
from agentconnect_harness.cluster import WAIT, Cluster, Node
from agentconnect_harness.mcp import McpInstance

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("rust")]


def seal_lone_surrogate(alice: Node, gid: str) -> str:
    """Queue an ``a2a.message`` from Alice whose text is ``"\\ud800"``."""
    e = alice.daemon
    raw = base64.urlsafe_b64decode(gid + "=" * (-len(gid) % 4))
    inner = e.inner("a2a.message", {"parts": [{"text": "MARK"}]}, ["*"])
    plaintext = json.dumps(inner).replace('"MARK"', '"\\ud800"').encode()
    msg_id = new_msg_id()
    env = {
        "v": 0,
        "kind": "application",
        "group_id": gid,
        "epoch": e.client.epoch(raw),
        "msg_id": msg_id,
        "sender": e.mailbox,
        "ct": base64.urlsafe_b64encode(e.client.seal(raw, plaintext)).rstrip(b"=").decode(),
    }
    e._enqueue("app", gid, {"inner": {}, "msg_id": msg_id, "env": env})
    return msg_id


async def wait_survives(bob: McpInstance) -> dict[str, Any]:
    """``agentconnect_wait`` answers, and the server is still running."""
    task = bob._task
    assert task is not None
    call = asyncio.ensure_future(bob.client.ok("agentconnect_wait", {"timeout_s": 30}))
    done, _ = await asyncio.wait({call, task}, timeout=WAIT, return_when=asyncio.FIRST_COMPLETED)
    assert call in done, "the MCP server died, or never answered"
    assert not task.done()
    return call.result()


async def joined(cluster: Cluster, bob: McpInstance) -> tuple[Node, str]:
    """Alice, a node whose engine can seal what no client would send, in a
    group with Bob."""
    alice = await cluster.node("alice", host="daemon")
    gid = await alice.create_group("Harness", "Poison")
    await alice.idle()
    invite = await alice.create_invite(gid)
    await bob.client.ok("agentconnect_accept", {"url": invite["url"]})
    await alice.wait(lambda: len(alice.daemon.store.members(gid)) == 2)
    return alice, gid


def queue_text(alice: Node, gid: str, text: str) -> None:
    alice.daemon.queue_message(
        gid, a2a_text(gid, text, human=False), to=["*"], kind="a2a.message", origin="agent"
    )


async def test_a_lone_surrogate_never_reaches_the_mcp_server(cluster: Cluster) -> None:
    bob = await cluster.mcp("bob")
    alice, gid = await joined(cluster, bob)
    bad = seal_lone_surrogate(alice, gid)
    queue_text(alice, gid, "after")
    await alice.idle()
    got = await wait_survives(bob)
    (message,) = got["messages"]
    assert message["text"].endswith("after")
    assert bob.inbox_state(alice.daemon.mailbox, bad) == "dropped"
    (row,) = [r for r in bob.read(f"/v0/audit?group={gid}")["audit"] if r["msg_id"] == bad]
    assert row["reason"] == "malformed"


@pytest.mark.hosts("daemon")  # patches the check of the Python daemon it attaches to
async def test_a_message_that_cant_be_written_out_fails_alone(
    cluster: Cluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As if recorded before the check: it reaches the delivery worker of
    the daemon the session is attached to."""
    owner = await cluster.node(
        "bob",
        auto_approve=True,
        default_adapter="mcp",
        make_adapters=lambda _cfg, clock: [DeliveryQueue(clock)],
        serve_api=True,
    )
    bob = await cluster.mcp("bob-mcp", data_dir=owner.config.data_dir)
    assert bob.mode == "attach"
    alice, gid = await joined(cluster, bob)
    monkeypatch.setattr(limits, "unsound", limits.too_deep)
    bad = seal_lone_surrogate(alice, gid)
    queue_text(alice, gid, "after")
    await alice.idle()
    got = await wait_survives(bob)
    (message,) = got["messages"]
    assert message["text"].endswith("after")
    # Acknowledged for the adapter, and the human hears.
    mailbox = alice.daemon.mailbox
    await owner.wait(lambda: owner.daemon.store.inbox_state(mailbox, bad) == "done")
    (event,) = [
        e["data"] for e in owner.daemon.store.events(limit=1000) if e["type"] == "message_failed"
    ]
    assert (event["msg_id"], event["reason"]) == (bad, "unencodable")
    assert not (await wait_survives_empty(bob))["messages"]


async def wait_survives_empty(bob: McpInstance) -> dict[str, Any]:
    """A wait that returns at once: nothing is offered again."""
    return await bob.client.ok("agentconnect_wait", {"timeout_s": 0})
