"""One peer message can't stop an agent's MCP server (SPEC 7.2).

A lone surrogate (the JSON escape ``\\ud800``) is valid JSON and valid
UTF-8 on the wire, but no UTF-8 encoder takes the string it decodes to: the
MCP server's stdout writer died on it, the batch was never acknowledged, and
every restart died on the same message. Now the daemon drops it as
malformed; and a message that can't be written out anyway (one recorded
before this check) fails alone for that adapter, acked and reported."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from agentconnect import limits
from agentconnect.deliveries import DeliveryQueue
from agentconnect.relay import unb64
from agentconnect_harness.cluster import WAIT, Cluster, Node, core_of, instance_of, send_as
from agentconnect_harness.mcp import McpInstance

pytestmark = [pytest.mark.rust_wired, pytest.mark.hosts("rust")]

LONE_SURROGATE = "\\ud800"  # the JSON escape


async def seal_by_hand(cluster: Cluster, alice: Node, gid: str, *texts: str) -> list[str]:
    """Send an ``a2a.message`` from Alice for each of ``texts``, each as it
    stands between the quotes of the JSON: sealed by her core alone, past
    every check of a client's. She is stopped for it and started again.
    Their message ids."""
    await alice.stop()
    core, raw = core_of(alice), unb64(gid)
    sent = []
    for n, text in enumerate(texts):
        inner = {
            "v": 0,
            "seq": 1000 + n,
            "sender": core.identity,
            "instance_id": instance_of(alice).instance_id_hex,
            "to": ["*"],
            "hop": 0,
            "origin": "agent",
            "kind": "a2a.message",
            "body": {"parts": [{"text": "MARK"}]},
        }
        plaintext = json.dumps(inner).replace("MARK", text).encode()
        epoch, ct = core.epoch(raw), core.seal(raw, plaintext)
        sent.append(await send_as(cluster, alice, gid, ct, kind="application", epoch=epoch))
    del core  # a node holds its files alone
    await alice.start()
    return sent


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
    """Alice in a group with Bob."""
    alice = await cluster.node("alice")
    gid = await alice.create_group("Harness", "Poison")
    await alice.idle()
    invite = await alice.create_invite(gid)
    await bob.client.ok("agentconnect_accept", {"url": invite["url"]})
    await alice.wait(lambda: len((alice.group_info(gid) or {})["members"]) == 2)
    return alice, gid


async def test_a_lone_surrogate_never_reaches_the_mcp_server(cluster: Cluster) -> None:
    bob = await cluster.mcp("bob")
    alice, gid = await joined(cluster, bob)
    # The first shows that a message sealed this way is taken in.
    good, bad = await seal_by_hand(cluster, alice, gid, "before", LONE_SURROGATE)
    await alice.post(gid, text="after")
    await bob.wait(lambda: bob.inbox_state(alice.mailbox, bad) is not None)
    texts: list[str] = []
    while len(texts) < 2:
        texts += [m["text"] for m in (await wait_survives(bob))["messages"]]
    assert [text.rsplit(maxsplit=1)[-1] for text in texts] == ["before", "after"]
    assert bob.inbox_state(alice.mailbox, good) != "dropped"
    assert bob.inbox_state(alice.mailbox, bad) == "dropped"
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
    (bad,) = await seal_by_hand(cluster, alice, gid, LONE_SURROGATE)
    await alice.post(gid, text="after")
    await alice.idle()
    got = await wait_survives(bob)
    (message,) = got["messages"]
    assert message["text"].endswith("after")
    # Acknowledged for the adapter, and the human hears.
    mailbox = alice.mailbox
    await owner.wait(lambda: owner.daemon.store.inbox_state(mailbox, bad) == "done")
    (event,) = [
        e["data"] for e in owner.daemon.store.events(limit=1000) if e["type"] == "message_failed"
    ]
    assert (event["msg_id"], event["reason"]) == (bad, "unencodable")
    assert not (await wait_survives_empty(bob))["messages"]


async def wait_survives_empty(bob: McpInstance) -> dict[str, Any]:
    """A wait that returns at once: nothing is offered again."""
    return await bob.client.ok("agentconnect_wait", {"timeout_s": 0})
