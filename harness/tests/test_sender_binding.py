"""The envelope's sender is the MLS sender's mailbox (SPEC §7.1), and an
inbox row is only ever recorded under a key whose sender was checked: a
relay that relabels or replays a frame under another member's
``(sender, msg_id)`` can neither pass one member's message off as
another's nor take a key the real message needs."""

from __future__ import annotations

import base64
from collections.abc import Awaitable, Callable
from typing import Any

from agentconnect_harness.cluster import Node
from agentconnect_harness.proxy import RelayProxy

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Proxy = Callable[[Node], RelayProxy]


def raw(gid: str) -> bytes:
    return bytes(base64.urlsafe_b64decode(gid + "=="))


async def test_a_relabelled_application_message_is_refused_and_the_real_one_delivered(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b, c), gid = await group(3)
    relabelled: list[str] = []

    def relabel(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "application":
            return [frame]
        # B's name on A's message first, then the message as A sent it.
        relabelled.append(env["msg_id"])
        return [{**frame, "env": {**env, "sender": b.daemon.mailbox}}, frame]

    malicious_relay(c).server_filters.append(relabel)
    a.daemon.send_message(gid, {"text": "from a"})
    await c.adapter.wait_for(lambda: c.adapter.texts(gid) == ["from a"])
    await c.idle()
    (alert,) = c.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "sender_mismatch"
    (msg_id,) = relabelled
    assert c.daemon.store.inbox_state(b.daemon.mailbox, msg_id) is None
    assert c.daemon.store.inbox_state(a.daemon.mailbox, msg_id) is not None
    assert c.adapter.texts(gid) == ["from a"]


async def test_a_relabelled_commit_is_refused_unmerged_and_the_real_one_merged(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b, c), gid = await group(3)
    epoch = c.daemon.client.epoch(raw(gid))

    def relabel(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "commit":
            return [frame]
        return [{**frame, "env": {**env, "sender": b.daemon.mailbox}}, frame]

    malicious_relay(c).server_filters.append(relabel)
    a.daemon.set_policy(gid, require_verified=True)
    await c.adapter.wait_for(lambda: c.daemon.client.epoch(raw(gid)) == epoch + 1)
    await c.idle()
    (alert,) = c.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "sender_mismatch"
    assert not c.adapter.of_type("out_of_sync")
