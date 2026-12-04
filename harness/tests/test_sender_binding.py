"""The envelope's sender is the MLS sender's mailbox (SPEC §7.1), and an
inbox row is only ever recorded under a key whose sender was checked: a
relay that relabels or replays a frame under another member's
``(sender, msg_id)`` can neither pass one member's message off as
another's nor take a key the real message needs."""

from __future__ import annotations

import base64
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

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


def _plant(env: dict[str, Any], how: str) -> dict[str, Any]:
    """A copy of ``env`` under the same ``(sender, msg_id)`` that the
    receiver drops before anything checks its sender."""
    if how == "epoch":
        return {**env, "epoch": env["epoch"] + 1}
    if how == "group":
        return {**env, "group_id": base64.urlsafe_b64encode(bytes(32)).rstrip(b"=").decode()}
    # A ct that isn't an MLS message: the core refuses it.
    return {**env, "ct": base64.urlsafe_b64encode(b"\x00" * 64).rstrip(b"=").decode()}


@pytest.mark.parametrize("how", ["epoch", "group", "ct"])
async def test_a_frame_dropped_unchecked_takes_no_key_from_the_real_message(
    group: GroupFixture, malicious_relay: Proxy, how: str
) -> None:
    """The occupancy attack: the relay delivers a copy of B's message that
    the receiver drops before checking its sender (another epoch, a group
    it isn't in, bytes the core refuses), then B's real message under the
    same key. The drop records nothing, so the real message is delivered."""
    (a, b), gid = await group(2)
    planted: list[str] = []

    def plant(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "application":
            return [frame]
        planted.append(env["msg_id"])
        return [{**frame, "env": _plant(env, how)}, frame]

    malicious_relay(a).server_filters.append(plant)
    b.daemon.send_message(gid, {"text": "from b"})
    await a.adapter.wait_for(lambda: a.adapter.texts(gid) == ["from b"])
    await a.idle()
    assert planted
    assert a.adapter.texts(gid) == ["from b"]
