"""The envelope's sender is the MLS sender's mailbox (SPEC §7.1), and an
inbox row is only ever recorded under a key whose sender was checked: a
relay that relabels or replays a frame under another member's
``(sender, msg_id)`` can neither pass one member's message off as
another's nor take a key the real message needs."""

from __future__ import annotations

import base64
from collections.abc import Callable
from typing import Any

import pytest

from agentconnect.runtime import engine as engine_mod
from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.ids import named_id
from agentconnect_harness.proxy import RelayProxy

pytestmark = pytest.mark.rust_wired

Proxy = Callable[[Node], RelayProxy]


async def test_a_relabelled_application_message_is_refused_and_the_real_one_delivered(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    (a, b, c), gid = await cluster.group(3)
    relabelled: list[str] = []

    def relabel(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "application":
            return [frame]
        # B's name on A's message first, then the message as A sent it.
        relabelled.append(env["msg_id"])
        return [{**frame, "env": {**env, "sender": b.mailbox}}, frame]

    malicious_relay(c).server_filters.append(relabel)
    await a.send(gid, {"text": "from a"})
    await c.adapter.wait_for(lambda: c.adapter.texts(gid) == ["from a"])
    await c.idle()
    (alert,) = c.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "sender_mismatch"
    (msg_id,) = relabelled
    assert c.inbox_state(b.mailbox, msg_id) is None
    assert c.inbox_state(a.mailbox, msg_id) is not None
    assert c.adapter.texts(gid) == ["from a"]


async def test_a_relabelled_commit_is_refused_unmerged_and_the_real_one_merged(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    # The policy change is committed through the Python daemon's own call.
    (a, b, c), gid = await cluster.group(3, first_host=cluster.python_host)
    epoch = c.epoch(gid)

    def relabel(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "commit":
            return [frame]
        return [{**frame, "env": {**env, "sender": b.mailbox}}, frame]

    malicious_relay(c).server_filters.append(relabel)
    a.daemon.set_policy(gid, require_verified=True)
    await c.wait(lambda: c.epoch(gid) == epoch + 1)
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
        return {**env, "group_id": b64(bytes(16))}
    if how == "ct":
        # A ct that isn't an MLS message: the core refuses it.
        return {**env, "ct": b64(bytes(64))}
    # Another kind under the same key, which nothing checks the sender of
    # before it is recorded: its row is in its kind's own key space.
    same = {"v": 0, "msg_id": env["msg_id"], "sender": env["sender"]}
    if how == "welcome":
        return {
            **same,
            "kind": "welcome_wrapped",
            "group_id": env["group_id"],
            "ct": b64(bytes(64)),
        }
    if how == "join":
        return {**same, "kind": "join_request", "ct": b64(b"not json")}
    return {**same, "kind": "knock", "door_id": b64(bytes(16)), "ct": b64(bytes(64))}


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@pytest.mark.parametrize("how", ["epoch", "group", "ct", "welcome", "join", "knock"])
async def test_a_frame_dropped_unchecked_takes_no_key_from_the_real_message(
    cluster: Cluster, malicious_relay: Proxy, how: str
) -> None:
    """The occupancy attack: the relay delivers a frame under the key of
    B's message that the receiver drops before checking its sender (another
    epoch, a group it isn't in, bytes the core refuses, or another kind:
    a Welcome, a join request or a knock), then B's real message. Nothing
    is recorded under the member's key, so the real message is delivered."""
    (a, b), gid = await cluster.group(2)
    planted: list[str] = []

    def plant(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "application":
            return [frame]
        planted.append(env["msg_id"])
        return [{**frame, "env": _plant(env, how)}, frame]

    malicious_relay(a).server_filters.append(plant)
    await b.send(gid, {"text": "from b"})
    await a.adapter.wait_for(lambda: a.adapter.texts(gid) == ["from b"])
    await a.idle()
    assert planted
    assert a.adapter.texts(gid) == ["from b"]


@pytest.mark.parametrize("field", ["msg_id", "group_id"])
async def test_an_envelope_whose_id_is_no_id_is_dropped_and_acked(
    cluster: Cluster, malicious_relay: Proxy, field: str
) -> None:
    """SPEC 7.1: an id is 16 bytes in base64url. Any other makes the envelope
    malformed: it is acked like any handled one, so a relay can't use it to
    make the receiver wait or reconnect, and its text is told to no one."""
    (a, b), gid = await cluster.group(2)
    odd = ["x", "esc\x1b[2J", "c1\x85", "bidi\u202e", "A" * 21 + "B", "A" * 64]
    acks: list[str] = []
    logins: list[str] = []

    def plant(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "application":
            return [frame]
        copies = []
        for n, text in enumerate(odd):
            planted = {**env, "msg_id": named_id(f"odd-{n}"), field: text}
            copies.append({**frame, "env": planted})
        return [*copies, frame]

    def answers(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "auth":
            logins.append("auth")
        if frame.get("t") != "ack":
            return [frame]
        acks.append(frame["msg_id"])
        # The relay these come through sent none of the planted ones.
        return [] if frame["msg_id"] in planted_ids else [frame]

    planted_ids = odd if field == "msg_id" else [named_id(f"odd-{n}") for n in range(len(odd))]
    proxy = malicious_relay(b)
    await b.idle()
    proxy.client_filters.append(answers)
    proxy.server_filters.append(plant)
    await a.send(gid, {"text": "from a"})
    await b.adapter.wait_for(lambda: b.adapter.texts(gid) == ["from a"])
    await b.idle()
    assert acks[: len(odd)] == planted_ids
    assert logins == []
    told = b.adapter.of_type("relay_misbehaviour")
    # A group_id that is none names no group to report it in.
    assert [e.data["problem"] for e in told] == (["ids"] if field == "msg_id" else [])
    assert all(b.inbox_state(a.mailbox, i) is None for i in planted_ids)


async def test_a_message_relabelled_as_the_receivers_own_is_refused(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """Under the receiver's own mailbox, another member's message would look
    like the fan-out copy of one it sent: refused, and the real one delivered."""
    (a, b), gid = await cluster.group(2)

    def relabel(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "application":
            return [frame]
        return [{**frame, "env": {**env, "sender": b.mailbox}}, frame]

    malicious_relay(b).server_filters.append(relabel)
    await a.send(gid, {"text": "from a"})
    await b.adapter.wait_for(lambda: b.adapter.texts(gid) == ["from a"])
    await b.idle()
    (alert,) = b.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "sender_mismatch"


async def test_a_flood_of_relabelled_copies_raises_one_alert(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """One ciphertext under many forged senders and msg_ids: the alert's id
    comes from the group and epoch, never from the relay's labels (SPEC
    7.1), so the flood raises one alert, and the real message still comes."""
    (a, b, c), gid = await cluster.group(3)
    forged = [b.mailbox, c.mailbox, "x" * 22, "y" * 22]

    def flood(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "application":
            return [frame]
        copies = [
            {**frame, "env": {**env, "sender": s, "msg_id": named_id(f"copy-{n}")}}
            for n, s in enumerate(forged * 10)
        ]
        return [*copies, frame]

    malicious_relay(c).server_filters.append(flood)
    await a.send(gid, {"text": "from a"})
    await c.adapter.wait_for(lambda: c.adapter.texts(gid) == ["from a"])
    await c.idle()
    alerts = [e for e in c.adapter.unique_events() if e.type == "relay_misbehaviour"]
    assert [e.data["reason"] for e in alerts] == ["sender_mismatch"]


# It makes the Python engine's header check fail on purpose, which goes with
# the Python runtime; the node's unchecked key space is pinned by the
# runtime's failed-message vectors.
@pytest.mark.hosts("daemon", "embedded")
async def test_a_copy_failing_before_the_core_takes_no_key_from_the_real_message(
    cluster: Cluster, malicious_relay: Proxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The last resort: a copy under B's key that fails alone before the
    core checked its sender (here a bug in the header check) is recorded in
    the ``unchecked:`` key space, so B's real message is still delivered."""
    (a, b), gid = await cluster.group(2)
    doubled: set[str] = set()
    failed_once: set[str] = set()
    mismatch = engine_mod._header_mismatch

    def failing(env: dict[str, Any], gid_: bytes, head: dict[str, Any]) -> str | None:
        if env["msg_id"] in doubled and env["msg_id"] not in failed_once:
            failed_once.add(env["msg_id"])
            msg = "a bug a relay's frame reaches, before the core"
            raise ValueError(msg)
        return mismatch(env, gid_, head)

    def twice(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "application":
            return [frame]
        doubled.add(env["msg_id"])
        return [frame, frame]

    monkeypatch.setattr(engine_mod, "_header_mismatch", failing)
    malicious_relay(a).server_filters.append(twice)
    await b.send(gid, {"text": "from b"})
    await a.adapter.wait_for(lambda: a.adapter.texts(gid) == ["from b"])
    assert failed_once
    for msg_id in failed_once:
        assert a.inbox_state(f"unchecked:{b.mailbox}", msg_id) == "failed"
        assert a.inbox_state(b.mailbox, msg_id) == "done"
