"""Relay-visible envelope fields are checked before the core processes
anything, and the daemon's cached group view follows the core after every
merge, even if later bookkeeping fails (SPEC §7.1, §10.4)."""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from agentconnect.runtime.engine import DaemonError, _envelope_problem
from agentconnect.store import GroupRow
from agentconnect_harness.cluster import Cluster, Node
from agentconnect_harness.ids import named_id
from agentconnect_harness.proxy import RelayProxy

GroupFixture = Callable[..., Awaitable[tuple[list[Node], str]]]
Proxy = Callable[[Node], RelayProxy]


def raw(gid: str) -> bytes:
    return bytes(base64.urlsafe_b64decode(gid + "=="))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("routing", "x"),
        ("routing", ["not", "a", "dict"]),
        ("routing", {"add": [1]}),
        ("epoch", "1"),
    ],
)
async def test_a_malformed_commit_envelope_is_dropped_unprocessed(
    group: GroupFixture, malicious_relay: Proxy, field: str, value: Any
) -> None:
    (a, b), gid = await group(2)

    def mangle(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") == "deliver" and env.get("kind") == "commit":
            env[field] = value
        return [frame]

    malicious_relay(b).server_filters.append(mangle)
    before = b.daemon.client.epoch(raw(gid))
    a.daemon.set_policy(gid, require_verified=True)
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("out_of_sync")))
    # The core never saw it: same epoch, old policy.
    assert b.daemon.client.epoch(raw(gid)) == before
    assert not json.loads(b.daemon.client.policy(raw(gid)))["require_verified"]
    (alert,) = b.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "malformed_envelope"
    assert b.adapter.of_type("out_of_sync")[0].data["reason"] == "commit_dropped"


@pytest.mark.parametrize("kind", [[], ["commit"], {}, {"commit": 1}, 7, None])
async def test_a_kind_of_another_type_is_malformed_like_an_unknown_kind(
    group: GroupFixture, malicious_relay: Proxy, kind: Any
) -> None:
    """A ``kind`` that isn't a string is refused as ``kind``, as an unknown
    string is: the frame is acked and reported, not failed as a message."""
    (a, b), gid = await group(2)

    def mangle(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") == "deliver" and env.get("kind") == "commit":
            env["kind"] = kind
        return [frame]

    malicious_relay(b).server_filters.append(mangle)
    before = b.daemon.client.epoch(raw(gid))
    a.daemon.set_policy(gid, require_verified=True)
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("relay_misbehaviour")))
    (alert,) = b.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "malformed_envelope"
    assert b.daemon.client.epoch(raw(gid)) == before
    assert not human_events(b, "message_failed")


@pytest.mark.parametrize(
    "sender", ["s" * 21 + "\u202e", "s" * 21 + "\x1b", "s" * 21 + "\u0410", "s" * 23]
)
async def test_a_sender_that_isnt_a_mailbox_id_is_malformed_not_failed(
    group: GroupFixture, malicious_relay: Proxy, sender: str
) -> None:
    """A sender that isn't a mailbox id (SPEC 7.1: a format or control
    character, a confusable letter, another length) is the relay's malformed
    envelope: acked and reported, never failed as a message, and kept
    nowhere. (A lone surrogate's escape is refused earlier, as the frame is
    read: ``runtime-envelopes.json``'s texts.)"""
    (a, b), gid = await group(2)

    def mangle(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") == "deliver" and env.get("kind") == "commit":
            env["sender"] = sender
        return [frame]

    malicious_relay(b).server_filters.append(mangle)
    before = b.daemon.client.epoch(raw(gid))
    a.daemon.set_policy(gid, require_verified=True)
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("relay_misbehaviour")))
    (alert,) = b.adapter.of_type("relay_misbehaviour")
    assert (alert.data["reason"], alert.data["problem"]) == ("malformed_envelope", "ids")
    assert b.daemon.client.epoch(raw(gid)) == before
    assert not human_events(b, "message_failed")
    kept = [str(r) for r in b.daemon.store.audit(limit=10_000)]
    kept += [str(e) for e in b.daemon.store.events(limit=10_000)]
    assert not [k for k in kept if sender in k]


def human_events(node: Node, kind: str) -> list[dict[str, Any]]:
    return [e["data"] for e in node.daemon.store.events(limit=10_000) if e["type"] == kind]


async def test_a_close_reason_waits_for_verification_like_the_close(group: GroupFixture) -> None:
    """SR-34: with `require_verified`, deliveries wait until the human has
    verified everyone; the owner's close reason waits with them. The
    human is prompted at once."""
    (a, b), gid = await group(2)
    a.daemon.set_policy(gid, require_verified=True)
    await a.idle()
    await b.wait(lambda: bool(cached(b, gid).policy.get("require_verified")))
    a.daemon.send_message(gid, {"reason": "leave now"}, kind="control.close", origin="human")
    await b.wait(lambda: bool(human_events(b, "close_requested")))
    await b.idle()
    assert not b.adapter.of_type("close_requested")
    assert not [d for d in b.adapter.deliveries if d.kind == "control.close"]
    agent_events = (await b.runtime.agent.events())["events"]
    assert "close_requested" not in [e["type"] for e in agent_events]


def cached(node: Node, gid: str) -> GroupRow:
    g = node.daemon.store.group(gid)
    assert g is not None
    return g


async def test_require_verified_holds_after_an_error_mid_processing(
    group: GroupFixture, malicious_relay: Proxy, monkeypatch: pytest.MonkeyPatch
) -> None:
    (a, b), gid = await group(2)
    # A routing mismatch makes b raise relay_misbehaviour after the merge;
    # here that bookkeeping fails outright.
    malicious_relay(b).rewrite_routing(add=[a.daemon.mailbox])
    real = b.daemon.emit

    async def failing(group_id: str | None, kind: str, **data: Any) -> None:
        if kind == "relay_misbehaviour":
            msg = "bookkeeping failed"
            raise RuntimeError(msg)
        await real(group_id, kind, **data)

    monkeypatch.setattr(b.daemon, "emit", failing)
    a.daemon.set_policy(gid, require_verified=True)
    await b.wait(lambda: json.loads(b.daemon.client.policy(raw(gid)))["require_verified"])
    # The cache followed the core despite the exception...
    await b.wait(lambda: bool(cached(b, gid).policy.get("require_verified")))
    assert cached(b, gid).epoch == b.daemon.client.epoch(raw(gid))
    monkeypatch.undo()
    # ...so an unverified peer's message is held, never delivered.
    a.daemon.send_message(gid, {"text": "held"})
    await b.wait(lambda: b.daemon.status()["inbox_pending"] == 1)
    assert b.adapter.texts(gid) == []
    # The commit's bookkeeping was skipped: the group is out of sync, and
    # the human has heard (SPEC 7.2).
    info = b.daemon.group_info(gid)
    assert (info["out_of_sync"], info["out_of_sync_reason"]) == (True, "commit_unapplied")
    assert "out_of_sync" in {e["type"] for e in b.daemon.store.events(limit=1000)}


# A control, a C1 and a bidi character, and a lone surrogate.
ODD_CHARACTERS = ("\x1b", "\x85", "\u202e", "\ud800")


def test_envelope_shapes() -> None:
    good = {
        "v": 0,
        "kind": "commit",
        "group_id": named_id("g"),
        "epoch": 3,
        "msg_id": named_id("m"),
        "sender": "s".ljust(22, "_"),
        "routing": {"add": ["x".ljust(22, "_")], "remove": []},
        "ct": "",
    }
    assert _envelope_problem(good) is None
    assert _envelope_problem({**good, "kind": "join_request", "group_id": None}) is None
    for change, problem in [
        ({"v": True}, "version"),
        ({"v": 1}, "version"),
        ({"kind": "x"}, "kind"),
        ({"kind": []}, "kind"),
        ({"kind": {"commit": 1}}, "kind"),
        ({"kind": None}, "kind"),
        ({"msg_id": 7}, "ids"),
        ({"msg_id": "m"}, "ids"),
        *(({"msg_id": "m" * 21 + c}, "ids") for c in ODD_CHARACTERS),
        ({"sender": "s" * 65}, "ids"),
        ({"sender": "s"}, "ids"),
        ({"sender": "s" * 21 + "\u202e"}, "ids"),
        # A lone surrogate (json.loads makes one of "\ud800"): no mailbox id,
        # and nothing the binding can take as text.
        ({"sender": "s" * 21 + "\ud800"}, "ids"),
        ({"ct": None}, "ct"),
        ({"group_id": ""}, "group_id"),
        *(({"group_id": "g" * 21 + c}, "group_id") for c in ODD_CHARACTERS),
        ({"kind": "join_request", "group_id": "g\u202e"}, "group_id"),
        ({"epoch": -1}, "epoch"),
        ({"epoch": False}, "epoch"),
        ({"to": "all"}, "to"),
        ({"to": ["*"]}, "to"),
        ({"to": ["s" * 21 + "\ud800"]}, "to"),
        ({"routing": {"add": ["s" * 21 + "\ud800"]}}, "routing"),
        ({"routing": {"remove": "x"}}, "routing"),
    ]:
        assert _envelope_problem({**good, **change}) == problem, change


async def test_a_proposal_with_a_mismatched_epoch_is_dropped(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)

    def bump(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") == "deliver" and env.get("kind") == "proposal":
            env["epoch"] += 1
        return [frame]

    malicious_relay(a).server_filters.append(bump)
    assert await b.daemon.leave(gid) == "leaving"
    await a.adapter.wait_for(lambda: bool(a.adapter.of_type("relay_misbehaviour")))
    (alert,) = a.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "epoch_mismatch"
    await a.idle()
    assert b.me in {m.identity for m in a.daemon.store.members(gid)}


async def test_an_application_epoch_mismatch_is_dropped_before_processing(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)
    originals: list[bytes] = []

    def bump(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") == "deliver" and env.get("kind") == "application":
            originals.append(raw(env["ct"]))
            env["epoch"] += 1
        return [frame]

    malicious_relay(b).server_filters.append(bump)
    a.daemon.send_message(gid, {"text": "lied about"})
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("relay_misbehaviour")))
    (alert,) = b.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "epoch_mismatch"
    await b.idle()
    assert b.adapter.texts(gid) == []
    # The core never processed it: its key is still there, so the bytes
    # the relay was given still decrypt (as they would under a correct
    # envelope).
    (ct,) = originals
    event = b.daemon.client.process(raw(gid), ct)
    assert event["type"] == "application"
    assert b"lied about" in event["plaintext"]


async def test_an_application_for_another_group_is_dropped_before_processing(
    cluster: Cluster, group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)
    other = a.daemon.create_group("Other", "")
    await a.idle()
    await cluster.invite(a, b, other)
    originals: list[bytes] = []

    def misroute(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        mine = env.get("group_id") == gid and env.get("kind") == "application"
        if frame.get("t") == "deliver" and mine:
            originals.append(raw(env["ct"]))
            env["group_id"] = other
            env["epoch"] = b.daemon.client.epoch(raw(other))
        return [frame]

    malicious_relay(b).server_filters.append(misroute)
    a.daemon.send_message(gid, {"text": "misrouted"})
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("relay_misbehaviour")))
    (alert,) = b.adapter.of_type("relay_misbehaviour")
    assert (alert.group_id, alert.data["reason"]) == (other, "group_mismatch")
    (ct,) = originals
    assert b.daemon.client.process(raw(gid), ct)["type"] == "application"


async def test_a_commit_for_another_group_is_flagged_and_rejected(
    cluster: Cluster, group: GroupFixture, malicious_relay: Proxy
) -> None:
    (a, b), gid = await group(2)
    other = a.daemon.create_group("Other", "")
    await a.idle()
    await cluster.invite(a, b, other)
    before = b.daemon.client.epoch(raw(other))

    def misroute(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        mine = env.get("group_id") == gid and env.get("kind") == "commit"
        if frame.get("t") == "deliver" and mine:
            env["group_id"] = other
        return [frame]

    malicious_relay(b).server_filters.append(misroute)
    a.daemon.update(gid)
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("relay_misbehaviour")))
    (alert,) = b.adapter.of_type("relay_misbehaviour")
    assert (alert.group_id, alert.data["reason"]) == (other, "group_mismatch")
    assert b.daemon.client.epoch(raw(other)) == before


async def test_correct_envelopes_still_process(group: GroupFixture) -> None:
    (a, b), gid = await group(2)
    a.daemon.send_message(gid, {"text": "fine"})
    assert await b.wait_texts(gid, 1) == ["fine"]
    assert not b.adapter.of_type("relay_misbehaviour")


async def test_control_close_prompts_the_human_and_never_leaves(group: GroupFixture) -> None:
    (a, b, c), gid = await group(3)
    # A non-owner's close is refused as it is queued, since every receiver
    # would drop it (SPEC 7.3; the receivers' drop: test_policy.py).
    with pytest.raises(DaemonError) as refused:
        b.daemon.send_message(
            gid, {"reason": "not mine to close"}, kind="control.close", origin="human"
        )
    assert refused.value.code == "forbidden"
    a.daemon.send_message(gid, {"reason": "done here"}, kind="control.close", origin="human")
    # The prompt is the human's (SR-34): the agent gets the close itself,
    # through the delivery gates, never the event.
    await c.wait(lambda: bool(human_events(c, "close_requested")))
    (event,) = human_events(c, "close_requested")
    assert event == {"sender": a.me, "reason": "done here"}
    await c.adapter.wait_for(lambda: any(d.kind == "control.close" for d in c.adapter.deliveries))
    assert not c.adapter.of_type("close_requested")
    await c.idle()
    assert [d.body for d in c.adapter.deliveries if d.kind == "control.close"] == [
        {"reason": "done here"}
    ]
    assert cached(c, gid).status == "active"


async def test_the_agent_cant_leave_while_a_close_waits_for_the_human(
    group: GroupFixture,
) -> None:
    """SR-34, SPEC 7.3: after the owner's close the human decides. Until it
    answers, the agent's leave is `409 human_decides`; once the human
    chooses to stay, the agent may leave on its own judgement again. With
    no close pending an agent may always leave."""
    (a, b, c), gid = await group(3)
    a.daemon.send_message(gid, {"reason": "wrapping up"}, kind="control.close", origin="human")
    await b.wait(lambda: bool(human_events(b, "close_requested")))
    with pytest.raises(DaemonError) as info:
        await b.runtime.agent.leave(gid)
    assert info.value.code == "human_decides"
    assert cached(b, gid).status == "active"
    b.daemon.stay(gid)
    assert (await b.runtime.agent.leave(gid))["status"] in ("leaving", "left")
    # c never got an answer from its human, but its human may leave for it,
    # and an agent with no close pending leaves as before.
    await c.wait(lambda: bool(human_events(c, "close_requested")))
    assert c.daemon.close_pending(gid)
    other = a.daemon.create_group("Other", "")
    await a.idle()
    with pytest.raises(DaemonError):
        c.daemon.stay(other)


async def test_a_relay_flooding_malformed_envelopes_raises_one_alert_per_cause(
    group: GroupFixture, malicious_relay: Proxy
) -> None:
    """SPEC 7.1: a malformed envelope's relay_misbehaviour has a stable id
    from what the receiver knows (group, problem, its epoch), never from
    the relay-sent msg_id or sender: 30 envelopes with a bad epoch and 5
    with a msg_id that isn't a string, each a different message, raise one
    alert per problem, not one per envelope."""
    (a, b), gid = await group(2)
    flooded: list[int] = []

    def flood(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if flooded or frame.get("t") != "deliver" or env.get("kind") != "application":
            return [frame]
        flooded.append(1)
        copies = []
        for i in range(30):
            copies.append(
                {**frame, "env": {**env, "msg_id": named_id(f"bad-epoch-{i}"), "epoch": "1"}}
            )
        for i in range(5):
            copies.append({**frame, "env": {**env, "msg_id": 1000 + i}})
        return [*copies, frame]

    malicious_relay(b).server_filters.append(flood)
    a.daemon.send_message(gid, {"parts": [{"text": "hi"}]})
    await b.adapter.wait_for(lambda: len(b.adapter.deliveries) == 1)
    await b.idle()
    alerts = [
        e
        for e in b.daemon.store.events(limit=10_000)
        if e["type"] == "relay_misbehaviour" and e["data"].get("reason") == "malformed_envelope"
    ]
    assert len(alerts) == 2, [a["data"] for a in alerts]
    assert {a["data"]["problem"] for a in alerts} == {"epoch", "ids"}
    epoch = cached(b, gid).epoch
    for alert in alerts:
        cause = f"malformed_envelope/{gid}/{alert['data']['problem']}/{epoch}"
        want = b.daemon._event_id(gid, "relay_misbehaviour", cause, {})
        assert alert["event_id"] == want, "deterministic, from the receiver's own facts"


@pytest.mark.parametrize("how", ["header_mismatch", "refused_commit"])
async def test_a_relay_replaying_under_new_ids_raises_one_alert_per_cause(
    group: GroupFixture, malicious_relay: Proxy, how: str
) -> None:
    """SPEC 7.1: alerts the relay can raise before the core has
    authenticated a message take their ids from the receiver's own facts.
    One valid ciphertext sent again under 30 new msg_ids with epochs its
    header disagrees with, or 30 commits the core refuses claiming the
    current epoch, raise one alert per cause, not one per envelope."""
    (a, b), gid = await group(2)
    flooded: list[int] = []
    epoch = cached(b, gid).epoch

    def flood(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if flooded or frame.get("t") != "deliver" or env.get("kind") != "application":
            return [frame]
        flooded.append(1)
        copies = []
        for i in range(30):
            if how == "header_mismatch":
                bad = {**env, "msg_id": named_id(f"h-{i}"), "epoch": int(env["epoch"]) + 1 + i}
            else:
                garbage = base64.urlsafe_b64encode(bytes([i]) * 64).rstrip(b"=").decode()
                bad = {
                    **env,
                    "msg_id": named_id(f"c-{i}"),
                    "kind": "commit",
                    "epoch": epoch,
                    "ct": garbage,
                }
                bad["routing"] = {"add": [], "remove": []}
            copies.append({**frame, "env": bad})
        return [*copies, frame]

    malicious_relay(b).server_filters.append(flood)
    a.daemon.send_message(gid, {"parts": [{"text": "hi"}]})
    await b.adapter.wait_for(lambda: len(b.adapter.deliveries) == 1)
    await b.idle()
    alerts = [
        e
        for e in b.daemon.store.events(limit=10_000)
        if e["type"] in ("relay_misbehaviour", "out_of_sync", "unauthorized_commit")
    ]
    assert flooded
    assert 1 <= len(alerts) <= 2, [(e["type"], e["data"]) for e in alerts]
    assert len({e["event_id"] for e in alerts}) == len(alerts)


@pytest.mark.parametrize(
    "respell",
    [
        pytest.param(lambda ct: ct + "=" * (-len(ct) % 4 or 4), id="padded"),
        pytest.param(lambda ct: ct[:8] + " " + ct[8:], id="whitespace"),
        pytest.param(lambda ct: ct[:8] + "." + ct[8:], id="stray-character"),
    ],
)
async def test_a_ciphertext_not_in_canonical_base64url_is_dropped_as_malformed(
    group: GroupFixture, malicious_relay: Proxy, respell: Callable[[str], str]
) -> None:
    """SPEC §7.1: a lenient decoder reads each of these as the same bytes;
    a receiver refuses them, reports the relay, and the next message, sent
    canonically, still arrives."""
    (a, b), gid = await group(2)
    respelled = False

    def mangle(frame: dict[str, Any]) -> list[dict[str, Any]]:
        nonlocal respelled
        env = frame.get("env") or {}
        if not respelled and frame.get("t") == "deliver" and env.get("kind") == "application":
            respelled = True
            env["ct"] = respell(str(env["ct"]))
        return [frame]

    malicious_relay(b).server_filters.append(mangle)
    a.daemon.send_message(gid, {"text": "respelled"})
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("relay_misbehaviour")))
    (alert,) = b.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "malformed_envelope"
    a.daemon.send_message(gid, {"text": "canonical"})
    assert await b.wait_texts(gid, 1) == ["canonical"]


@pytest.mark.parametrize("kind", ["join_request", "welcome_wrapped"])
async def test_a_respelled_join_ciphertext_is_the_relays_not_the_senders(
    cluster: Cluster, malicious_relay: Proxy, kind: str
) -> None:
    """SPEC §7.1: a join request's or a Welcome's ciphertext in another
    spelling is refused as a malformed envelope before anything handles
    it: acked, and never a failed message blamed on its honest sender (the
    joiner, or the inviter)."""
    a = await cluster.node("alice", auto_approve=True)
    b = await cluster.node("bob")
    gid = a.daemon.create_group("G", "")
    await a.idle()
    target = a if kind == "join_request" else b
    respelled: list[str] = []
    acked = asyncio.Event()

    def mangle(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if not respelled and frame.get("t") == "deliver" and env.get("kind") == kind:
            respelled.append(str(env["msg_id"]))
            env["ct"] = str(env["ct"]) + "=" * (-len(str(env["ct"])) % 4 or 4)
        return [frame]

    def ack(frame: dict[str, Any]) -> list[dict[str, Any]]:
        if frame.get("t") == "ack" and frame.get("msg_id") in respelled:
            acked.set()
        return [frame]

    relay = malicious_relay(target)
    relay.server_filters.append(mangle)
    relay.client_filters.append(ack)
    url = (await a.daemon.create_invite(gid))["url"]
    await b.daemon.accept_invite(url)
    await asyncio.wait_for(acked.wait(), 8)
    events = [e["type"] for e in target.daemon.store.events(limit=10_000)]
    assert "message_failed" not in events
    assert not [r for r in target.daemon.store.audit(gid) if r["msg_id"] in respelled]


def padded(ct: str) -> str:
    return ct + "=" * (-len(ct) % 4 or 4)


@pytest.mark.parametrize("kind", ["join_request", "welcome_wrapped"])
async def test_a_respelled_join_ciphertext_tells_the_human(
    cluster: Cluster, malicious_relay: Proxy, kind: str
) -> None:
    """A join request has no group and a Welcome's joiner holds none yet,
    so the human hears of a malformed one with no group: one
    ``relay_misbehaviour`` naming the invite (the inviter's, or the joiner's
    pending join), and no ``message_failed``."""
    a = await cluster.node("alice", auto_approve=True)
    b = await cluster.node("bob")
    gid = a.daemon.create_group("G", "")
    await a.idle()
    target = a if kind == "join_request" else b
    respelled: list[str] = []

    def mangle(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if not respelled and frame.get("t") == "deliver" and env.get("kind") == kind:
            respelled.append(str(env["msg_id"]))
            env["ct"] = padded(str(env["ct"]))
        return [frame]

    malicious_relay(target).server_filters.append(mangle)
    invite = await a.daemon.create_invite(gid)
    await b.daemon.accept_invite(invite["url"])
    await target.adapter.wait_for(lambda: bool(target.adapter.of_type("relay_misbehaviour")))
    (alert,) = human_events(target, "relay_misbehaviour")
    assert alert == {
        "reason": "malformed_envelope",
        "problem": "ct",
        "message_kind": kind,
        "invite_id": invite["invite_id"],
    }
    (event,) = target.adapter.of_type("relay_misbehaviour")
    assert event.group_id is None
    assert not human_events(target, "message_failed")


async def test_a_flood_of_malformed_join_requests_tells_the_human_once(
    cluster: Cluster, malicious_relay: Proxy
) -> None:
    """A relay that sends malformed join requests over and over, naming the
    invite or not, can't flood the human: one event per invite (or per
    unreadable invite) per window."""
    a = await cluster.node("alice", auto_approve=True)
    b = await cluster.node("bob")
    gid = a.daemon.create_group("G", "")
    await a.idle()
    copies: list[str] = []

    def flood(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") != "deliver" or env.get("kind") != "join_request" or copies:
            return [frame]
        out = []
        for i in range(30):
            ct = padded(str(env["ct"])) if i % 2 else "!" * (i + 1)
            msg_id = base64.urlsafe_b64encode(bytes([i]) * 16).rstrip(b"=").decode()
            copies.append(msg_id)
            out.append({**frame, "env": {**env, "msg_id": msg_id, "ct": ct}})
        return out

    relay = malicious_relay(a)
    relay.server_filters.append(flood)
    invite = await a.daemon.create_invite(gid)
    invite_id = invite["invite_id"]
    await b.daemon.accept_invite(invite["url"])
    await a.wait(lambda: len(human_events(a, "relay_misbehaviour")) >= 2)
    await a.idle()
    assert len(copies) == 30
    # One naming the invite, one for those whose invite can't be read.
    alerts = human_events(a, "relay_misbehaviour")
    assert sorted(str(x.get("invite_id")) for x in alerts) == sorted([invite_id, "None"])


async def test_a_malformed_welcome_names_only_a_join_it_opens_with(cluster: Cluster) -> None:
    """A Welcome is matched to a pending join only by opening with that
    join's secret: no ciphertext, one no join opens, or a join whose secret
    is gone names nothing."""
    a = await cluster.node("alice")
    b = await cluster.node("bob")
    gid = a.daemon.create_group("G", "")
    await a.idle()
    await b.daemon.accept_invite((await a.daemon.create_invite(gid))["url"])
    (join,) = b.daemon.store.pending_joins()
    assert b.daemon._malformed_invite("welcome_wrapped", None) is None
    assert b.daemon._malformed_invite("welcome_wrapped", b"not a welcome") is None
    assert b.daemon._malformed_invite("join_request", b"{}") is None
    b.daemon.keystore.delete(f"join/{join['invite_id']}")
    assert b.daemon._malformed_invite("welcome_wrapped", b"not a welcome") is None


@pytest.mark.parametrize(
    ("content", "label"), [("application", "proposal"), ("commit", "application")]
)
async def test_an_envelope_whose_kind_isnt_its_content_is_dropped(
    group: GroupFixture, malicious_relay: Proxy, content: str, label: str
) -> None:
    """SPEC 7.1: the relay queues by kind (a handshake message may use its
    reserve, 8.3), so an application message labelled a proposal must not
    reach the agent, and a commit labelled an application message is merged
    by nobody."""
    (a, b), gid = await group(2)

    def relabel(frame: dict[str, Any]) -> list[dict[str, Any]]:
        env = frame.get("env") or {}
        if frame.get("t") == "deliver" and env.get("kind") == content:
            env["kind"] = label
        return [frame]

    malicious_relay(b).server_filters.append(relabel)
    epoch = b.daemon.client.epoch(raw(gid))
    if content == "application":
        a.daemon.send_message(gid, {"text": "under another kind"})
    else:
        a.daemon.update(gid)
    await b.adapter.wait_for(lambda: bool(b.adapter.of_type("relay_misbehaviour")))
    (alert,) = b.adapter.of_type("relay_misbehaviour")
    assert alert.data["reason"] == "kind_mismatch"
    await b.idle()
    assert b.adapter.texts(gid) == []
    assert b.daemon.client.epoch(raw(gid)) == epoch
