"""The restricted profile (ADR-007 Decision 6): a tier group's limits, its
daily budgets and its framing. Values are defaults the human may change up to
a ceiling; nothing goes past one."""

from __future__ import annotations

import random
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from agentconnect.adapter import Delivery, RecordingAdapter, Sender
from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.identity import Seeded
from agentconnect.isolation import PeerGate
from agentconnect.keystore import FileKeystore
from agentconnect.payloads import message_payload
from agentconnect.policy import Inbound, Outbound, Settings, Verdict
from agentconnect.runtime import ApiError, Options, Runtime
from agentconnect.runtime.engine import _max_turns
from agentconnect.runtime.tier import LIMITS, clamp_settings, restricted_limits
from agentconnect.runtime.trust import PINNED, _caps, widens
from agentconnect.store import Store
from agentconnect_sdk.models import Message, parse_payload

NOW = 1_800_000_000

DEFAULTS = {
    "max_message_bytes": 16 * 1024,
    "sender_per_minute": 4,
    "connection_messages_per_day": 100,
    "rule_messages_per_day": 1000,
    "rule_bytes_per_day": 16 * 1024 * 1024,
    "task_per_minute": 20,
    "connection_task_updates_per_day": 200,
    "endpoint_sends_per_day": 100,
    "max_agent_turns": 4,
    "max_members": 2,
    "lifetime_secs": 24 * 3600,
}
CEILINGS = {
    "max_message_bytes": 64 * 1024,
    "sender_per_minute": 30,
    "connection_messages_per_day": 1000,
    "rule_messages_per_day": 10_000,
    "rule_bytes_per_day": 256 * 1024 * 1024,
    "task_per_minute": 300,
    "connection_task_updates_per_day": 2000,
    "endpoint_sends_per_day": 1000,
    "max_agent_turns": 20,
    "max_members": 2,
    "lifetime_secs": 7 * 24 * 3600,
}


def test_the_profile_is_the_adrs_table() -> None:
    assert {x.name: x.default for x in LIMITS} == DEFAULTS
    assert {x.name: x.ceiling for x in LIMITS} == CEILINGS
    assert restricted_limits() == DEFAULTS


def test_a_human_may_change_a_limit_up_to_its_ceiling_only() -> None:
    assert restricted_limits({"sender_per_minute": 30})["sender_per_minute"] == 30
    assert restricted_limits({"lifetime_secs": 60})["lifetime_secs"] == 60
    for bad in (
        {"sender_per_minute": 31},
        {"max_members": 3},
        {"lifetime_secs": 7 * 24 * 3600 + 1},
        {"max_agent_turns": 0},
        {"max_message_bytes": True},
        {"max_message_bytes": "16"},
        {"allow_files": True},
    ):
        with pytest.raises(ValueError, match=next(iter(bad))):
            restricted_limits(bad)


def test_a_tier_groups_settings_are_clamped_to_its_profile() -> None:
    wide = Settings(
        max_message_bytes=1 << 20,
        sender_per_minute=600,
        task_per_minute=600,
        allow_files=True,
        frame_text=False,
        senders={"ac:v0:x": {"sender_per_minute": 600, "allow_files": True}},
    )
    limits = restricted_limits({"sender_per_minute": 10})
    got = clamp_settings(wide, limits)
    assert got.max_message_bytes == DEFAULTS["max_message_bytes"]
    assert got.sender_per_minute == 10
    assert got.task_per_minute == DEFAULTS["task_per_minute"]
    assert got.allow_files is False
    assert got.frame_text is True
    sender = got.limits("ac:v0:x")
    assert sender.sender_per_minute == 10
    assert sender.allow_files is False
    # Lower settings stay lower.
    narrow = Settings(max_message_bytes=1024, sender_per_minute=1)
    assert clamp_settings(narrow, limits).max_message_bytes == 1024
    assert clamp_settings(narrow, limits).sender_per_minute == 1


def test_a_tier_groups_loop_guard_is_its_profiles() -> None:
    policy: dict[str, Any] = {"loop_guard": {"max_agent_turns": 20}}
    assert _max_turns(policy) == 20
    assert _max_turns(policy, tier=4) == 4
    assert _max_turns({"loop_guard": {"max_agent_turns": 2}}, tier=4) == 2


@pytest.fixture
async def runtime(tmp_path: Path, rng: random.Random) -> AsyncIterator[Runtime]:
    rt = Runtime(
        Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=tmp_path / "data",
            keystore="file",
        ),
        adapters=[RecordingAdapter()],
        clock=FakeClock(datetime.fromtimestamp(NOW, UTC)),
        keystore=FileKeystore(tmp_path / "data" / "keys"),
        options=Options(testing=Seeded(rng.getrandbits(63))),
        serve_api=False,
    )
    yield rt
    await rt.stop(flush=0)


def _tier_group(
    rt: Runtime, limits: dict[str, Any] | None = None, lifetime: int | None = None
) -> str:
    """A tier group whose stranger a rule with ``limits`` connected."""
    engine = rt._engine
    gid = engine.create_group("tier", "")
    engine.store.update_group(gid, tier=True)
    engine.store.put_trust_rule(
        {
            "name": "door",
            "kind": "open",
            "enabled": True,
            "created_at": NOW,
            "changed_at": NOW,
            "caps": {"lifetime_secs": lifetime, "restricted": limits or {}},
            "profile": "restricted",
            "purpose": "",
            "fields": {},
        }
    )
    engine.store.add_auto_connection(
        {
            "group_id": gid,
            "identity": "ac:v0:stranger",
            "rule": "door",
            "anchor": "open",
            "via": "knock",
            "request_id": "k1",
            "rule_hash": "h",
            "approved_at": NOW,
        }
    )
    return gid


async def test_the_engine_applies_the_rules_profile_to_its_tier_group(runtime: Runtime) -> None:
    engine = runtime._engine
    own = engine.create_group("own", "")
    gid = _tier_group(runtime, {"sender_per_minute": 9})
    assert engine.tier_limits(own) is None
    assert engine.tier_limits(gid) == {**DEFAULTS, "sender_per_minute": 9}
    assert engine.safety.settings(gid).sender_per_minute == 9
    assert engine.safety.settings(gid).allow_files is False
    assert engine.safety.settings(own).max_message_bytes > DEFAULTS["max_message_bytes"]


async def test_a_tier_group_with_no_rule_or_a_bad_one_gets_the_defaults(
    runtime: Runtime,
) -> None:
    engine = runtime._engine
    gid = engine.create_group("tier", "")
    engine.store.update_group(gid, tier=True)
    assert engine.tier_limits(gid) == DEFAULTS
    bad = _tier_group(runtime, {"sender_per_minute": 10_000})
    assert engine.tier_limits(bad) == DEFAULTS


async def test_a_tier_group_has_room_for_its_stranger_only(runtime: Runtime) -> None:
    """max_members 2, whatever the group policy says: no replicas."""
    engine = runtime._engine
    own = engine.create_group("own", "")
    gid = _tier_group(runtime)
    assert engine.groups.room(gid) == 1
    room = engine.groups.room(own)
    assert room is not None
    assert room > 1


async def test_a_tier_groups_deliveries_say_so_and_carry_the_notice(runtime: Runtime) -> None:
    engine = runtime._engine
    own = engine.create_group("own", "")
    gid = _tier_group(runtime)
    for group_id, tier in ((gid, "restricted"), (own, None)):
        stored = _delivery(group_id, frame_text=False)
        framed = engine._framed(stored, "recording")
        assert framed.tier == tier
        view = engine._view(group_id)
        assert view is not None
        payload = message_payload(view, framed)
        assert payload.get("tier") == tier
        if tier is not None:
            assert framed.frame_text is True
            assert payload["notice"]
            parsed = parse_payload(payload)
            assert isinstance(parsed, Message)
            assert parsed.tier == "restricted"
    assert Delivery.from_json(_delivery(gid, tier="restricted").to_json()).tier == "restricted"


def _delivery(group_id: str, **over: Any) -> Delivery:
    d = Delivery(
        group_id=group_id,
        msg_id="m1",
        kind="a2a.message",
        body={"parts": [{"text": "hi"}]},
        sender=Sender("ac:v0:stranger", "i1", "stranger", verified=False),
        to=["*"],
        addressed_to_me=True,
        scope="",
        trust_state={"self": "unverified"},
        origin="agent",
        hop=1,
        inner={"kind": "a2a.message"},
    )
    return replace(d, **over)


def _in(gid: str, n: int, *, kind: str = "a2a.message", size: int = 100, **over: Any) -> Inbound:
    inner: dict[str, Any] = {"kind": kind, "body": {"parts": [{"text": f"m{n}"}]}}
    if kind == "a2a.task_status":
        inner["body"] = {"id": f"t{n}", "status": {"state": "working"}}
    values: dict[str, Any] = {
        "group_id": gid,
        "sender": "ac:v0:stranger",
        "instance": "i1",
        "inner": inner,
        "size": size,
        "owner": None,
        "hop": 1,
        "max_turns": 4,
        "addressed": True,
    }
    values.update(over)
    return Inbound(**values)


def _tier_events(engine: Any) -> list[dict[str, Any]]:
    return [e for e in engine.store.events() if e["type"] == "tier_budget_exhausted"]


async def test_a_used_up_connection_budget_drops_silently_and_tells_the_human_once(
    runtime: Runtime,
) -> None:
    engine = runtime._engine
    gid = _tier_group(runtime, {"connection_messages_per_day": 3, "sender_per_minute": 30})
    own = engine.create_group("own", "")
    got = [engine.safety.admit(_in(gid, n)) for n in range(5)]
    assert got[:3] == [None, None, None]
    assert [d.reason for d in got[3:] if d is not None] == ["tier_budget", "tier_budget"]
    # Not a violation of the sender's, and the human hears once a day.
    assert engine.safety.violation(gid, "ac:v0:stranger", "tier_budget") is None
    events = _tier_events(engine)
    assert [e["data"] for e in events] == [{"rule": "door"}]
    assert not engine.store.agent_visible(events[0]["event_id"])
    # The reconnect drain doesn't pass it; a journal replay isn't counted again.
    exempt = _in(gid, 9, drain_exempt=lambda: True)
    assert getattr(engine.safety.admit(exempt), "reason", None) == "tier_budget"
    assert engine.safety.admit(_in(gid, 9, replayed=True)) is None
    # Another group isn't held to it.
    assert all(engine.safety.admit(_in(own, n)) is None for n in range(4))
    # The next day it starts again.
    clock = engine.clock
    assert isinstance(clock, FakeClock)
    clock.advance(86_400)
    assert engine.safety.admit(_in(gid, 10)) is None
    assert len(_tier_events(engine)) == 1


async def test_task_updates_have_their_own_budget(runtime: Runtime) -> None:
    engine = runtime._engine
    gid = _tier_group(
        runtime, {"connection_task_updates_per_day": 2, "connection_messages_per_day": 1}
    )
    task = [
        engine.safety.admit(_in(gid, n, kind="a2a.task_status", requested=True)) for n in range(3)
    ]
    assert [d is None for d in task] == [True, True, False]
    assert engine.safety.admit(_in(gid, 5)) is None


async def test_the_rules_budgets_bound_all_its_connections(runtime: Runtime) -> None:
    engine = runtime._engine
    gid = _tier_group(runtime, {"rule_bytes_per_day": 250, "max_message_bytes": 200})
    assert engine.safety.admit(_in(gid, 1, size=200)) is None
    dropped = engine.safety.admit(_in(gid, 2, size=100))
    assert dropped is not None
    assert dropped.reason == "tier_budget"


async def test_the_endpoints_sends_have_a_budget(runtime: Runtime) -> None:
    engine = runtime._engine
    gid = _tier_group(runtime, {"endpoint_sends_per_day": 1})

    def out(n: int, **over: Any) -> Outbound:
        values: dict[str, Any] = {
            "group_id": gid,
            "sender": engine.me,
            "instance": "me",
            "inner": {"kind": "a2a.message", "body": {"parts": [{"text": f"r{n}"}]}},
            "size": 50,
            "internal": False,
        }
        values.update(over)
        return Outbound(**values)

    assert engine.safety.outbound(out(1)).verdict is Verdict.DELIVER
    assert engine.safety.outbound(out(2)).reason == "tier_budget"
    # The daemon's own sends (cards, loop-guard pauses) aren't the endpoint's.
    assert engine.safety.outbound(out(3, internal=True)).verdict is Verdict.DELIVER


def test_budgets_are_kept_in_the_store_across_a_restart(tmp_path: Path, rng: random.Random) -> None:
    key = rng.randbytes(32)
    store = Store(tmp_path / "d.sqlite3", key)
    assert store.tier_budget_take([("k", 2, 3)], day=1)
    assert not store.tier_budget_take([("k", 2, 3)], day=1)
    store.close()
    store = Store(tmp_path / "d.sqlite3", key)
    try:
        assert not store.tier_budget_take([("k", 2, 3)], day=1)
        # All or nothing: one budget that can't take it takes none.
        assert not store.tier_budget_take([("a", 1, 5), ("k", 2, 3)], day=1)
        assert store.tier_budget_take([("a", 5, 5)], day=1)
        assert store.tier_budget_take([("k", 3, 3)], day=2)
        store.tier_budget_purge(before_day=2)
        assert store.tier_budget_take([("a", 5, 5)], day=2)
    finally:
        store.close()


@pytest.mark.parametrize(
    ("caps_lifetime", "profile_lifetime", "want"),
    [
        (None, None, 86_400),  # no lifetime of its own: the profile's day
        (30 * 86_400, None, 86_400),  # the profile's is shorter
        (3600, None, 3600),  # the rule's is shorter
        (30 * 86_400, 7 * 86_400, 7 * 86_400),  # never past the ceiling
        (None, 10**9, 86_400),  # a stored value that isn't valid: the default
    ],
)
async def test_a_restricted_connection_lasts_no_longer_than_its_profile(
    runtime: Runtime, caps_lifetime: int | None, profile_lifetime: int | None, want: int
) -> None:
    engine = runtime._engine
    limits = {} if profile_lifetime is None else {"lifetime_secs": profile_lifetime}
    gid = _tier_group(runtime, limits, lifetime=caps_lifetime)
    assert engine.rules.expiry("door", NOW) == NOW + want
    conn = engine.store.auto_connections(gid)["ac:v0:stranger"]
    assert engine.rules.ends_at(conn) == NOW + want


CAPS = {"new_per_hour": 1, "new_per_day": 2, "open_at_once": 3, "lifetime_secs": 60}


def test_a_rules_caps_take_the_restricted_profiles_changes() -> None:
    """The human changes a profile value through the rule's caps, checked
    against its ceiling."""
    got = _caps({**CAPS, "restricted": {"connection_messages_per_day": 50}}, PINNED)
    assert got["restricted"] == {"connection_messages_per_day": 50}
    for bad in ({"connection_messages_per_day": 1001}, {"nope": 1}, [1]):
        with pytest.raises(ApiError) as e:
            _caps({**CAPS, "restricted": bad}, PINNED)
        assert e.value.code == "bad_request"


async def test_profile_changes_need_the_restricted_profile(runtime: Runtime) -> None:
    engine = runtime._engine
    engine.rules.gate = PeerGate(enabled=True, config_locked=True)
    body = {
        "action": "create",
        "name": "pinned",
        "kind": "pinned",
        "fields": {"entries": [{"identity": "ac:v0:" + "A" * 43}]},
        "caps": {**CAPS, "restricted": {"sender_per_minute": 10}},
    }
    with pytest.raises(ApiError) as e:
        engine.rules.preview(body)
    assert (e.value.status, e.value.code) == (400, "bad_request")
    assert "restricted" in str(e.value)


def test_raising_a_restricted_limit_widens_a_rule() -> None:
    def rule(restricted: dict[str, int]) -> dict[str, Any]:
        return {
            "caps": {**CAPS, "restricted": restricted},
            "profile": "restricted",
            "fields": {"entries": []},
        }

    assert widens(rule({"sender_per_minute": 4}), rule({"sender_per_minute": 9}), PINNED)
    assert not widens(rule({"sender_per_minute": 9}), rule({"sender_per_minute": 4}), PINNED)
    # Unset is the default: setting it higher widens, lower doesn't.
    assert widens(rule({}), rule({"sender_per_minute": 5}), PINNED)
    assert not widens(rule({}), rule({"sender_per_minute": 3}), PINNED)
    # A stored set that isn't valid counts as the defaults.
    assert not widens(rule({"sender_per_minute": 10_000}), rule({}), PINNED)


async def test_every_tier_group_gets_the_profiles_lifetime_whatever_made_it(
    runtime: Runtime,
) -> None:
    """Keyed on the group's tier, not the rule's profile: a standard rule's
    connection in a tier group still ends within the profile's lifetime."""
    engine = runtime._engine
    gid = _tier_group(runtime, {"lifetime_secs": 3600})
    rule = engine.store.trust_rule("door")
    assert rule is not None
    engine.store.put_trust_rule({**rule, "profile": "standard"})
    conn = engine.store.auto_connections(gid)["ac:v0:stranger"]
    assert engine.rules.ends_at(conn) == NOW + 3600
    engine.store.update_group(gid, tier=False)
    assert engine.rules.ends_at(conn) is None
