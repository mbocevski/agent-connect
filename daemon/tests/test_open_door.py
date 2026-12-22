"""The open door (ADR-007 Decision 6): an `open` rule approves any knock on its
listing into the restricted tier. Creating one is the human's, in the
separate-OS-user mode, with a restricted endpoint, and never while the
listing says a human approves every connection."""

from __future__ import annotations

import asyncio
import json
import random
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from agentconnect.clock import FakeClock
from agentconnect.config import Config
from agentconnect.failpoints import SimulatedCrash
from agentconnect.identity import Seeded
from agentconnect.isolation import PeerGate
from agentconnect.keystore import FileKeystore
from agentconnect.runtime import ApiError, Options, Runtime
from agentconnect.runtime.evaluation import still_approves
from agentconnect.runtime.trust import (
    KINDS,
    OPEN,
    OPEN_DOOR_SENTENCE,
    PROBING_WARNING,
    Anchor,
    Request,
    rule_hash,
    says_human_approves,
)
from agentconnect.tasks import cancel_and_wait

NOW = 1_800_000_000
DIR = "directory.example.org"
LISTING = {"directory": DIR, "name": "helper"}


def _runtime(tmp_path: Path, rng: random.Random) -> Runtime:
    return Runtime(
        Config(
            relay_url="ws://127.0.0.1:1",
            relay_host="127.0.0.1:1",
            data_dir=tmp_path / "data",
            keystore="file",
        ),
        clock=FakeClock(datetime.fromtimestamp(NOW, UTC)),
        keystore=FileKeystore(tmp_path / "data" / "keys"),
        options=Options(testing=Seeded(rng.getrandbits(63))),
        serve_api=False,
    )


@pytest.fixture
async def rt(tmp_path: Path, rng: random.Random) -> AsyncIterator[Runtime]:
    runtime = _runtime(tmp_path, rng)
    yield runtime
    await runtime.stop(flush=0)


def _mode(rt: Runtime, *, endpoint: bool = True) -> None:
    """The separate-OS-user mode, with a restricted tier to serve or not."""
    rt._engine.rules.gate = PeerGate(
        enabled=True,
        config_locked=True,
        restricted_uids=[60_001] if endpoint else [],
        restricted_dir=Path("/run/agentconnect-restricted") if endpoint else None,
    )


def _body(**over: Any) -> dict[str, Any]:
    return {"action": "create", "name": "door", "kind": "open", "fields": dict(LISTING), **over}


def _refused(rt: Runtime, body: dict[str, Any]) -> tuple[int, str, str]:
    with pytest.raises(ApiError) as e:
        rt._engine.rules.preview(body)
    return e.value.status, e.value.code, str(e.value)


def _listing(rt: Runtime, description: str) -> None:
    """The daemon's published listing on LISTING, with this description."""
    rt._engine.store.put_listing(
        {
            "directory": DIR,
            "name": LISTING["name"],
            "state": "published",
            "content": json.dumps({"name": "Helper", "description": description}),
            "token": "{}",
            "token_expires_at": NOW + 86_400,
            "created_at": NOW,
            "updated_at": NOW,
        }
    )


async def test_the_open_kind_is_registered() -> None:
    assert KINDS["open"] is OPEN
    assert OPEN.anchor == "open"


async def test_an_open_rule_has_the_designs_caps_and_the_restricted_profile(rt: Runtime) -> None:
    _mode(rt)
    preview = rt._engine.rules.preview(_body())
    after = preview["after"]
    assert after["caps"] == {
        "new_per_hour": 4,
        "new_per_day": 24,
        "open_at_once": 16,
        "lifetime_secs": 86_400,
    }
    assert after["profile"] == "restricted"
    assert after["fields"] == LISTING
    assert PROBING_WARNING in preview["notes"]
    assert PROBING_WARNING == ("Assume you are being probed: keep the caps and the lifetime tight.")
    await rt._engine.rules.commit({**_body(), "hash": preview["hash"]})
    stored = rt._engine.store.trust_rule("door")
    assert stored is not None
    assert stored["profile"] == "restricted"


@pytest.mark.parametrize(
    ("caps", "over"),
    [
        ({"new_per_hour": 81}, "new_per_hour"),
        ({"new_per_day": 81}, "new_per_day"),
        ({"open_at_once": 65}, "open_at_once"),
        ({"lifetime_secs": 7 * 86_400 + 1}, "lifetime_secs"),
        ({"lifetime_secs": None}, "lifetime_secs"),
    ],
)
async def test_an_open_rules_caps_stop_at_their_ceilings(
    rt: Runtime, caps: dict[str, Any], over: str
) -> None:
    _mode(rt)
    full = {"new_per_hour": 4, "new_per_day": 24, "open_at_once": 16, "lifetime_secs": 86_400}
    status, code, message = _refused(rt, _body(caps={**full, **caps}))
    assert (status, code) == (409, "over_ceiling")
    assert over in message


async def test_an_open_rule_is_always_restricted(rt: Runtime) -> None:
    """--same-agent (the standard profile) is refused for the open kind."""
    _mode(rt)
    status, code, _ = _refused(rt, _body(profile="standard"))
    assert (status, code) == (400, "open_is_restricted")


async def test_an_open_rule_needs_a_restricted_endpoint_and_the_mode(rt: Runtime) -> None:
    _mode(rt, endpoint=False)
    assert _refused(rt, _body())[:2] == (409, "no_restricted_endpoint")
    rt._engine.rules.gate = PeerGate()
    assert _refused(rt, _body())[:2] == (409, "needs_isolation")


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"directory": DIR},
        {"directory": DIR, "name": "Not A Name"},
        {"directory": "", "name": "helper"},
        {"directory": DIR, "name": "helper", "more": 1},
        {"directory": f"{DIR}/a", "name": "helper"},
    ],
)
async def test_an_open_rule_names_one_listing(rt: Runtime, fields: dict[str, Any]) -> None:
    _mode(rt)
    assert _refused(rt, _body(fields=fields))[:2] == (400, "bad_request")


async def test_one_open_rule_per_listing(rt: Runtime) -> None:
    _mode(rt)
    preview = rt._engine.rules.preview(_body())
    await rt._engine.rules.commit({**_body(), "hash": preview["hash"]})
    assert _refused(rt, _body(name="door-2"))[:2] == (409, "listing_has_open_rule")
    # Another listing may have its own.
    other = _body(name="door-3", fields={"directory": DIR, "name": "other"})
    assert rt._engine.rules.preview(other)["after"]["fields"]["name"] == "other"


@pytest.mark.parametrize(
    "description",
    [
        "A human approves every connection.",
        "Every knock waits until a HUMAN APPROVES it.",
    ],
)
async def test_a_listing_that_says_a_human_approves_refuses_an_open_rule(
    rt: Runtime, description: str
) -> None:
    _mode(rt)
    _listing(rt, description)
    status, code, message = _refused(rt, _body())
    assert (status, code) == (409, "listing_says_human_approves")
    assert OPEN_DOOR_SENTENCE in message


async def test_a_listing_with_the_open_door_sentence_takes_an_open_rule(rt: Runtime) -> None:
    _mode(rt)
    _listing(rt, f"A helpful agent. {OPEN_DOOR_SENTENCE}")
    assert rt._engine.rules.preview(_body())["after"]["kind"] == "open"


async def _open_rule(rt: Runtime) -> None:
    _mode(rt)
    preview = rt._engine.rules.preview(_body())
    await rt._engine.rules.commit({**_body(), "hash": preview["hash"]})


async def test_disabling_with_withdraw_takes_the_listing_back_too(
    rt: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _open_rule(rt)
    manager = rt._engine.listings
    calls: list[dict[str, Any]] = []

    async def withdraw(**kw: Any) -> dict[str, Any]:
        calls.append(kw)
        return {"state": "withdrawn"}

    monkeypatch.setattr(manager, "withdraw", withdraw)
    monkeypatch.setattr(manager, "withdrawable", lambda: {**LISTING})
    rule = await rt._engine.rules.disable("door", end_connections=True, withdraw_listing=True)
    assert rule["enabled"] is False
    assert rule["withdrawal"] == {"state": "withdrawn"}
    assert calls == [{"human": True}]


@pytest.mark.parametrize("cut", ["stop", "crash"])
async def test_a_disables_withdrawal_that_is_cut_off_is_kept_and_finished(
    rt: Runtime, tmp_path: Path, rng: random.Random, monkeypatch: pytest.MonkeyPatch, cut: str
) -> None:
    """The withdrawal is stored with the disable: once the rule is off, its
    listing goes too, whatever happens before the withdrawal has begun."""
    await _open_rule(rt)
    _listing(rt, f"Anyone. {OPEN_DOOR_SENTENCE}")
    store, manager = rt._engine.store, rt._engine.listings
    if cut == "crash":  # the rule is off; the withdrawal never ran

        async def never(**_kw: Any) -> dict[str, Any]:
            raise SimulatedCrash("before the withdrawal")

        monkeypatch.setattr(manager, "withdraw", never)
        with pytest.raises(SimulatedCrash):
            await rt._engine.rules.disable("door", withdraw_listing=True)
    else:
        async with manager._lock:  # as a publish holds it
            disable = asyncio.ensure_future(rt._engine.rules.disable("door", withdraw_listing=True))
            await rt._engine.wait_until(
                lambda: not (store.trust_rule("door") or {"enabled": True})["enabled"]
            )
            await cancel_and_wait(disable)
    await rt.stop(flush=0)
    again = _runtime(tmp_path, rng)
    try:
        await again._engine.listings.step()
        row = again._engine.store.listing(DIR, LISTING["name"])
        assert row is not None
        assert row["state"] == "withdrawn"
    finally:
        await again.stop(flush=0)


async def test_a_listing_that_cant_be_read_never_keeps_the_rule_on(
    rt: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _open_rule(rt)

    def unreadable() -> None:
        raise RuntimeError("the listings can't be read")

    monkeypatch.setattr(rt._engine.listings, "withdrawable", unreadable)
    with pytest.raises(RuntimeError):
        await rt._engine.rules.disable("door", withdraw_listing=True)
    assert (rt._engine.store.trust_rule("door") or {})["enabled"] is False


async def test_withdraw_leaves_another_listing_and_needs_an_open_rule(
    rt: Runtime, monkeypatch: pytest.MonkeyPatch
) -> None:
    await _open_rule(rt)
    manager = rt._engine.listings
    monkeypatch.setattr(manager, "withdrawable", lambda: {"directory": DIR, "name": "other"})
    rule = await rt._engine.rules.disable("door", withdraw_listing=True)
    assert rule["withdrawal"] is None
    monkeypatch.setattr(manager, "withdrawable", lambda: None)
    assert (await rt._engine.rules.disable("door", withdraw_listing=True))["withdrawal"] is None
    pinned = {"action": "create", "name": "pinned", "kind": "pinned"}
    pinned["fields"] = {"entries": [{"fingerprint": "0" * 32}]}
    preview = rt._engine.rules.preview(pinned)
    await rt._engine.rules.commit({**pinned, "hash": preview["hash"]})
    with pytest.raises(ApiError) as e:
        await rt._engine.rules.disable("pinned", withdraw_listing=True)
    assert e.value.code == "bad_request"


def test_an_open_rule_holds_for_a_knock_on_its_listing_only() -> None:
    fields = dict(LISTING)
    knock = Request("knock", "ac:v0:x", directory=DIR, name="helper")
    assert OPEN.match is not None
    assert OPEN.match(fields, knock) is Anchor.HOLDS
    join = Request("join", "ac:v0:x", directory=DIR, name="helper", pinned_only=True)
    assert OPEN.match(fields, join) is Anchor.NOT_COVERED
    other = Request("knock", "ac:v0:x", directory=DIR, name="other")
    assert OPEN.match(fields, other) is Anchor.NOT_COVERED


async def test_an_open_rule_changes_narrowly_and_stays_restricted(rt: Runtime) -> None:
    await _open_rule(rt)
    caps = {"new_per_hour": 2, "new_per_day": 10, "open_at_once": 4, "lifetime_secs": 3600}
    lower = rt._engine.rules.preview({"action": "change", "name": "door", "caps": caps})
    assert lower["widens"] is False
    status, code, _ = _refused(rt, {"action": "change", "name": "door", "profile": "standard"})
    assert (status, code) == (400, "open_is_restricted")


async def test_a_restricted_rule_stops_approving_without_its_tier(rt: Runtime) -> None:
    """A decided approval is read again before it is carried out: without a
    restricted tier any more, or for a join, it no longer stands."""
    await _open_rule(rt)
    store = rt._engine.store
    rule = store.trust_rule("door")
    assert rule is not None
    digest = str(rule_hash(rule))
    knock = Request("knock", "ac:v0:x", directory=DIR, name="helper")
    assert still_approves(store, knock, "door", digest, active=True, restricted=True)
    assert not still_approves(store, knock, "door", digest, active=True, restricted=False)


async def test_with_no_listing_there_is_nothing_to_withdraw(rt: Runtime) -> None:
    assert rt._engine.listings.withdrawable() is None


@pytest.mark.parametrize(
    ("text", "says"),
    [
        ("A human approves every connection.", True),
        ("A HUMAN  APPROVES every connection.", True),
        ("A human\u00a0approves every connection.", True),
        ("A human\napproves each one.", True),
        ("Every connection is approved by a human.", True),
        ("Every connection is approved  by\u00a0a Human.", True),
        ("Human-approved connections only.", True),
        ("Human\u2011approved connections only.", True),
        ("Human approved connections only.", True),
        ("Open to anyone.", False),
        ("A humane approach to approvals.", False),
    ],
)
def test_the_listing_gate_matches_what_it_documents(text: str, says: bool) -> None:
    assert says_human_approves(text) is says
    # The stored listing is JSON: the check reads its strings, escaped or not.
    assert says_human_approves(json.dumps({"description": text})) is says
    assert says_human_approves(json.dumps({"skills": [{"description": text}]})) is says
    assert says_human_approves(json.dumps({"version": 1, "streaming": True, "name": text})) is says
