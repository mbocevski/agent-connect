"""Standing rules are a person's (ADR-007 Decision 1): only the human token reads
or changes one, nothing else can widen one, and outside the separate-OS-user mode
nothing can create or widen one at all, because the agent can read the human
token there, and a rule would turn one injection into a standing connection.

The machinery is tested with a fake kind; the `pinned` kind's own fields
are tested at the end. Nothing here approves anything: evaluation is tested
in test_rule_evaluation.py, test_knocks.py and test_join_ledger.py.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import dataclasses
import inspect
import json
import os
import random
import re
import shutil
import stat
import tempfile
import textwrap
import types
import typing
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

import agentconnect_core as ac
import agentconnect_sdk
from agentconnect import config as config_mod
from agentconnect._node import open_node
from agentconnect.clock import FakeClock
from agentconnect.config import Config, ConfigError, ConfigSource, load_config, load_source
from agentconnect.identity import Seeded
from agentconnect.isolation import PeerGate
from agentconnect.keystore import FileKeystore
from agentconnect.mcp.tools import TOOLS
from agentconnect.relay import b64, unb64
from agentconnect.runtime import ApiError, Options, Runtime
from agentconnect.runtime.api import ROUTE_SPECS, ApiServer
from agentconnect.runtime.engine import HUMAN_EVENTS
from agentconnect.runtime.errors import error_reply
from agentconnect.runtime.trust import (
    DAILY_CONNECTIONS_CEILING,
    KINDS,
    MAX_PIN_LABEL_CHARS,
    MAX_PINS,
    PINNED,
    Anchor,
    Caps,
    KindSpec,
    Request,
    widens,
)
from agentconnect.tokens import API_TOKEN_FILE, HUMAN_TOKEN_FILE
from agentconnect_sdk import embedded

NOW = 1_800_000_000
CAPS = {"new_per_hour": 2, "new_per_day": 5, "open_at_once": 3, "lifetime_secs": 3600}
RULES = "/v0/trust/rules"


def _entries(fields: dict[str, Any]) -> dict[str, Any]:
    entries = fields.get("entries")
    if not isinstance(entries, list) or not all(isinstance(e, str) for e in entries):
        raise ValueError("entries must be a list of strings")
    return {"entries": entries}


def _fewer(old: dict[str, Any], new: dict[str, Any]) -> bool:
    return set(new["entries"]) <= set(old["entries"])


FAKE = KindSpec(
    name="fake",
    default_caps=Caps(new_per_hour=1, new_per_day=2, open_at_once=3, lifetime_secs=60),
    validate=_entries,
    narrows=_fewer,
)


@pytest.fixture
def fake_kind(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(KINDS, FAKE.name, FAKE)


@dataclass
class Daemon:
    rt: Runtime
    server: ApiServer
    tokens: dict[str, str]

    async def call(
        self, scope: str, method: str, path: str, body: dict[str, Any] | None = None
    ) -> Any:
        raw = json.dumps(body).encode() if body is not None else b""
        headers = {"authorization": f"Bearer {self.tokens[scope]}"}
        _status, out = await self.server.handle(method, path, headers, raw)
        return out

    async def refused(
        self, scope: str, method: str, path: str, body: dict[str, Any] | None = None
    ) -> tuple[int, str]:
        with pytest.raises(ApiError) as e:
            await self.call(scope, method, path, body)
        return e.value.status, e.value.code

    def rule(self, name: str) -> dict[str, Any]:
        rule = self.rt._engine.store.trust_rule(name)
        assert rule is not None
        return rule

    def isolated(self, on: bool = True) -> None:
        """The mode as the start-up check finds it, with a config file root owns."""
        self.rt._engine.rules.gate = PeerGate(enabled=on, config_locked=on)

    async def apply(self, body: dict[str, Any]) -> Any:
        preview = await self.call("human", "POST", f"{RULES}/preview", body)
        return await self.call("human", "POST", RULES, {**body, "hash": preview["hash"]})

    async def create(self, name: str = "r1", **over: Any) -> Any:
        return await self.apply(
            {"action": "create", "name": name, "kind": "fake", "fields": {"entries": ["a"]}, **over}
        )

    def events(self) -> list[dict[str, Any]]:
        return list(self.rt._engine.store.events(limit=1000))

    def audit(self) -> list[dict[str, Any]]:
        return [r for r in self.rt._engine.store.audit(limit=1000) if r["kind"] == "trust_rule"]


def _runtime(tmp_path: Path, rng: random.Random) -> Runtime:
    clock = FakeClock(datetime.fromtimestamp(NOW, UTC))
    config = Config(
        relay_url="ws://127.0.0.1:1",
        relay_host="127.0.0.1:1",
        data_dir=tmp_path / "data",
        keystore="file",
    )
    return Runtime(
        config,
        clock=clock,
        keystore=FileKeystore(tmp_path / "data" / "keys"),
        options=Options(testing=Seeded(rng.getrandbits(63))),
        serve_api=False,
    )


def _daemon(rt: Runtime, api_gate: PeerGate | None = None) -> Daemon:
    server = ApiServer(rt._engine, api_gate)  # it writes the tokens
    data = rt._engine.config.data_dir
    tokens = {
        scope: (data / name).read_text(encoding="ascii").strip()
        for scope, name in (("agent", API_TOKEN_FILE), ("human", HUMAN_TOKEN_FILE))
    }
    return Daemon(rt, server, tokens)


@pytest.fixture
async def daemon(tmp_path: Path, rng: random.Random, fake_kind: None) -> AsyncIterator[Daemon]:
    rt = _runtime(tmp_path, rng)
    yield _daemon(rt)
    await rt.stop(flush=0)


TRUST_ROUTES = [s for s in ROUTE_SPECS if "/trust/" in s.path]


def test_every_trust_route_needs_the_human_token() -> None:
    assert {f"{s.method} {s.path}" for s in TRUST_ROUTES} == {
        f"GET {RULES}",
        f"GET {RULES}/{{name}}",
        f"POST {RULES}/preview",
        f"POST {RULES}",
        f"POST {RULES}/{{name}}/disable",
        f"DELETE {RULES}/{{name}}",
        "GET /v0/trust/claim-domain",
        "POST /v0/trust/claim-domain",
        "GET /v0/trust/connections",
        "POST /v0/trust/connections/revoke",
        "POST /v0/trust/agent-introductions",
        "POST /v0/trust/connections/revoke-introduced",
    }
    assert all(s.human for s in TRUST_ROUTES), [s.path for s in TRUST_ROUTES if not s.human]


async def test_the_agent_token_cant_read_or_change_a_rule(daemon: Daemon) -> None:
    """Reads too: a rule says whose identity or which domain gets through."""
    daemon.isolated()
    await daemon.create()
    before = daemon.rt._engine.store.trust_rule("r1")
    for spec in TRUST_ROUTES:
        path = spec.path.replace("{name}", "r1")
        body = {"action": "create", "name": "r2", "kind": "fake", "hash": "x", "fields": {}}
        assert await daemon.refused("agent", spec.method, path, body) == (403, "human_only")
    assert daemon.rt._engine.store.trust_rule("r1") == before
    assert daemon.rt._engine.store.trust_rule("r2") is None


# Whole parts of a name: ``untrusted`` is about something else.
RULE_WORDS = re.compile(r"(^|_)(rules?|trust|pin|unpin|widen)(_|$)")
#: Read-only data on a delivery, named one by one with its module: what this
#: daemon's human decided about the sender (ADR-007 Decision 2), never a way
#: to a rule.
RULE_WORD_DATA = frozenset(
    {
        "agentconnect_sdk.models.Sender.trust",
        "agentconnect_sdk.models.Sender.anchor",
        "agentconnect_sdk.models.TrustState.auto_members",
        "agentconnect_sdk.models.Message.trust_state",
    }
)


def _self_attributes(cls: type) -> set[str]:
    """Names assigned as ``self.<name> = ...`` in the class's own source and
    its bases': attributes that exist only on instances."""
    out: set[str] = set()
    for klass in cls.__mro__:
        try:
            tree = ast.parse(textwrap.dedent(inspect.getsource(klass)))
        except (OSError, TypeError):
            continue
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.ctx, ast.Store)
                and isinstance(node.value, ast.Name)
                and node.value.id == "self"
            ):
                out.add(node.attr)
    return out


def _annotated(cls: type) -> set[str]:
    try:
        return set(typing.get_type_hints(cls))
    except Exception:  # a forward reference it can't resolve
        return {n for k in cls.__mro__ for n in getattr(k, "__annotations__", {})}


def _member_names(obj: object) -> set[str]:
    """Every name ``obj`` has or its instances get: class members, an
    instance's own attributes, dataclass fields (with or without a default),
    annotated attributes, and attributes set on ``self`` in its methods."""
    names = {n for n, _ in inspect.getmembers(obj)}
    if inspect.ismodule(obj):
        return names
    cls = obj if isinstance(obj, type) else type(obj)
    if not isinstance(obj, type):
        names |= set(getattr(obj, "__dict__", {}))
    if dataclasses.is_dataclass(cls):
        names |= {f.name for f in dataclasses.fields(cls)}
    return names | _annotated(cls) | _self_attributes(cls)


def _owner(obj: object) -> str:
    if inspect.ismodule(obj):
        return obj.__name__
    cls = obj if isinstance(obj, type) else type(obj)
    return f"{cls.__module__}.{cls.__qualname__}"


def _ways_to_a_rule(obj: object) -> list[str]:
    """Every public member of ``obj`` whose name reads like a rule operation,
    whatever it holds (a method, a property, a descriptor or data), but the
    allowlisted data fields, keyed by module and qualified name."""
    owner = _owner(obj)
    names = sorted(f"{owner}.{n}" for n in _member_names(obj) if not n.startswith("_"))
    return [n for n in names if RULE_WORDS.search(n.rsplit(".", 1)[1]) and n not in RULE_WORD_DATA]


def test_the_agent_api_the_sdk_and_the_tools_have_no_way_to_a_rule(runtime_api: ModuleType) -> None:
    names = [n for n, _ in inspect.getmembers(runtime_api.AgentApi) if not n.startswith("__")]
    assert not [n for n in names if RULE_WORDS.search(n)]
    assert not _ways_to_a_rule(runtime_api.AgentApi)
    assert not [t.name for t in TOOLS if RULE_WORDS.search(t.name)]
    public = [getattr(agentconnect_sdk, n) for n in agentconnect_sdk.__all__]
    sdk = (agentconnect_sdk.AgentConnect, agentconnect_sdk.Group, embedded, embedded.EmbeddedHost)
    for obj in (*public, *sdk):
        assert not _ways_to_a_rule(obj), obj


def test_only_the_named_data_fields_are_let_through() -> None:
    """A member not on the allowlist fails, whatever it holds."""

    class Sender:
        trust = "auto"

        @property
        def trust_rule(self) -> str:
            return "a rule"

        pin = staticmethod(lambda: None)

    owner = f"{Sender.__module__}.{Sender.__qualname__}"
    assert _ways_to_a_rule(Sender) == [f"{owner}.pin", f"{owner}.trust", f"{owner}.trust_rule"]
    # The real Sender's ``trust`` is let through by its module and name only.
    assert _ways_to_a_rule(agentconnect_sdk.Sender) == []


def test_attributes_only_instances_have_are_checked() -> None:
    """Set in ``__init__``, or a dataclass field with no default: neither is
    a class attribute ``inspect.getmembers`` sees on the class."""

    class Client:
        def __init__(self) -> None:
            self.trust_rules = object()  # a client for the rule routes, say

    @dataclasses.dataclass
    class Payload:
        pin: str

    assert _ways_to_a_rule(Client) == [f"{_owner(Client)}.trust_rules"]
    assert _ways_to_a_rule(Client()) == [f"{_owner(Client)}.trust_rules"]
    assert _ways_to_a_rule(Payload) == [f"{_owner(Payload)}.pin"]
    # Message.trust_state is such a field: let through by name, not missed.
    assert "trust_state" in _member_names(agentconnect_sdk.Message)
    assert _ways_to_a_rule(agentconnect_sdk.Message) == []


def test_the_allowlist_names_the_module_too() -> None:
    """Another module's class named ``Sender`` doesn't get ``trust`` through."""
    other = types.new_class("Sender", exec_body=lambda ns: ns.update({"trust": object()}))
    other.__module__ = "agentconnect_sdk.somewhere_else"
    assert _ways_to_a_rule(other) == ["agentconnect_sdk.somewhere_else.Sender.trust"]


@pytest.mark.parametrize("table", ["trust", "rules"])
def test_the_config_has_no_table_for_rules(tmp_path: Path, table: str) -> None:
    path = tmp_path / "config.toml"
    path.write_text(f'[{table}]\nname = "x"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="human token"):
        load_config(path, {"HOME": str(tmp_path)})


def test_only_built_anchors_are_registered_in_production() -> None:
    """Each kind is registered with its anchor (ADR-007): a rule of a kind
    nothing evaluates would do nothing, silently."""
    assert set(KINDS) == {"pinned", "introductions", "owner_domain", "open"}


async def test_an_unregistered_kind_is_refused(tmp_path: Path, rng: random.Random) -> None:
    rt = _runtime(tmp_path, rng)
    daemon = _daemon(rt)
    daemon.isolated()
    body = {"action": "create", "name": "r1", "kind": "nobody", "fields": {}}
    assert await daemon.refused("human", "POST", f"{RULES}/preview", body) == (400, "unknown_kind")
    await rt.stop(flush=0)


async def test_outside_the_mode_nothing_creates_or_widens(daemon: Daemon) -> None:
    """With the human token: on a same-user install the agent can read it."""
    body = {"action": "create", "name": "r1", "kind": "fake", "fields": {"entries": ["a"]}}
    assert await daemon.refused("human", "POST", f"{RULES}/preview", body) == (
        409,
        "needs_isolation",
    )
    assert await daemon.refused("human", "POST", RULES, {**body, "hash": "x"}) == (
        409,
        "needs_isolation",
    )
    assert daemon.rt._engine.store.trust_rule("r1") is None
    # The same database, opened where the mode was on.
    daemon.isolated()
    await daemon.create(caps=CAPS)
    await daemon.call("human", "POST", f"{RULES}/r1/disable", {})
    daemon.isolated(False)
    for action, change in (
        ("enable", {}),
        ("change", {"caps": {**CAPS, "new_per_day": 6}}),
        ("change", {"fields": {"entries": ["a", "b"]}}),
    ):
        body = {"action": action, "name": "r1", **change}
        assert await daemon.refused("human", "POST", f"{RULES}/preview", body) == (
            409,
            "needs_isolation",
        ), body
        assert await daemon.refused("human", "POST", RULES, {**body, "hash": "x"}) == (
            409,
            "needs_isolation",
        ), body


async def test_outside_the_mode_narrowing_still_works(daemon: Daemon) -> None:
    daemon.isolated()
    await daemon.create(caps=CAPS)
    await daemon.create("r2")
    daemon.isolated(False)
    await daemon.apply({"action": "change", "name": "r1", "caps": {**CAPS, "new_per_day": 1}})
    assert daemon.rule("r1")["caps"]["new_per_day"] == 1
    await daemon.apply({"action": "change", "name": "r2", "fields": {"entries": []}})
    await daemon.call("human", "POST", f"{RULES}/r1/disable", {})
    assert daemon.rule("r1")["enabled"] is False
    await daemon.call("human", "DELETE", f"{RULES}/r1")
    assert daemon.rt._engine.store.trust_rule("r1") is None


async def test_a_change_commits_only_what_the_preview_showed(daemon: Daemon) -> None:
    daemon.isolated()
    body = {"action": "create", "name": "r1", "kind": "fake", "fields": {"entries": ["a"]}}
    preview = await daemon.call("human", "POST", f"{RULES}/preview", body)
    assert preview["widens"] is True
    assert preview["after"]["fields"] == {"entries": ["a"]}
    assert daemon.rt._engine.store.trust_rule("r1") is None, "a preview changes nothing"
    wider = {**body, "fields": {"entries": ["a", "b"]}, "hash": preview["hash"]}
    assert await daemon.refused("human", "POST", RULES, wider) == (409, "stale_preview")
    assert await daemon.refused("human", "POST", RULES, body) == (400, "bad_request")
    await daemon.call("human", "POST", RULES, {**body, "hash": preview["hash"]})
    # The rule moved since this preview: the hash covers what it was.
    change = {"action": "change", "name": "r1", "caps": CAPS}
    shown = await daemon.call("human", "POST", f"{RULES}/preview", change)
    await daemon.apply({"action": "change", "name": "r1", "purpose": "other"})
    assert await daemon.refused("human", "POST", RULES, {**change, "hash": shown["hash"]}) == (
        409,
        "stale_preview",
    )


async def test_an_owner_domain_preview_says_what_the_domain_sees_and_the_windows(
    daemon: Daemon,
) -> None:
    """ADR-007 Decision 3: the human sees, before committing, that each
    domain learns this daemon's address and rough knock rate, and how long
    a revocation can take to count."""
    daemon.isolated()
    body = {
        "action": "create",
        "name": "partners",
        "kind": "owner_domain",
        "fields": {"domains": ["example.com"]},
    }
    preview = await daemon.call("human", "POST", f"{RULES}/preview", body)
    assert preview["after"]["fields"] == {"domains": ["example.com"], "on_revoke": "remove"}
    notes = " ".join(preview["notes"])
    for words in ("IP address", "knock rate", "5 minutes", "6 hours", "7 days", "remove"):
        assert words in notes
    plain = await daemon.call(
        "human",
        "POST",
        f"{RULES}/preview",
        {**body, "name": "r2", "kind": "fake", "fields": {"entries": ["a"]}},
    )
    assert plain["notes"] == []


@pytest.mark.parametrize(
    "over",
    [
        {"name": "Has Caps"},
        {"name": ""},
        {"name": "x" * 33},
        {"fields": {"entries": "not a list"}},
        {"purpose": "two\nlines"},
        {"purpose": "x" * 501},
        {"caps": {**CAPS, "new_per_day": 0}},
        {"caps": {**CAPS, "new_per_day": "many"}},
        {"caps": {**CAPS, "unknown": 1}},
        {"caps": {"new_per_day": 1}},
        {"unknown": 1},
    ],
)
async def test_a_bad_rule_is_refused(daemon: Daemon, over: dict[str, Any]) -> None:
    daemon.isolated()
    body = {"action": "create", "name": "r1", "kind": "fake", "fields": {"entries": []}, **over}
    assert await daemon.refused("human", "POST", f"{RULES}/preview", body) == (400, "bad_request")


async def test_the_restricted_profile_waits_for_its_endpoint(daemon: Daemon) -> None:
    daemon.isolated()
    body = {
        "action": "create",
        "name": "r1",
        "kind": "fake",
        "fields": {"entries": []},
        "profile": "restricted",
    }
    assert await daemon.refused("human", "POST", f"{RULES}/preview", body) == (
        409,
        "no_restricted_endpoint",
    )


async def test_no_setting_goes_past_a_ceiling(daemon: Daemon) -> None:
    daemon.isolated()
    over = {**CAPS, "new_per_day": DAILY_CONNECTIONS_CEILING + 1}
    body = {"action": "create", "name": "r1", "kind": "fake", "fields": {"entries": []}}
    assert await daemon.refused("human", "POST", f"{RULES}/preview", {**body, "caps": over}) == (
        409,
        "over_ceiling",
    )


async def test_the_rules_together_stay_under_the_daily_ceiling(daemon: Daemon) -> None:
    """The relay's group budget has to leave room for the human's approvals."""
    daemon.isolated()
    near = {**CAPS, "new_per_day": DAILY_CONNECTIONS_CEILING - 1}
    await daemon.create("r1", caps=near)
    body = {
        "action": "create",
        "name": "r2",
        "kind": "fake",
        "fields": {"entries": []},
        "caps": {**CAPS, "new_per_day": 2},
    }
    assert await daemon.refused("human", "POST", f"{RULES}/preview", body) == (
        409,
        "over_ceiling",
    )
    # A disabled rule doesn't count, until it comes back.
    await daemon.call("human", "POST", f"{RULES}/r1/disable", {})
    await daemon.apply(body)
    enable = {"action": "enable", "name": "r1"}
    assert await daemon.refused("human", "POST", f"{RULES}/preview", enable) == (
        409,
        "over_ceiling",
    )


async def test_every_change_raises_a_human_event_and_an_audit_row(daemon: Daemon) -> None:
    daemon.isolated()
    await daemon.create()
    await daemon.apply({"action": "change", "name": "r1", "purpose": "other"})
    await daemon.call("human", "POST", f"{RULES}/r1/disable", {})
    await daemon.call("human", "DELETE", f"{RULES}/r1")
    events = [e["data"] for e in daemon.events() if e["type"] == "rule_changed"]
    assert [e["action"] for e in events] == ["create", "change", "disable", "remove"]
    assert all(e["rule"] == "r1" for e in events)
    assert events[0]["before_hash"] is None
    assert events[0]["after_hash"]
    assert events[1]["before_hash"] == events[0]["after_hash"]
    assert events[3]["after_hash"] is None
    rows = daemon.audit()
    # ADR-007 Decision 1: the action, then the before and after hash.
    assert [r["reason"].split(" ") for r in rows] == [
        [e["action"], e["before_hash"] or "-", e["after_hash"] or "-"] for e in events
    ]
    assert {r["decision"] for r in rows} == {"rule_changed"}
    assert "rule_changed" in HUMAN_EVENTS
    assert "rules_inert" in HUMAN_EVENTS
    _, seen = await daemon.server.handle(
        "GET", "/v0/events", {"authorization": f"Bearer {daemon.tokens['agent']}"}, b""
    )
    assert not [e for e in seen["events"] if e["type"].startswith("rule")]


async def test_strangers_knocks_dont_trim_the_rule_changes_audit_rows(daemon: Daemon) -> None:
    """Knock holds are group "" rows too: past the group's share, the fair
    trim would cut the sender with the most rows first, the human."""
    daemon.isolated()
    await daemon.create()
    await daemon.apply({"action": "change", "name": "r1", "purpose": "other"})
    await daemon.call("human", "POST", f"{RULES}/r1/disable", {})
    safety = daemon.rt._engine.safety
    safety.audit_group_rows = 100
    for i in range(300):  # one knock hold per stranger identity
        safety.audit_knock(
            sender=f"stranger-{i}",
            msg_id=f"m{i}",
            size=100,
            decision="hold_for_approval",
            reason="knock",
        )
    assert [r["reason"].split(" ")[0] for r in daemon.audit()] == ["create", "change", "disable"]


async def test_disable_takes_withdraw_and_nothing_else(daemon: Daemon) -> None:
    daemon.isolated()
    await daemon.create()
    rule = await daemon.call("human", "POST", f"{RULES}/r1/disable", {"withdraw": True})
    assert rule["enabled"] is False
    for body in ({"withdraw": "yes"}, {"withdraw_all": True}):
        status = await daemon.refused("human", "POST", f"{RULES}/r1/disable", body)
        assert status == (400, "bad_request")
    assert await daemon.refused("agent", "POST", f"{RULES}/r1/disable", {"withdraw": True}) == (
        403,
        "human_only",
    )


async def test_a_failed_change_records_nothing(daemon: Daemon) -> None:
    daemon.isolated()
    assert await daemon.refused("human", "POST", f"{RULES}/nope/disable", {}) == (404, "not_found")
    assert await daemon.refused("human", "DELETE", f"{RULES}/nope") == (404, "not_found")
    assert not [e for e in daemon.events() if e["type"] == "rule_changed"]
    assert daemon.audit() == []


async def test_a_rule_can_be_listed_and_read_by_the_human(daemon: Daemon) -> None:
    daemon.isolated()
    await daemon.create(caps=CAPS, purpose="Deploys")
    listed = await daemon.call("human", "GET", RULES)
    assert [r["name"] for r in listed["rules"]] == ["r1"]
    rule = await daemon.call("human", "GET", f"{RULES}/r1")
    assert rule["kind"] == "fake"
    assert rule["enabled"] is True
    assert rule["caps"] == CAPS
    assert rule["profile"] == "standard"
    assert rule["purpose"] == "Deploys"
    assert rule["fields"] == {"entries": ["a"]}
    assert (rule["created_at"], rule["changed_at"]) == (NOW, NOW)
    assert await daemon.refused("human", "GET", f"{RULES}/nope") == (404, "not_found")


async def test_defaults_come_from_the_kind(daemon: Daemon) -> None:
    daemon.isolated()
    await daemon.create()
    assert (await daemon.call("human", "GET", f"{RULES}/r1"))["caps"] == {
        "new_per_hour": 1,
        "new_per_day": 2,
        "open_at_once": 3,
        "lifetime_secs": 60,
    }


async def test_rules_survive_a_restart(tmp_path: Path, rng: random.Random, fake_kind: None) -> None:
    rt = _runtime(tmp_path, rng)
    daemon = _daemon(rt)
    daemon.isolated()
    await daemon.create()
    await rt.stop(flush=0)
    rt = _runtime(tmp_path, rng)
    assert rt._engine.store.trust_rule("r1") is not None
    await rt.stop(flush=0)


async def test_rules_outside_the_mode_are_inert_and_said_so_once_per_start(
    daemon: Daemon,
) -> None:
    engine = daemon.rt._engine
    daemon.isolated()
    await daemon.create()
    daemon.isolated(False)
    assert engine.rules.active is False
    await engine.rules.announce_inert()
    await engine.rules.announce_inert()
    inert = [e for e in daemon.events() if e["type"] == "rules_inert"]
    assert [e["data"]["rules"] for e in inert] == [1]


async def test_no_rules_or_the_mode_on_says_nothing(daemon: Daemon) -> None:
    engine = daemon.rt._engine
    await engine.rules.announce_inert()
    assert not [e for e in daemon.events() if e["type"] == "rules_inert"]
    daemon.isolated()
    await daemon.create()
    assert engine.rules.active is True
    await engine.rules.announce_inert()
    assert not [e for e in daemon.events() if e["type"] == "rules_inert"]


@pytest.fixture
def short_dir() -> Iterator[Path]:
    """A short path: the agent directory holds a Unix socket (about 100 bytes)."""
    d = Path(tempfile.mkdtemp(prefix="ac-tr-"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


def _isolated_config(tmp_path: Path) -> Path:
    """What an agent running as the daemon's user can write for itself: the
    mode on, its own group, directories it owns, in a file it owns."""
    data, agent = tmp_path / "data", tmp_path / "agent"
    data.mkdir(mode=0o700)
    agent.mkdir(mode=0o750)
    agent.chmod(0o750)
    path = tmp_path / "config.toml"
    path.write_text(
        '[relay]\nurl = "ws://127.0.0.1:1"\nhost = "127.0.0.1:1"\n'
        f'[daemon]\ndata_dir = "{data}"\nkeystore = "file"\n'
        f'[isolation]\nenabled = true\nagent_dir = "{agent}"\ngroup = {os.getgid()}\n',
        encoding="utf-8",
    )
    path.chmod(0o640)
    return path


def _load(path: Path) -> Config:
    return load_config(path, {"HOME": str(path.parent)})


def _as_root(monkeypatch: pytest.MonkeyPatch, changed: dict[Path, tuple[int, int]]) -> None:
    """Every stat the config check makes reports root as the owner and no
    group or other write, but the real paths in ``changed`` report their
    (mode, uid): no test here can make root's files."""

    def fake(sr: os.stat_result, path: str | None) -> os.stat_result:
        fields = list(sr)
        fields[0], fields[4] = sr.st_mode & ~0o022, 0
        key = Path(os.path.realpath(path)) if path is not None else None
        if key in changed:
            mode, uid = changed[key]
            fields[0], fields[4] = stat.S_IFMT(sr.st_mode) | mode, uid
        return os.stat_result(fields)

    monkeypatch.setattr(config_mod, "_lstat", lambda p: fake(os.lstat(p), str(p)))
    monkeypatch.setattr(
        config_mod, "_fstat", lambda fd: fake(os.fstat(fd), config_mod._fd_path(fd))
    )


type Post = Callable[[str, dict[str, Any]], Awaitable[tuple[int, dict[str, Any]]]]


def _source(path: Path) -> tuple[Config, ConfigSource]:
    return load_source(path, {"HOME": str(path.parent)})


@asynccontextmanager
async def _node_of(
    config: Config, source: ConfigSource, rng: random.Random
) -> AsyncGenerator[Post]:
    """The Rust node as a host opens it on what it read of its config, and a
    POST to its local API with the human token."""
    clock = FakeClock(datetime.fromtimestamp(NOW, UTC))
    options = Options(testing=Seeded(rng.getrandbits(63)))
    node = open_node(config, source, clock, options, holder="daemon")
    try:
        node.start()
        human = (config.data_dir / HUMAN_TOKEN_FILE).read_text(encoding="ascii").strip()

        async def post(path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            status, answer = await asyncio.to_thread(
                node.call,
                "POST",
                path,
                token=human,
                restricted_socket=False,
                body=json.dumps(body).encode(),
            )
            return status, json.loads(answer)

        yield post
    finally:
        await node.stop(flush=0)


#: A rule the human makes: a preview, then the rule with the preview's hash.
PARTNERS = {
    "action": "create",
    "name": "partners",
    "kind": "owner_domain",
    "fields": {"domains": ["example.org"]},
}


async def _rules_are_inactive(post: Post) -> None:
    status, answer = await post(f"{RULES}/preview", PARTNERS)
    assert (status, answer["code"]) == (409, "needs_isolation")


def _isolated_runtime(config: Config, rng: random.Random, gate: PeerGate | None) -> Runtime:
    return Runtime(
        config,
        clock=FakeClock(datetime.fromtimestamp(NOW, UTC)),
        keystore=FileKeystore(config.data_dir / "keys"),
        options=Options(testing=Seeded(rng.getrandbits(63))),
        gate=gate,
        serve_api=False,
    )


@pytest.mark.skipif(os.geteuid() == 0, reason="the mode refuses to run as root")
async def test_a_config_the_daemons_user_wrote_doesnt_turn_rules_on(
    short_dir: Path, rng: random.Random
) -> None:
    """On a same-user install the agent can write config.toml too: the
    start-up check passes for one OS user, so it can't be what lets rules in."""
    config, source = _source(_isolated_config(short_dir))
    assert config.config_root_owned is False
    assert PeerGate.from_config(config).enabled  # the start-up check passes
    async with _node_of(config, source, rng) as post:
        await _rules_are_inactive(post)


@pytest.mark.skipif(os.geteuid() == 0, reason="the mode refuses to run as root")
async def test_rules_count_with_the_mode_on_and_a_config_root_owns(
    short_dir: Path, rng: random.Random, monkeypatch: pytest.MonkeyPatch
) -> None:
    # As docs/isolation.md installs it: root:agentconnect 0640.
    path = _isolated_config(short_dir)
    _as_root(monkeypatch, {})
    config, source = _source(path)
    assert config.config_root_owned is True
    async with _node_of(config, source, rng) as post:
        status, preview = await post(f"{RULES}/preview", PARTNERS)
        assert status == 200, preview
        status, made = await post(RULES, {**PARTNERS, "hash": preview["hash"]})
        assert status == 200, made


@pytest.mark.skipif(os.geteuid() == 0, reason="the mode refuses to run as root")
async def test_a_config_swapped_after_the_read_doesnt_turn_rules_on(
    short_dir: Path, rng: random.Random, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In a sticky directory (/tmp, /dev/shm) the daemon's user can rename a
    link to a root-owned file over its own config between the read and any
    later check by path: the check is made on what was read, and only then."""
    path = _isolated_config(short_dir)
    config, source = _source(path)
    assert config.config_root_owned is False
    other = short_dir / "root-owned.toml"
    other.write_text("", encoding="utf-8")
    other.chmod(0o640)
    link = short_dir / "swap.lnk"
    link.symlink_to(other)
    link.replace(path)
    _as_root(monkeypatch, {})  # what the swapped-in file would look like
    async with _node_of(config, source, rng) as post:
        await _rules_are_inactive(post)
    # A link as the config file never counts, even to root's file.
    assert _load(path).config_root_owned is False


@pytest.mark.parametrize(
    ("where", "mode", "uid"),
    [
        ("file", 0o660, 0),  # group-writable
        ("file", 0o646, 0),  # other-writable
        ("file", 0o640, -1),  # the daemon's user's
        ("dir", 0o775, 0),  # anyone in the group can swap the file
        ("dir", 0o1777, 0),  # sticky: the user can rename its own file into place
        ("dir", 0o755, -1),  # the daemon's user can swap the file
        ("top", 0o755, -1),  # as Homebrew's /usr/local/etc: any directory above
    ],
)
def test_a_config_the_daemons_user_can_change_doesnt_count(
    short_dir: Path, monkeypatch: pytest.MonkeyPatch, where: str, mode: int, uid: int
) -> None:
    path = _isolated_config(short_dir)
    real = Path(os.path.realpath(path))
    at = {"file": real, "dir": real.parent, "top": real.parent.parent}[where]
    _as_root(monkeypatch, {at: (mode, os.geteuid() if uid == -1 else uid)})
    assert _load(path).config_root_owned is False


def test_no_config_file_doesnt_count(tmp_path: Path) -> None:
    assert _load(tmp_path / "missing.toml").config_root_owned is False
    assert load_config(None, {"HOME": str(tmp_path)}, use_file=False).config_root_owned is False


async def test_the_runtimes_gate_decides_not_the_configs_bool(
    tmp_path: Path, rng: random.Random
) -> None:
    """A gate passed in skips the start-up check: the config's bool alone
    says nothing about the mode."""
    rt = _runtime(tmp_path, rng)
    await rt.stop(flush=0)
    config = rt.config.with_overrides(isolation=True)
    rt = _isolated_runtime(config, rng, PeerGate())
    assert rt._engine.rules.active is False
    await rt.stop(flush=0)


@given(
    old=st.fixed_dictionaries(
        {
            "new_per_hour": st.integers(1, 80),
            "new_per_day": st.integers(1, 80),
            "open_at_once": st.integers(1, 64),
            "lifetime_secs": st.none() | st.integers(1, 10**7),
        }
    ),
    new=st.fixed_dictionaries(
        {
            "new_per_hour": st.integers(1, 80),
            "new_per_day": st.integers(1, 80),
            "open_at_once": st.integers(1, 64),
            "lifetime_secs": st.none() | st.integers(1, 10**7),
        }
    ),
    old_entries=st.sets(st.sampled_from("abcd")),
    new_entries=st.sets(st.sampled_from("abcd")),
)
def test_only_a_change_that_lets_nothing_more_in_is_narrowing(
    old: dict[str, Any], new: dict[str, Any], old_entries: set[str], new_entries: set[str]
) -> None:
    before = {
        "kind": "fake",
        "caps": old,
        "profile": "standard",
        "fields": {"entries": sorted(old_entries)},
    }
    after = {**before, "caps": new, "fields": {"entries": sorted(new_entries)}}
    raised = (
        any(new[k] > old[k] for k in ("new_per_hour", "new_per_day", "open_at_once"))
        or (new["lifetime_secs"] is None and old["lifetime_secs"] is not None)
        or (
            new["lifetime_secs"] is not None
            and old["lifetime_secs"] is not None
            and new["lifetime_secs"] > old["lifetime_secs"]
        )
    )
    assert widens(before, after, FAKE) == (raised or not new_entries <= old_entries)


def test_leaving_the_restricted_profile_widens() -> None:
    caps = {"new_per_hour": 1, "new_per_day": 1, "open_at_once": 1, "lifetime_secs": 1}
    before = {"kind": "fake", "caps": caps, "profile": "restricted", "fields": {"entries": []}}
    assert widens(before, {**before, "profile": "standard"}, FAKE) is True
    after = {**before, "profile": "restricted"}
    assert widens(before, after, FAKE) is False
    assert widens({**before, "profile": "standard"}, after, FAKE) is False


# -- the pinned kind (ADR-007 Decision 4) ----------------------------------------


def _identity(rng: random.Random) -> str:
    return "ac:v0:" + b64(rng.randbytes(32))


def _fingerprint(identity: str) -> str:
    return str(ac.fingerprint(unb64(identity.removeprefix("ac:v0:"))))


def test_a_pin_is_an_identity_or_a_fingerprint_with_an_optional_label(rng: random.Random) -> None:
    a, b = _identity(rng), _identity(rng)
    fp = _fingerprint(b)
    entries = [{"identity": a, "label": "laptop"}, {"fingerprint": fp.replace(" ", "").upper()}]
    assert PINNED.validate({"entries": entries}) == {
        "entries": [{"identity": a, "label": "laptop"}, {"fingerprint": fp, "label": None}]
    }


@pytest.mark.parametrize(
    "case",
    [
        "no_entries",
        "not_a_list",
        "both",
        "neither",
        "not_an_identity",
        "short_identity",
        "short_fingerprint",
        "two_line_label",
        "long_label",
        "unknown_key",
        "duplicate",
        "duplicate_by_fingerprint",
        "too_many",
        "extra_field",
    ],
)
def test_a_bad_pin_is_refused(rng: random.Random, case: str) -> None:
    a = _identity(rng)
    one = {"identity": a}
    fields: dict[str, Any] = {
        "no_entries": {},
        "not_a_list": {"entries": a},
        "both": {"entries": [{"identity": a, "fingerprint": _fingerprint(a)}]},
        "neither": {"entries": [{"label": "x"}]},
        "not_an_identity": {"entries": [{"identity": a.replace("ac:v0:", "ac:v1:")}]},
        "short_identity": {"entries": [{"identity": a[:-4]}]},
        "short_fingerprint": {"entries": [{"fingerprint": _fingerprint(a)[:-1]}]},
        "two_line_label": {"entries": [{**one, "label": "a\nb"}]},
        "long_label": {"entries": [{**one, "label": "x" * (MAX_PIN_LABEL_CHARS + 1)}]},
        "unknown_key": {"entries": [{**one, "note": "x"}]},
        "duplicate": {"entries": [one, {**one, "label": "again"}]},
        "duplicate_by_fingerprint": {"entries": [one, {"fingerprint": _fingerprint(a)}]},
        "too_many": {"entries": [{"identity": _identity(rng)} for _ in range(MAX_PINS + 1)]},
        "extra_field": {"entries": [one], "more": 1},
    }[case]
    with pytest.raises(ValueError, match=r"pin|identity|fingerprint|label|entries"):
        PINNED.validate(fields)


def test_a_pin_list_narrows_only_by_losing_entries(rng: random.Random) -> None:
    a, b = _identity(rng), _identity(rng)
    both = PINNED.validate({"entries": [{"identity": a}, {"identity": b}]})
    one = PINNED.validate({"entries": [{"identity": a, "label": "renamed"}]})
    assert PINNED.narrows(both, one)
    assert not PINNED.narrows(one, both)
    by_fp = PINNED.validate({"entries": [{"fingerprint": _fingerprint(a)}]})
    assert not PINNED.narrows(one, by_fp)  # another entry, even for the same key


def test_a_pin_matches_a_knock_by_identity_or_fingerprint(rng: random.Random) -> None:
    a, b, c = _identity(rng), _identity(rng), _identity(rng)
    assert PINNED.match is not None
    fields = PINNED.validate({"entries": [{"identity": a}, {"fingerprint": _fingerprint(b)}]})
    assert PINNED.match(fields, Request("knock", a)) is Anchor.HOLDS
    assert PINNED.match(fields, Request("knock", b)) is Anchor.HOLDS
    assert PINNED.match(fields, Request("knock", c)) is Anchor.NOT_COVERED


def test_a_pin_matches_a_join_only_on_a_pinned_only_invite(rng: random.Random) -> None:
    a = _identity(rng)
    assert PINNED.match is not None
    fields = PINNED.validate({"entries": [{"identity": a}]})
    ordinary = Request("join", a, invite_id="i")
    assert PINNED.match(fields, ordinary) is Anchor.NOT_COVERED
    pinned_only = Request("join", a, invite_id="i", pinned_only=True)
    assert PINNED.match(fields, pinned_only) is Anchor.HOLDS


def test_the_pinned_kinds_defaults() -> None:
    assert PINNED.default_caps == Caps(10, 20, 50, None)
    assert PINNED.anchor == "pinned"


async def test_the_pinned_kind_is_only_the_rule_named_pinned(
    tmp_path: Path, rng: random.Random
) -> None:
    """One per daemon, named `pinned` (ADR-007 Decision 4)."""
    rt = _runtime(tmp_path, rng)
    daemon = _daemon(rt)
    daemon.isolated()
    fields = {"entries": [{"identity": _identity(rng)}]}
    body = {"action": "create", "name": "partners", "kind": "pinned", "fields": fields}
    assert await daemon.refused("human", "POST", f"{RULES}/preview", body) == (400, "bad_request")
    rule = await daemon.apply({**body, "name": "pinned"})
    assert (rule["kind"], rule["caps"]["new_per_day"]) == ("pinned", 20)
    await rt.stop(flush=0)


# -- --pinned-only invites (ADR-007 Decision 4) -------------------------------------------


async def _group(daemon: Daemon, monkeypatch: pytest.MonkeyPatch, **policy: Any) -> str:
    async def registered(_meta: dict[str, Any]) -> dict[str, Any]:
        return {}

    engine = daemon.rt._engine
    monkeypatch.setattr(engine.rest, "create_invite", registered)
    engine.client._set_time_for_testing(engine.now())
    body: dict[str, Any] = {"name": "Pinned", "purpose": ""}
    if policy:
        body["policy"] = policy
    out = await daemon.call("human", "POST", "/v0/groups", body)
    return str(out["group_id"])


def _invites(gid: str) -> str:
    return f"/v0/groups/{gid}/invites"


async def _answer(daemon: Daemon, body: dict[str, Any], gid: str) -> tuple[int, str]:
    """The API's answer to a refused invite, as the HTTP layer maps it."""
    try:
        await daemon.call("human", "POST", _invites(gid), body)
    except Exception as e:
        reply = error_reply(e)
        assert reply is not None
        return reply[0], reply[1]
    raise AssertionError("not refused")


async def test_a_pinned_only_invite_is_the_humans(
    daemon: Daemon, monkeypatch: pytest.MonkeyPatch
) -> None:
    daemon.isolated()
    gid = await _group(daemon, monkeypatch)
    for body in ({"pinned_only": True}, {"pinned_only": True, "no_fallback": True}):
        assert await daemon.refused("agent", "POST", _invites(gid), body) == (403, "human_only")
    out = await daemon.call("human", "POST", _invites(gid), {"pinned_only": True})
    invite = daemon.rt._engine.store.invite(out["invite_id"])
    assert invite is not None
    assert (invite["pinned_only"], invite["no_fallback"]) == (True, False)


async def test_a_pinned_only_invite_needs_the_mode(
    daemon: Daemon, monkeypatch: pytest.MonkeyPatch
) -> None:
    gid = await _group(daemon, monkeypatch)
    body = {"pinned_only": True}
    assert await daemon.refused("human", "POST", _invites(gid), body) == (409, "needs_isolation")


@pytest.mark.parametrize(
    "body",
    [
        {"no_fallback": True},
        {"pinned_only": True, "replica": True},
        {"pinned_only": "yes"},
    ],
)
async def test_a_bad_pinned_only_invite_is_refused(
    daemon: Daemon, monkeypatch: pytest.MonkeyPatch, body: dict[str, Any]
) -> None:
    daemon.isolated()
    gid = await _group(daemon, monkeypatch)
    status, _code = await _answer(daemon, body, gid)
    assert status == 400


async def test_a_pinned_only_invite_needs_an_identity_that_may_remove(
    daemon: Daemon, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pinned connection must be one this daemon can end."""
    daemon.isolated()
    gid = await _group(daemon, monkeypatch)
    engine = daemon.rt._engine
    group = engine.store.group(gid)
    assert group is not None
    monkeypatch.setattr("agentconnect.runtime.groups.may_remove", lambda _policy, _identity: False)
    assert await _answer(daemon, {"pinned_only": True}, gid) == (403, "forbidden")


def test_unpinning_by_identity_finds_a_pin_made_by_its_fingerprint(rng: random.Random) -> None:
    """`trust unpin <identity>` takes out the fingerprint pin that approves
    that identity, as the rule matches it, and the other way round."""
    from agentconnect import cli  # noqa: PLC0415 - the command's own matching

    def pair() -> tuple[str, str]:
        """An identity and its fingerprint, as `agentconnect status` prints them."""
        key = rng.randbytes(32)
        name = base64.urlsafe_b64encode(key).rstrip(b"=").decode("ascii")
        return "ac:v0:" + name, str(ac.fingerprint(key))

    (bob, bobs), (other, _) = pair(), pair()
    # Pins as the rule keeps them.
    by_fp: dict[str, Any] = {"fingerprint": bobs, "label": None}
    assert cli._same_pin(by_fp, cli._pin_entry(bob))
    by_id: dict[str, Any] = {"identity": bob, "label": None}
    assert cli._same_pin(by_id, cli._pin_entry(bobs))
    assert not cli._same_pin(by_fp, cli._pin_entry(other))


async def test_the_claim_is_set_and_cleared_with_the_human_token(daemon: Daemon) -> None:
    path = "/v0/trust/claim-domain"
    assert await daemon.call("human", "GET", path) == {"owner_domain": None}
    out = await daemon.call("human", "POST", path, {"domain": "example.com"})
    assert out == {"owner_domain": "example.com"}
    assert await daemon.call("human", "GET", path) == out
    for bad in ({"domain": 1}, {}, {"domain": None, "more": 1}, {"domain": "Example.com"}):
        assert await daemon.refused("human", "POST", path, bad) == (400, "bad_request")
    assert await daemon.call("human", "POST", path, {"domain": None}) == {"owner_domain": None}


# -- introductions: one hop (ADR-007 Decision 5) ----------------------------------


def _pair_of(daemon: Daemon, rng: random.Random, peer: str, anchor: str | None) -> str:
    """A group of two with ``peer``, connected by a rule with ``anchor``
    (or by the human, with None)."""
    from agentconnect.store import GroupRow  # noqa: PLC0415

    store = daemon.rt._engine.store
    gid = b64(rng.randbytes(16))
    store.add_group(GroupRow(gid, "pair", "", {}, "none", "active", False, None, 0, 0, 0, 0))
    store.set_members(gid, {daemon.rt._engine.me: ("owner", []), peer: ("member", [])})
    if anchor is not None:
        store.add_auto_connection(
            {
                "group_id": gid,
                "identity": peer,
                "rule": "r0",
                "anchor": anchor,
                "via": "knock",
                "request_id": gid,
                "rule_hash": "h",
                "approved_at": NOW,
            }
        )
    return gid


@pytest.mark.parametrize("anchor", ["introduction", "open"])
async def test_a_rule_cant_list_an_introducer_only_one_hop_away(
    daemon: Daemon, rng: random.Random, anchor: str
) -> None:
    daemon.isolated()
    peer = _identity(rng)
    _pair_of(daemon, rng, peer, anchor)
    body = {
        "action": "create",
        "name": "intros",
        "kind": "introductions",
        "fields": {"from": [peer]},
    }
    assert await daemon.refused("human", "POST", f"{RULES}/preview", body) == (409, "one_hop")
    # A group it left, or one it isn't in, says nothing about it.
    gone = _pair_of(daemon, rng, peer, None)
    store = daemon.rt._engine.store
    group = store.group(gone)
    assert group is not None
    store.update_group(gone, status="left")
    _pair_of(daemon, rng, _identity(rng), None)
    assert await daemon.refused("human", "POST", f"{RULES}/preview", body) == (409, "one_hop")
    # Another connection of its, the human's own, makes it a further decision.
    _pair_of(daemon, rng, peer, None)
    await daemon.apply(body)
    assert daemon.rule("intros")["fields"]["from"] == [peer]


def _with_tier(daemon: Daemon) -> None:
    """The mode, with a restricted tier to connect into."""
    daemon.rt._engine.rules.gate = PeerGate(
        enabled=True,
        config_locked=True,
        restricted_uids=[60_001],
        restricted_dir=Path("/run/agentconnect-restricted"),
    )


async def test_accept_agent_takes_the_restricted_profile_and_its_endpoint(
    daemon: Daemon, rng: random.Random
) -> None:
    """ADR-007 Decision 6: an agent's word connects only into the restricted
    tier, so the rule has the restricted profile (its default here), and
    there must be a tier to connect into."""
    daemon.isolated()
    body = {
        "action": "create",
        "name": "intros",
        "kind": "introductions",
        "fields": {"from": [_identity(rng)], "accept_agent": True},
    }
    assert await daemon.refused("human", "POST", f"{RULES}/preview", body) == (
        409,
        "no_restricted_endpoint",
    )
    _with_tier(daemon)
    standard = {**body, "profile": "standard"}
    assert await daemon.refused("human", "POST", f"{RULES}/preview", standard) == (
        409,
        "needs_restricted_profile",
    )
    await daemon.apply(body)
    rule = daemon.rule("intros")
    assert (rule["profile"], rule["fields"]["accept_agent"]) == ("restricted", True)
    # Nor can a change take the profile away while the rule accepts agents.
    change = {"action": "change", "name": "intros", "profile": "standard"}
    assert await daemon.refused("human", "POST", f"{RULES}/preview", change) == (
        409,
        "needs_restricted_profile",
    )


async def test_a_standard_rule_cant_start_accepting_agents(
    daemon: Daemon, rng: random.Random
) -> None:
    _with_tier(daemon)
    peer = _identity(rng)
    body = {
        "action": "create",
        "name": "intros",
        "kind": "introductions",
        "fields": {"from": [peer]},
    }
    await daemon.apply(body)
    assert daemon.rule("intros")["profile"] == "standard"
    change = {
        "action": "change",
        "name": "intros",
        "fields": {"from": [peer], "accept_agent": True},
    }
    with pytest.raises(ApiError) as e:
        await daemon.call("human", "POST", f"{RULES}/preview", change)
    assert e.value.code == "needs_restricted_profile"
    assert "restricted tier" in str(e.value)
    assert "doesn't have" not in str(e.value)
    await daemon.apply({**change, "profile": "restricted"})
    assert daemon.rule("intros")["profile"] == "restricted"


# -- introducing (the introducer's side) --------------------------------------------


async def test_the_agent_token_cant_introduce_unless_its_human_allowed_it(
    daemon: Daemon, rng: random.Random
) -> None:
    gid = _pair_of(daemon, rng, _identity(rng), None)
    path = f"/v0/groups/{gid}/introductions"
    body = {"identity": _identity(rng)}
    assert await daemon.refused("agent", "POST", path, body) == (403, "human_only")
    allow = {"group_id": gid, "allow": True}
    # Allowing it is the human's, and needs the separate-OS-user mode.
    assert await daemon.refused("agent", "POST", "/v0/trust/agent-introductions", allow) == (
        403,
        "human_only",
    )
    assert await daemon.refused("human", "POST", "/v0/trust/agent-introductions", allow) == (
        409,
        "needs_isolation",
    )
    daemon.isolated()
    out = await daemon.call("human", "POST", "/v0/trust/agent-introductions", allow)
    assert out == {"group_id": gid, "agent_may_introduce": True}
    assert daemon.rt._engine.introductions.agent_allowed(gid)
    off = {"group_id": gid, "allow": False}
    await daemon.call("human", "POST", "/v0/trust/agent-introductions", off)
    assert not daemon.rt._engine.introductions.agent_allowed(gid)


async def test_the_agent_cant_introduce_in_a_group_it_doesnt_see(
    daemon: Daemon, rng: random.Random
) -> None:
    """A hidden group, or a restricted tier's (ADR-007 Decision 6), is as
    missing to the main agent's introduction as an unknown one: `404`, even
    where its human allowed the agent's introductions."""
    from agentconnect.runtime.engine import DaemonError  # noqa: PLC0415
    from agentconnect.runtime.introductions import AGENT_ALLOWED_KEY  # noqa: PLC0415

    store = daemon.rt._engine.store
    body = {"identity": _identity(rng)}

    async def refusal(gid: str) -> tuple[type, str, str]:
        with pytest.raises((ApiError, DaemonError)) as e:
            await daemon.call("agent", "POST", f"/v0/groups/{gid}/introductions", body)
        return type(e.value), e.value.code, str(e.value)

    missing = await refusal(b64(rng.randbytes(16)))
    assert missing == (DaemonError, "not_found", "no such active group")
    hidden = _pair_of(daemon, rng, _identity(rng), None)
    store.update_group(hidden, hidden=True)
    tier = _pair_of(daemon, rng, _identity(rng), None)
    store.update_group(tier, tier=True)
    for allowed in ([], [hidden, tier]):
        store.kv_set(AGENT_ALLOWED_KEY, json.dumps(allowed))
        for gid in (hidden, tier):
            assert await refusal(gid) == missing, (gid, allowed)
    sent = store.events()
    assert not any(e["kind"] == "introduction_sent" for e in sent)


async def test_an_introduction_goes_only_to_a_group_of_two(
    daemon: Daemon, rng: random.Random
) -> None:
    """In a bigger group a third member would learn who is introduced."""
    gid = _pair_of(daemon, rng, _identity(rng), None)
    store = daemon.rt._engine.store
    members = {daemon.rt._engine.me: ("owner", [])}
    members |= {_identity(rng): ("member", []) for _ in range(2)}
    store.set_members(gid, members)
    body = {"identity": _identity(rng)}
    path = f"/v0/groups/{gid}/introductions"
    assert await daemon.refused("human", "POST", path, body) == (409, "not_a_pair")
    assert await daemon.refused("human", "POST", path, {"identity": 1}) == (400, "bad_request")


async def test_introduction_routes_check_their_bodies(daemon: Daemon) -> None:
    daemon.isolated()
    bad = [
        ("/v0/trust/agent-introductions", {"group_id": 1, "allow": True}),
        ("/v0/trust/agent-introductions", {"group_id": "g", "allow": "yes"}),
        ("/v0/trust/connections/revoke-introduced", {"introducer": "x"}),
        ("/v0/trust/connections/revoke-introduced", {"introducer": "x", "expect": [1]}),
    ]
    for path, body in bad:
        assert await daemon.refused("human", "POST", path, body) == (400, "bad_request"), body
    out = await daemon.call(
        "human",
        "POST",
        "/v0/trust/connections/revoke-introduced",
        {"introducer": "x", "expect": []},
    )
    assert out == {"introducer": "x", "ending": []}
