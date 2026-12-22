"""Write the trust vectors: what the Python runtime's standing rules and
approvals (``agentconnect.runtime.trust`` and its modules, ADR-007) answer
for seeded random and edge inputs, so the Rust runtime (ADR-011, phase 2g)
can be checked against them.

* ``testdata/runtime-trust-rules.json``: a rule's shape
  (``agentconnect.runtime.trust``): each kind's fields as ``validate`` keeps
  or refuses them, ``narrows``, the caps, profile and purpose checks,
  ``_lifetime``, ``widens``, the notes, and ``rule_hash`` and the change
  preview's hash over canonical JSON (``runtime/tests/trust_rules_vectors.rs``).
* ``testdata/runtime-trust-anchors.json``: each kind's anchor check
  (``match``) over seeded connection requests, knocks and joins, as the
  rules' fields and the requests' verified facts vary
  (``runtime/tests/trust_anchors_vectors.rs``).
* ``testdata/runtime-trust-store.json``: the store's tables for standing
  rules (``agentconnect.store``: ``trust_rules``, ``auto_connections``,
  ``open_identities``, ``tier_budgets`` and ``rule_uses``), call by call on a
  copy of the data-directory fixture, with the rows as stored
  (``runtime/tests/trust_store_vectors.rs``).
* ``testdata/runtime-trust-tier.json``: the restricted profile
  (``agentconnect.runtime.tier``): ``restricted_limits`` over changes in and
  out of range, and ``clamp_settings`` over groups' settings and their
  senders' overrides (``runtime/tests/trust_tier_vectors.rs``).

``daemon/tests/test_trust_vectors.py`` recomputes every answer, so the files
can't drift from the Python.

usage: gen_trust_vectors.py [--check]
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import hashlib
import json
import random
import shutil
import sys
import tempfile
import types
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from agentconnect.policy import Settings, check_changes, clamp_settings
from agentconnect.relay import b64
from agentconnect.runtime import evaluation, trust
from agentconnect.runtime.errors import ApiError
from agentconnect.runtime.tier import LIMITS, restricted_limits
from agentconnect.store import OpenConnectionError

if TYPE_CHECKING:
    from agentconnect.runtime.engine import Engine

ROOT = Path(__file__).resolve().parents[1]
TIER_OUT = ROOT / "testdata" / "runtime-trust-tier.json"
RULES_OUT = ROOT / "testdata" / "runtime-trust-rules.json"
ANCHORS_OUT = ROOT / "testdata" / "runtime-trust-anchors.json"
STORE_OUT = ROOT / "testdata" / "runtime-trust-store.json"
SEED = 2026_12_07

# Names no limit has, spelled as `repr` writes them in interesting ways: a
# quote of each kind, an escape, non-ASCII that is and isn't printable.
ODD_NAMES = (
    "max_messages",
    "",
    "it's",
    'say "hi"',
    "both ' and \"",
    "back\\slash",
    "new\nline",
    "tab\t",
    "\x00nul",
    "\x7fdel",
    "\x85next line",
    "\xa0no-break",
    "\u200bzero width",
    chr(0x2028) + "line sep",
    chr(0xE000) + "private",
    "cr\xe8me",
    "\U0001f600",
    "\U000e0001tag",
    chr(0x3000) + "ideographic space",
)
# Values a limit may be given besides a whole number in range.
ODD_VALUES: tuple[Any, ...] = (0, -1, True, False, 1.0, 2.5, "4", None, [], {}, 10**15)


def _change(rng: random.Random) -> tuple[str, Any]:
    limit = rng.choice(LIMITS)
    roll = rng.random()
    if roll < 0.55:
        return limit.name, rng.randint(1, limit.ceiling)
    if roll < 0.65:
        return limit.name, rng.choice([1, limit.ceiling, limit.default])
    if roll < 0.75:
        return limit.name, limit.ceiling + rng.choice([1, 2, 1000])
    if roll < 0.9:
        return limit.name, rng.choice(ODD_VALUES)
    return rng.choice(ODD_NAMES), rng.randint(1, 10)


def limits_vectors(rng: random.Random) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = [{"raw": None, "limits": restricted_limits(None)}]
    for _ in range(260):
        raw = dict(_change(rng) for _ in range(rng.randint(0, 4)))
        # As text too: the first change refused is the first in its order.
        case: dict[str, Any] = {"raw": raw, "raw_text": json.dumps(raw)}
        try:
            case["limits"] = restricted_limits(raw)
        except ValueError as err:
            case["error"] = str(err)
        out.append(case)
    # Each odd name once whatever the draws, so every way `repr` spells one is
    # pinned; and a carriage return, kept out of the draws so the sections
    # after this one draw as they did.
    for name in (*ODD_NAMES, "carriage\rreturn"):
        raw = {name: 1}
        case = {"raw": raw, "raw_text": json.dumps(raw)}
        try:
            case["limits"] = restricted_limits(raw)
        except ValueError as err:
            case["error"] = str(err)
        out.append(case)
    return out


def _settings(rng: random.Random) -> dict[str, Any]:
    """Changes to a group's settings, and its senders' overrides."""
    values: dict[str, Any] = {}
    if rng.random() < 0.7:
        values["max_message_bytes"] = rng.choice([1024, 16 * 1024, 64 * 1024, 100_000, 262_144])
    if rng.random() < 0.7:
        values["sender_per_minute"] = rng.choice([1, 4, 10, 30])
    if rng.random() < 0.7:
        values["task_per_minute"] = rng.choice([1, 20, 60, 300])
    if rng.random() < 0.5:
        values["allow_files"] = rng.choice([True, False])
    if rng.random() < 0.4:
        values["max_file_bytes"] = rng.choice([1024, 200_000])
    if rng.random() < 0.3:
        values["frame_text"] = rng.choice([True, False])
    if rng.random() < 0.3:
        values["group_per_minute"] = rng.choice([10, 60, 120])
    if rng.random() < 0.6:
        senders: dict[str, Any] = {}
        for i in range(rng.randint(1, 3)):
            over: dict[str, Any] = {}
            for name, options in (
                ("max_message_bytes", [1024, 32 * 1024, 200_000]),
                ("sender_per_minute", [1, 8, 30]),
                ("task_per_minute", [5, 100, 300]),
                ("allow_files", [True, False]),
                ("max_file_bytes", [2048, 100_000]),
            ):
                if rng.random() < 0.5:
                    over[name] = rng.choice(options)
            senders[f"ac:v0:sender{i}"] = over
        values["senders"] = senders
    return values


def clamp_vectors(rng: random.Random) -> list[dict[str, Any]]:
    out = []
    for _ in range(160):
        # A group's stored overrides, as the store keeps them: each value
        # one its knob accepts (check_changes), the senders' apart.
        values = _settings(rng)
        check_changes({k: v for k, v in values.items() if k != "senders"}, sender=False)
        for over in (values.get("senders") or {}).values():
            check_changes(over, sender=True)
        settings = Settings().merged(values)
        raw = dict(_change(rng) for _ in range(rng.randint(0, 3)) if rng.random() < 0.8)
        try:
            limits = restricted_limits(raw)
        except ValueError:
            limits = restricted_limits()
            raw = {}
        clamped = clamp_settings(settings, limits)
        out.append(
            {
                "settings": values,
                "raw_text": json.dumps(raw),
                "clamped": dataclasses.asdict(clamped),
            }
        )
    # Stored overrides no knob check would accept, as a database written
    # elsewhere could hold: whole numbers past i64 and floats either side of
    # a limit, each clamped as min() clamps it. They draw nothing.
    for odd in (2**63, 2**64 - 1, 1e30, 2.5):
        values = {
            "senders": {
                "ac:v0:odd": dict.fromkeys(
                    ("max_message_bytes", "sender_per_minute", "task_per_minute"), odd
                )
            }
        }
        clamped = clamp_settings(Settings().merged(values), restricted_limits())
        out.append(
            {
                "settings": values,
                "raw_text": "{}",
                "clamped": dataclasses.asdict(clamped),
            }
        )
    return out


def tier_vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    return {
        "limits_table": [[x.name, x.default, x.ceiling] for x in LIMITS],
        "restricted_limits": limits_vectors(rng),
        "clamp_settings": clamp_vectors(rng),
    }


# -- rule shapes (trust) -----------------------------------------------------


def _identity(rng: random.Random) -> str:
    return "ac:v0:" + b64(rng.randbytes(32))


def _derived(label: str, n: int) -> str:
    """A canonical identity derived from ``label`` and ``n``, drawing nothing."""
    return "ac:v0:" + b64(hashlib.sha256(f"validate/{label}/{n}".encode()).digest())


def _odd_identity(rng: random.Random) -> Any:
    good = _identity(rng)
    return rng.choice(
        [
            good[:-1] + rng.choice("BCDEFGHJKLMNOPQRSTUVWXYZ"),  # bits past the key's end
            good[:-1],
            good + "A",
            good.replace("ac:v0:", "ac:v1:"),
            good[:10] + "+" + good[11:],
            7,
            None,
        ]
    )


def _fingerprint_text(rng: random.Random, identity: str) -> str:
    flat = trust._fingerprint(identity).replace(" ", "")
    return rng.choice(
        [
            " ".join(flat[i : i + 4] for i in range(0, 32, 4)),
            flat,
            flat.upper(),
            " ".join(flat[i : i + 8] for i in range(0, 32, 8)),
        ]
    )


LABELS: tuple[Any, ...] = (
    None,
    "Alice",
    "cr\xe8me \U0001f600",
    "x" * 64,
    "x" * 65,
    "two\nlines",
    "zero" + chr(0x200B) + "width",
    "private" + chr(0xE000),
    "nbsp\xa0ok",
    "\xe9" * 64,
    "\xe9" * 65,
    "line" + chr(0x2028) + "sep",
    "para" + chr(0x2029) + "sep",
    3,
)


def _pins_fields(rng: random.Random, people: list[str]) -> dict[str, Any]:
    entries: list[Any] = []
    for _ in range(rng.randint(0, 4)):
        who = rng.choice(people)
        roll = rng.random()
        if roll < 0.55:
            entry: Any = {"identity": who}
        elif roll < 0.8:
            entry = {"fingerprint": _fingerprint_text(rng, who)}
        elif roll < 0.88:
            entry = {"identity": _odd_identity(rng)}
        elif roll < 0.93:
            entry = {"fingerprint": rng.choice(["0123", "zz" * 16, 5, "a" * 31])}
        elif roll < 0.96:
            entry = {"identity": who, "fingerprint": _fingerprint_text(rng, who)}
        else:
            entry = rng.choice([{}, {"label": "x"}, "pin", {"identity": who, "extra": 1}])
        if isinstance(entry, dict) and rng.random() < 0.4:
            entry["label"] = rng.choice(LABELS)
        entries.append(entry)
    fields: dict[str, Any] = {"entries": entries}
    if rng.random() < 0.05:
        fields = rng.choice([{}, {"entries": "x"}, {"entries": entries, "x": 1}])
    return fields


DOMAINS = ("example.org", "agents.example.org", "x.example.com", "example.net")
ODD_DOMAINS: tuple[Any, ...] = (
    "Example.org",
    "*.example.org",
    "example.org.",
    "localhost",
    "1.2.3.4",
    "",
    "a" * 300,
    7,
    "-bad.example.org",
)


def _domains_fields(rng: random.Random) -> dict[str, Any]:
    domains: list[Any] = rng.sample(DOMAINS, rng.randint(0, 3))
    if rng.random() < 0.15:
        domains.append(rng.choice(ODD_DOMAINS))
    if rng.random() < 0.08 and domains:
        domains.append(domains[0])
    fields: dict[str, Any] = {"domains": domains}
    if rng.random() < 0.6:
        fields["on_revoke"] = rng.choice(["remove", "leave", "leave", "keep", None])
    if rng.random() < 0.05:
        fields = rng.choice([{}, {"domains": "example.org"}, {"domains": domains, "x": 1}])
    return fields


def _intro_fields(rng: random.Random, people: list[str]) -> dict[str, Any]:
    who: list[Any] = rng.sample(people, rng.randint(0, min(3, len(people))))
    if rng.random() < 0.1:
        who.append(_odd_identity(rng))
    if rng.random() < 0.06 and who:
        who.append(who[0])
    fields: dict[str, Any] = {"from": who}
    if rng.random() < 0.6:
        fields["require_verified"] = rng.choice([True, False, False, 1, "yes"])
    if rng.random() < 0.6:
        fields["accept_agent"] = rng.choice([True, False, True, 0, None])
    if rng.random() < 0.05:
        fields = rng.choice([{}, {"from": "x"}, {"from": who, "x": 1}])
    return fields


DIRECTORIES = (
    "directory.example.org",
    "dir.example.org:8443",
    "Directory.example.org",
    "a.b",
    "-x.org",
    "x" * 260,
    "host:123456",
    "",
    "a" * 253,
    "a" * 254,
)


def _listing_fields(rng: random.Random) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "directory": rng.choice(DIRECTORIES),
        "name": rng.choice(["my-agent", "a", "x" * 63, "x" * 64, "-lead", "Upper", "", 3]),
    }
    if rng.random() < 0.05:
        fields = rng.choice([{"directory": "directory.example.org"}, {**fields, "x": 1}])
    return fields


def _kind_fields(rng: random.Random, kind: str, people: list[str]) -> dict[str, Any]:
    if kind == "pinned":
        return _pins_fields(rng, people)
    if kind == "owner_domain":
        return _domains_fields(rng)
    if kind == "introductions":
        return _intro_fields(rng, people)
    return _listing_fields(rng)


def _error(err: Exception) -> list[Any]:
    if isinstance(err, ApiError):
        return [err.status, err.code, str(err)]
    return [400, "value_error", str(err)]


def validate_vectors(rng: random.Random) -> list[dict[str, Any]]:
    out = []
    people = [_identity(rng) for _ in range(5)]
    for _ in range(280):
        kind = rng.choice(trust.KIND_ORDER)
        raw = _kind_fields(rng, kind, people)
        case: dict[str, Any] = {"kind": kind, "raw": raw}
        try:
            case["fields"] = trust._fields(raw, trust.KINDS[kind])
        except ApiError as err:
            case["error"] = _error(err)
        out.append(case)
    # Fixed edges, drawing nothing: a pin with a key it doesn't have, a
    # fingerprint that isn't text, an introducer named twice, fields that
    # aren't an object.
    for kind, raw in (
        ("pinned", {"entries": [{"identity": people[0], "extra": 1}]}),
        ("pinned", {"entries": [{"fingerprint": 5}]}),
        ("introductions", {"from": [people[0], people[0]]}),
        *((kind, []) for kind in trust.KIND_ORDER),
        # The lists' caps, one past and at them: their identities derived,
        # so drawing nothing.
        (
            "pinned",
            {"entries": [{"identity": _derived("pin", i)} for i in range(trust.MAX_PINS + 1)]},
        ),
        ("pinned", {"entries": [{"identity": _derived("pin", i)} for i in range(trust.MAX_PINS)]}),
        (
            "introductions",
            {"from": [_derived("intro", i) for i in range(trust.MAX_INTRODUCERS + 1)]},
        ),
        ("introductions", {"from": [_derived("intro", i) for i in range(trust.MAX_INTRODUCERS)]}),
        # An owner domain rule's refusals: no domains, not a list, a
        # wildcard, uppercase, a trailing dot, localhost, not text, a domain
        # twice, one past the cap (and at it), an unknown on_revoke, an
        # unknown field.
        *(
            ("owner_domain", raw)
            for raw in (
                {},
                {"domains": []},
                {"domains": "example.com"},
                {"domains": ["*.example.com"]},
                {"domains": ["Example.com"]},
                {"domains": ["example.com."]},
                {"domains": ["localhost"]},
                {"domains": [1]},
                {"domains": ["example.com", "example.com"]},
                {"domains": [f"d{i}.example.com" for i in range(trust.MAX_OWNER_DOMAINS + 1)]},
                {"domains": [f"d{i}.example.com" for i in range(trust.MAX_OWNER_DOMAINS)]},
                {"domains": ["example.com"], "on_revoke": "keep"},
                {"domains": ["example.com"], "more": 1},
            )
        ),
    ):
        case = {"kind": kind, "raw": raw}
        try:
            case["fields"] = trust._fields(raw, trust.KINDS[kind])
        except ApiError as err:
            case["error"] = _error(err)
        out.append(case)
    return out


def _valid_fields(rng: random.Random, kind: str, people: list[str]) -> dict[str, Any]:
    while True:
        try:
            return trust._fields(_kind_fields(rng, kind, people), trust.KINDS[kind])
        except ApiError:
            continue


def narrows_vectors(rng: random.Random) -> list[dict[str, Any]]:
    out = []
    people = [_identity(rng) for _ in range(4)]
    for _ in range(140):
        kind = rng.choice(trust.KIND_ORDER)
        old = _valid_fields(rng, kind, people)
        new = _valid_fields(rng, kind, people)
        if rng.random() < 0.3:
            new = old
        spec = trust.KINDS[kind]
        out.append({"kind": kind, "old": old, "new": new, "narrows": spec.narrows(old, new)})
    # An owner domain rule narrows by dropping a domain or by ending what
    # it admitted (remove) instead of leaving it: never the other way.
    spec = trust.KINDS["owner_domain"]
    both = trust._fields({"domains": ["example.com", "example.org"], "on_revoke": "leave"}, spec)
    one = trust._fields({"domains": ["example.com"], "on_revoke": "leave"}, spec)
    remove = trust._fields({"domains": ["example.com"], "on_revoke": "remove"}, spec)
    for old, new in ((both, one), (one, both), (one, remove), (remove, one)):
        out.append(
            {"kind": "owner_domain", "old": old, "new": new, "narrows": spec.narrows(old, new)}
        )
    return out


def _caps_raw(rng: random.Random, spec: trust.KindSpec) -> Any:
    ceilings = dataclasses.asdict(spec.ceilings)
    caps: dict[str, Any] = {}
    for key in trust.CAP_LIMITS:
        top = ceilings[key]
        caps[key] = rng.choice([1, top // 2 or 1, top, top + 1, rng.randint(1, top)])
    caps["lifetime_secs"] = rng.choice(
        [None, 3600, 86_400, 7 * 86_400, 7 * 86_400 + 1, 30 * 86_400]
    )
    roll = rng.random()
    if roll < 0.08:
        caps[rng.choice([*trust.CAP_LIMITS, "lifetime_secs"])] = rng.choice(
            [0, -1, True, 1.5, "3", None]
        )
    elif roll < 0.12:
        del caps[rng.choice(trust.CAP_LIMITS)]
    elif roll < 0.15:
        caps["extra"] = 1
    elif roll < 0.17:
        return rng.choice([None, [], "caps"])
    if rng.random() < 0.35:
        caps["restricted"] = dict(_change(rng) for _ in range(rng.randint(0, 2)))
        if rng.random() < 0.05:
            caps["restricted"] = rng.choice([[], "x", None])
    return caps


def caps_vectors(rng: random.Random) -> list[dict[str, Any]]:
    out = []
    for _ in range(180):
        kind = rng.choice(trust.KIND_ORDER)
        raw = _caps_raw(rng, trust.KINDS[kind])
        case: dict[str, Any] = {"kind": kind, "raw": raw}
        if isinstance(raw, dict) and isinstance(raw.get("restricted"), dict):
            case["restricted_text"] = json.dumps(raw["restricted"])
        try:
            case["caps"] = trust._caps(raw, trust.KINDS[kind])
        except ApiError as err:
            case["error"] = _error(err)
        out.append(case)
    # Fixed edges, drawing nothing: each kind's defaults with a lifetime in
    # range and past its ceiling, and a whole number past an i64.
    for kind in trust.KIND_ORDER:
        base = dataclasses.asdict(trust.KINDS[kind].default_caps)
        for change in ({"lifetime_secs": 3600}, {"lifetime_secs": 10**12}, {"new_per_day": 2**63}):
            raw = base | change
            case = {"kind": kind, "raw": raw}
            try:
                case["caps"] = trust._caps(raw, trust.KINDS[kind])
            except ApiError as err:
                case["error"] = _error(err)
            out.append(case)
    return out


PURPOSES: tuple[Any, ...] = (
    None,
    "Reviews pull requests",
    "x" * 500,
    "x" * 501,
    "two\nlines",
    "tab\there",
    "zero" + chr(0x200B) + "width",
    "cr\xe8me",
    "line" + chr(0x2028) + "sep",
    "\xe9" * 500,
    "",
    42,
    ["a"],
)


def _valid_caps(rng: random.Random, spec: trust.KindSpec) -> dict[str, Any]:
    while True:
        try:
            return trust._caps(_caps_raw(rng, spec), spec)
        except ApiError:
            continue


def _rule(rng: random.Random, people: list[str]) -> dict[str, Any]:
    kind = rng.choice(trust.KIND_ORDER)
    spec = trust.KINDS[kind]
    profile = "restricted" if kind == "open" else rng.choice(["standard", "restricted"])
    rule: dict[str, Any] = {
        "name": rng.choice(["pinned", "friends", "door-1", "ops"]),
        "kind": kind,
        "caps": _valid_caps(rng, spec),
        "profile": profile,
        "purpose": rng.choice([None, "Reviews", "cr\xe8me \U0001f600"]),
        "fields": _valid_fields(rng, kind, people),
        "enabled": rng.choice([True, False]),
        "created_at": rng.randint(1_700_000_000, 1_800_000_000),
        "changed_at": rng.randint(1_700_000_000, 1_800_000_000),
    }
    return rule


def checks_vectors(rng: random.Random) -> dict[str, Any]:
    """The rule-level checks: profile, purpose, accept_agent, lifetime,
    the restricted profile's values, the notes and the kind lookup."""
    people = [_identity(rng) for _ in range(4)]
    profiles = []
    for kind in trust.KIND_ORDER:
        for raw in ("standard", "restricted", "Standard", None, 1, ""):
            case: dict[str, Any] = {"kind": kind, "raw": raw}
            try:
                case["profile"] = trust._profile(raw, trust.KINDS[kind])
            except ApiError as err:
                case["error"] = _error(err)
            profiles.append(case)
    purposes = []
    for raw in PURPOSES:
        case = {"raw": raw}
        try:
            case["purpose"] = trust._purpose(raw)
        except ApiError as err:
            case["error"] = _error(err)
        purposes.append(case)
    rules = []
    for _ in range(90):
        rule = _rule(rng, people)
        case = {"rule": rule, "lifetime": trust._lifetime(rule), "notes": trust._notes(rule)}
        case["profile_values"] = trust._profile_values(rule["caps"])
        try:
            trust._check_accept_agent(rule)
            case["accept_agent"] = None
        except ApiError as err:
            case["accept_agent"] = _error(err)
        rules.append(case)
    # accept_agent as Python's bool() reads it, drawing nothing: each JSON
    # type, empty and not, on a rule with the standard profile, which only
    # a false one may have.
    spec = trust.KINDS["introductions"]
    for accept in (None, "yes", "", [], [0], {}, {"a": 1}, 0.0, 2.5, 1):
        rule = {
            "name": "friends",
            "kind": "introductions",
            "caps": dataclasses.asdict(spec.default_caps),
            "profile": "standard",
            "purpose": None,
            "fields": {"from": [people[0]], "accept_agent": accept},
            "enabled": True,
            "created_at": 1_750_000_000,
            "changed_at": 1_750_000_000,
        }
        case = {"rule": rule, "lifetime": trust._lifetime(rule), "notes": trust._notes(rule)}
        case["profile_values"] = trust._profile_values(rule["caps"])
        try:
            trust._check_accept_agent(rule)
            case["accept_agent"] = None
        except ApiError as err:
            case["accept_agent"] = _error(err)
        rules.append(case)
    kinds = []
    for raw in (*trust.KIND_ORDER, "PINNED", "nope", None, 3):
        case = {"raw": raw}
        try:
            case["kind"] = trust._spec(raw).name
        except ApiError as err:
            case["error"] = _error(err)
        kinds.append(case)
    return {
        "profiles": profiles,
        "purposes": purposes,
        "rules": rules,
        "kinds": kinds,
        "lifetimes": _lifetime_cases(),
    }


def _lifetime_cases() -> list[dict[str, Any]]:
    """A stored lifetime that isn't an integer, read as Python's int() reads
    it, or refused: never as no lifetime. Drawing nothing."""
    lifetimes = []
    for raw in (
        600,
        "600",
        " +600 ",
        "6_00",
        "-60",
        600.9,
        -5.5,
        True,
        False,
        None,
        "x",
        "6__0",
        "",
        [600],
        {"a": 1},
    ):
        for profile in ("standard", "restricted"):
            rule = {"caps": {"lifetime_secs": raw}, "profile": profile}
            case: dict[str, Any] = {"rule": rule}
            try:
                case["lifetime"] = trust._lifetime(rule)
            except (TypeError, ValueError):
                case["error"] = True
            lifetimes.append(case)
    return lifetimes


def widens_vectors(rng: random.Random) -> list[dict[str, Any]]:
    out = []
    people = [_identity(rng) for _ in range(4)]
    for _ in range(140):
        before = _rule(rng, people)
        after = json.loads(json.dumps(before))
        roll = rng.random()
        spec = trust.KINDS[before["kind"]]
        if roll < 0.3:
            after["caps"] = _valid_caps(rng, spec)
        elif roll < 0.5:
            after["fields"] = _valid_fields(rng, before["kind"], people)
        elif roll < 0.65 and before["kind"] != "open":
            after["profile"] = rng.choice(["standard", "restricted"])
        elif roll < 0.8:
            caps = dict(after["caps"])
            caps["restricted"] = dict(_change(rng) for _ in range(rng.randint(1, 2)))
            with contextlib.suppress(ApiError):  # changes past a ceiling: unchanged
                after["caps"] = trust._caps(caps, spec)
        out.append({"before": before, "after": after, "widens": trust.widens(before, after, spec)})
    return out


def _awkward(rng: random.Random, depth: int) -> Any:
    """Values that canonical JSON must spell as Python spells them: non-ASCII
    and escapes, keys that sort differently by bytes and by case, large and
    negative numbers, floats, nesting."""
    roll = rng.random()
    if depth >= 3 or roll < 0.45:
        return rng.choice(
            [
                None,
                True,
                False,
                0,
                -7,
                1 << 53,
                (1 << 63) - 1,
                -(1 << 62),
                1.5,
                -0.25,
                1e21,
                1e-7,
                3.0,
                "",
                "plain",
                "cr\xe8me",
                "\U0001f600",
                'quote"back\\slash',
                "new\nline\ttab\x00nul\x7f",
                chr(0x2028) + chr(0x2029),
                "/slash",
            ]
        )
    if roll < 0.7:
        return [_awkward(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    keys = ["a", "B", "b", "\xe9", "z", "_", "10", "9", "\U0001f600", "A", ""]
    return {rng.choice(keys): _awkward(rng, depth + 1) for _ in range(rng.randint(0, 4))}


def hash_vectors(rng: random.Random) -> dict[str, Any]:
    people = [_identity(rng) for _ in range(4)]
    hashes = []
    for _ in range(80):
        rule = _rule(rng, people) if rng.random() < 0.5 else {}
        for _ in range(rng.randint(0, 3)):
            rule[rng.choice(["x", "\xe9t\xe9", "Z", "created_at", "notes"])] = _awkward(rng, 0)
        hashes.append(
            {
                # As text: a float or a key order only the text keeps.
                "rule_text": json.dumps(rule),
                "canonical": trust._canonical(trust._content(rule)).decode(),
                "hash": trust.rule_hash(rule),
            }
        )
    plans = []
    for _ in range(36):
        before = _rule(rng, people) if rng.random() < 0.7 else None
        after = _rule(rng, people)
        moves = [
            {"group_id": b64(rng.randbytes(16)), "identity": rng.choice(people), "rule": "x"}
            for _ in range(rng.randint(0, 2))
        ]
        plan = trust._Plan(
            action=rng.choice(["create", "update", "enable", "disable", "delete"]),
            name=after["name"],
            before=before,
            after=after,
            widening=rng.random() < 0.5,
            moves=tuple(moves),
        )
        plans.append(
            {
                "action": plan.action,
                "name": plan.name,
                "before_text": json.dumps(before),
                "after_text": json.dumps(after),
                "moves_text": json.dumps(moves),
                "hash": plan.hash,
            }
        )
    return {"rule_hash": hashes, "plan_hash": plans}


def rules_vectors() -> dict[str, Any]:
    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    kinds = [
        {
            "name": spec.name,
            "default_caps": dataclasses.asdict(spec.default_caps),
            "ceilings": dataclasses.asdict(spec.ceilings),
            "anchor": spec.anchor,
        }
        for spec in trust.KINDS.values()
    ]
    return {
        "constants": {
            "daily_connections_ceiling": trust.DAILY_CONNECTIONS_CEILING,
            "max_purpose_chars": trust.MAX_PURPOSE_CHARS,
            "cap_limits": list(trust.CAP_LIMITS),
            "kind_order": list(trust.KIND_ORDER),
            "singleton_kinds": sorted(trust.SINGLETON_KINDS),
            "max_pins": trust.MAX_PINS,
            "max_owner_domains": trust.MAX_OWNER_DOMAINS,
            "max_introducers": trust.MAX_INTRODUCERS,
            "probing_warning": trust.PROBING_WARNING,
            "open_door_sentence": trust.OPEN_DOOR_SENTENCE,
            "kinds": kinds,
        },
        "validate": validate_vectors(rng),
        "narrows": narrows_vectors(rng),
        "caps": caps_vectors(rng),
        **checks_vectors(rng),
        "widens": widens_vectors(rng),
        **hash_vectors(rng),
    }


# -- anchors (trust.KindSpec.match) ------------------------------------------


OWNER_CHECKS: tuple[Any, ...] = (None, "vouches", "revoked", "not_listed", "failed", "")


def _introduced(rng: random.Random, people: list[str]) -> trust.Introduced:
    return trust.Introduced(
        intro_id=b64(rng.randbytes(16)),
        introducer=rng.choice(people),
        origin=rng.choice(["human", "human", "agent"]),
        verified=rng.random() < 0.6,
        eligible=rng.random() < 0.75,
    )


def _request(rng: random.Random, people: list[str], rule: dict[str, Any]) -> trust.Request:
    """A request built to land near ``rule``'s anchor: often its identity,
    domain or listing, now and then not."""
    via = rng.choice(["knock", "join"])
    identity = rng.choice(people)
    fields = rule["fields"]
    directory = name = owner_domain = None
    if rule["kind"] == "open" and rng.random() < 0.7:
        directory, name = fields["directory"], fields["name"]
        if rng.random() < 0.2:
            name = name + "x"
    elif rng.random() < 0.5:
        directory, name = "directory.example.org", rng.choice(["my-agent", "other"])
    if rule["kind"] == "owner_domain" and rng.random() < 0.7:
        owner_domain = rng.choice(fields["domains"])
    elif rng.random() < 0.3:
        owner_domain = rng.choice([*DOMAINS, "Example.org"])
    return trust.Request(
        via=via,
        identity=identity,
        directory=directory,
        name=name,
        invite_id=b64(rng.randbytes(16)) if via == "join" else None,
        group_id=b64(rng.randbytes(16)) if via == "join" and rng.random() < 0.5 else None,
        pinned_only=rng.random() < 0.5,
        owner_domain=owner_domain,
        owner_check=rng.choice(OWNER_CHECKS),
        or_introduced=rng.random() < 0.5,
        introductions=tuple(_introduced(rng, people) for _ in range(rng.randint(0, 3))),
    )


def anchors_vectors() -> dict[str, Any]:
    rng = random.Random(SEED + 2)  # noqa: S311 - test vectors, not secrets
    people = [_identity(rng) for _ in range(5)]
    cases = []
    for _ in range(600):
        kind = rng.choice(trust.KIND_ORDER)
        spec = trust.KINDS[kind]
        rule = {"kind": kind, "fields": _valid_fields(rng, kind, people)}
        request = _request(rng, people, rule)
        if spec.match is None:
            continue
        cases.append(
            {
                "kind": kind,
                "fields": rule["fields"],
                "request": dataclasses.asdict(request),
                "anchor": spec.match(rule["fields"], request).value,
            }
        )
    return {
        "anchors": [a.value for a in trust.Anchor],
        "not_introducers": sorted(trust.NOT_INTRODUCERS),
        "cases": cases,
    }


# -- the store's rule tables -------------------------------------------------

TRUST_TABLES = {
    "trust_rules": "name",
    "auto_connections": "group_id, identity",
    "open_identities": "rule, mac, at",
    "tier_budgets": "key",
    "rule_uses": "rule, at",
}
T_GROUPS = ("gTRUSTAAAAAAAAAAAAAAAA", "gTRUSTBBBBBBBBBBBBBBBB", "gTRUSTCCCCCCCCCCCCCCCC")
T_RULES = ("pinned", "friends", "door-1", "")
T_PEOPLE = ("ac:v0:alice", "ac:v0:bob", "ac:v0:carol", "ac:v0:\xe9ve", "ac:v0:Dave")
T_REQUESTS = ("r1", "r2", "r3", "r4", "r5")
# The store calls, weighted by how often a run makes each.
TRUST_OPS = (
    *("put_rule", "put_rule", "add_auto", "add_auto", "add_auto", "end_auto", "end_auto"),
    *("rule", "rules", "delete_rule", "open_auto", "auto_connections", "open_autos"),
    *("move_auto", "set_ending", "set_ending", "set_instances", "clear_ending"),
    *("auto_ending", "automatic", "purge_autos", "forget_revoked", "live_count"),
    *("live", "live", "add_open", "add_open", "open_seen", "open_seen", "purge_open"),
    *("budget_take", "budget_take", "budget_purge", "add_use", "add_use", "uses_since"),
    *("all_uses_since", "delete_uses", "purge_uses", "uses_since", "uses_since"),
)
# The (rule, identity) pairs an open rule connected so far in the run.
OPENED: list[tuple[str, str, int]] = []
# The (rule, at) of each use added so far in the run.
USED: list[tuple[str, int]] = []
START_AT = 1_735_689_600


def _setup_sql() -> list[list[Any]]:
    """The rows of other tables the live counts read: groups active and
    not, members, join approvals and knock requests in each state."""
    sql: list[list[Any]] = []
    for group, status in zip(T_GROUPS, ("active", "active", "left"), strict=True):
        sql.append(
            [
                "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
                "last_own_commit_at) VALUES (?, 'g', 'p', 'a', ?, 0, 0)",
                [group, status],
            ]
        )
    for group, identity in ((T_GROUPS[0], T_PEOPLE[0]), (T_GROUPS[1], T_PEOPLE[1])):
        sql.append(["INSERT INTO members (group_id, identity) VALUES (?, ?)", [group, identity]])
    for request, status in (("r2", "pending"), ("r3", "approving"), ("r4", "approved")):
        sql.append(
            [
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, "
                "display_name, mailbox_id, received_at, status) "
                "VALUES (?, 'inv', ?, '{}', ?, 'n', 'mb', 0, ?)",
                [request, T_GROUPS[0], T_PEOPLE[2], status],
            ]
        )
    for i, (status, rule) in enumerate((("auto", "friends"), ("approving", "door-1"))):
        sql.append(
            [
                "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, "
                "identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status, rule) "
                "VALUES (?, ?, 'door', 'dir', 'n', ?, 'mb', 'kp', 0, 0, 0, ?, ?)",
                [f"k{i}", f"knock{i}", T_PEOPLE[3], status, rule],
            ]
        )
    sql.append(
        [
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, "
            "identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status, rule) "
            "VALUES ('r5', 'knock5', 'door', 'dir', 'n', ?, 'mb', 'kp', 0, 0, 0, 'auto', ?)",
            [T_PEOPLE[0], "pinned"],
        ]
    )
    return sql


def _trust_tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    out = {
        t: [list(row) for row in db.execute(f"SELECT * FROM {t} ORDER BY {order}")]  # noqa: S608
        for t, order in TRUST_TABLES.items()
    }
    out["kv"] = [list(r) for r in db.execute("SELECT key, value FROM kv WHERE key LIKE 'open/%'")]
    return out


def _stored_rule(rng: random.Random) -> dict[str, Any]:
    return {
        "name": rng.choice(T_RULES[:3]),
        "kind": rng.choice(trust.KIND_ORDER),
        "enabled": rng.choice([True, False]),
        "created_at": START_AT + rng.randint(0, 99),
        "changed_at": START_AT + rng.randint(0, 99),
        "caps": {
            "new_per_hour": rng.randint(1, 9),
            "new_per_day": rng.randint(1, 30),
            "open_at_once": rng.randint(1, 50),
            "lifetime_secs": rng.choice([None, 86_400]),
            **(
                {"restricted": {"max_agent_turns": 3, "max_members": 2}}
                if rng.random() < 0.3
                else {}
            ),
        },
        "profile": rng.choice(["standard", "restricted"]),
        "purpose": rng.choice([None, "Reviews", "cr\xe8me \U0001f600"]),
        "fields": rng.choice(
            [
                {"entries": [{"identity": T_PEOPLE[0], "label": "\xe9"}]},
                {"from": list(T_PEOPLE[:2]), "require_verified": True, "accept_agent": False},
                {"domains": ["example.org"], "on_revoke": "leave"},
                {"name": "a", "directory": "dir.example.org"},
            ]
        ),
    }


def _auto_row(rng: random.Random) -> dict[str, Any]:
    row: dict[str, Any] = {
        "group_id": rng.choice(T_GROUPS),
        "identity": rng.choice(T_PEOPLE),
        "rule": rng.choice(T_RULES[:3]),
        "anchor": rng.choice(["pinned", "open", "introduction", "owner_domain"]),
        "via": rng.choice(["knock", "join"]),
        "request_id": rng.choice(T_REQUESTS),
        "rule_hash": hashlib.sha256(rng.randbytes(8)).hexdigest(),
        "approved_at": START_AT + rng.randint(0, 99),
        "expires_at": rng.choice([None, START_AT + 86_400]),
    }
    for key in ("display_name", "note", "directory", "name", "owner_domain", "mailbox_id"):
        if rng.random() < 0.4:
            row[key] = rng.choice(["x", "\xe9", "dir.example.org"])
    if rng.random() < 0.2:
        row.update(introducer=T_PEOPLE[1], intro_id="i1", intro_group=T_GROUPS[1])
    return row


def _trust_op(  # noqa: PLR0911, PLR0912, PLR0915 - one branch per store call
    rng: random.Random, store: Any, now: int
) -> dict[str, Any]:
    group, identity = rng.choice(T_GROUPS), rng.choice(T_PEOPLE)
    rule = rng.choice(T_RULES)
    op = rng.choice(TRUST_OPS)
    at = now + rng.choice([-50, 0, 0, 10])
    if op == "put_rule":
        r = _stored_rule(rng)
        store.put_trust_rule(r)
        # As text: the caps and fields go in in their own order.
        return {"op": op, "args": {"rule_text": json.dumps(r)}}
    if op == "rule":
        return {"op": op, "args": {"name": rule}, "result": store.trust_rule(rule)}
    if op == "rules":
        return {"op": op, "args": {}, "result": store.trust_rules()}
    if op == "delete_rule":
        store.delete_trust_rule(rule)
        return {"op": op, "args": {"name": rule}}
    if op == "add_auto":
        row = _auto_row(rng)
        try:
            store.add_auto_connection(row)
            result: Any = True
        except OpenConnectionError:
            result = False
        return {"op": op, "args": {"row": row}, "result": result}
    if op == "open_auto":
        args = {"group_id": group, "identity": identity}
        return {"op": op, "args": args, "result": store.open_auto_connection(group, identity)}
    if op == "auto_connections":
        return {"op": op, "args": {"group_id": group}, "result": store.auto_connections(group)}
    if op == "open_autos":
        return {"op": op, "args": {}, "result": store.open_auto_connections()}
    if op == "move_auto":
        args = {
            "group_id": group,
            "identity": identity,
            "rule": "pinned",
            "anchor": "pinned",
            "rule_hash": "h" + str(rng.randint(0, 9)),
            "expires_at": rng.choice([None, at + 100]),
        }
        store.move_auto_connection(
            group,
            identity,
            rule=args["rule"],
            anchor=args["anchor"],
            rule_hash=args["rule_hash"],
            expires_at=args["expires_at"],
        )
        return {"op": op, "args": args}
    if op == "end_auto":
        args = {"group_id": group, "identity": identity, "at": at}
        return {"op": op, "args": args, "result": store.end_auto_connection(group, identity, at)}
    if op in ("set_ending", "set_instances"):
        instances = rng.choice([None, [], ["b2", "a1"], ["\xe9", "a1", "a1"]])
        args = {"group_id": group, "identity": identity, "instances": instances}
        if op == "set_ending":
            args["reason"] = rng.choice(["revoked", "disabled", "expired"])
            got = store.set_auto_ending(group, identity, args["reason"], instances)
            return {"op": op, "args": args, "result": got}
        store.set_auto_instances(group, identity, instances)
        return {"op": op, "args": args}
    if op == "clear_ending":
        store.clear_auto_ending(group, identity)
        return {"op": op, "args": {"group_id": group, "identity": identity}}
    if op == "auto_ending":
        result = sorted(store.auto_ending(group))
        return {"op": op, "args": {"group_id": group}, "result": result}
    if op == "automatic":
        since = at - rng.choice([0, 60, 1000])
        return {"op": op, "args": {"since": since}, "result": store.automatic_connections(since)}
    if op == "purge_autos":
        store.purge_auto_connections(at)
        return {"op": op, "args": {"before": at}}
    if op == "forget_revoked":
        store.forget_revoked(group, identity)
        return {"op": op, "args": {"group_id": group, "identity": identity}}
    if op == "live_count":
        return {"op": op, "args": {"rule": rule}, "result": store.live_auto_connections(rule)}
    if op == "live":
        args = {"rule": rule, "identity": identity}
        return {"op": op, "args": args, "result": store.live_auto_connection(rule, identity)}
    if op == "add_open":
        OPENED.append((rule, identity, at))
        store.add_open_identity(rule, identity, at)
        return {"op": op, "args": {"rule": rule, "identity": identity, "at": at}}
    if op == "open_seen":
        since = at - rng.choice([0, 10, 100, 1000])
        if OPENED and rng.random() < 0.6:
            rule, identity, when = rng.choice(OPENED)  # one the open rule connected
            since = rng.choice([since, when, when + 1])
        args = {"rule": rule, "identity": identity, "since": since}
        return {"op": op, "args": args, "result": store.open_identity_seen(rule, identity, since)}
    if op == "purge_open":
        before = at - rng.choice([0, 500, 2000])
        if OPENED and rng.random() < 0.4:
            before = rng.choice(OPENED)[2]  # one row's time exactly
        store.purge_open_identities(before)
        return {"op": op, "args": {"before": before}}
    if op == "budget_take":
        day = rng.choice([20_000, 20_000, 20_001])
        items = [
            [rng.choice(["rule:a", "rule:b", "conn:x"]), rng.randint(1, 5), rng.randint(3, 12)]
            for _ in range(rng.randint(1, 3))
        ]
        got = store.tier_budget_take([tuple(i) for i in items], day)
        return {"op": op, "args": {"items": items, "day": day}, "result": got}
    if op == "budget_purge":
        day = rng.choice([19_999, 20_000, 20_001])
        store.tier_budget_purge(day)
        return {"op": op, "args": {"before_day": day}}
    if op == "add_use":
        USED.append((rule, at))
        store.add_rule_use(rule, at)
        return {"op": op, "args": {"rule": rule, "at": at}}
    if op == "uses_since":
        since = at - rng.choice([0, 30, 3600])
        if USED and rng.random() < 0.85:
            rule, when = rng.choice(USED[-4:])  # a recent one, still kept
            since = rng.choice([when, when - 1])  # a use at the window's edge
        args = {"rule": rule, "since": since}
        return {"op": op, "args": args, "result": store.rule_uses_since(rule, since)}
    if op == "all_uses_since":
        since = at - rng.choice([0, 30, 3600])
        return {"op": op, "args": {"since": since}, "result": store.all_rule_uses_since(since)}
    if op == "delete_uses":
        store.delete_rule_uses(rule)
        return {"op": op, "args": {"rule": rule}}
    before = at - rng.choice([0, 500, 2000])
    store.purge_rule_uses(before)
    return {"op": "purge_uses", "args": {"before": before}}


def _store_story(store: Any, now: int) -> list[dict[str, Any]]:
    """Scripted calls for edges the random ones seldom reach: an ending
    connection cleared, a revoked one kept by the purge while its group is
    known and dropped once it isn't, and an open identity looked up from
    exactly the time it was connected."""
    steps: list[dict[str, Any]] = []

    def call(op: str, args: dict[str, Any], result: Any = None) -> None:
        steps.append({"op": op, "args": args, "result": result, "tables": _trust_tables(store)})

    group, gone = T_GROUPS[0], "gTRUSTGONEAAAAAAAAAAAA"
    for g, who in ((group, "ac:v0:story"), (gone, "ac:v0:story")):
        row = {
            "group_id": g,
            "identity": who,
            "rule": "friends",
            "anchor": "pinned",
            "via": "join",
            "request_id": "s1",
            "rule_hash": "h",
            "approved_at": now,
            "expires_at": None,
        }
        with contextlib.suppress(OpenConnectionError):
            store.add_auto_connection(row)
        call("add_auto", {"row": row}, True)
        args = {"group_id": g, "identity": who, "reason": "revoked", "instances": ["a1", "b2"]}
        call("set_ending", args, store.set_auto_ending(g, who, "revoked", ["a1", "b2"]))
    store.clear_auto_ending(group, "ac:v0:story")
    call("clear_ending", {"group_id": group, "identity": "ac:v0:story"})
    args = {"group_id": group, "identity": "ac:v0:story", "reason": "revoked", "instances": None}
    call("set_ending", args, store.set_auto_ending(group, "ac:v0:story", "revoked", None))
    for g in (group, gone):
        args = {"group_id": g, "identity": "ac:v0:story", "at": now + 1}
        call("end_auto", args, store.end_auto_connection(g, "ac:v0:story", now + 1))
    store.purge_auto_connections(now + 2)
    call("purge_autos", {"before": now + 2})
    store.add_open_identity("door-1", "ac:v0:story", now)
    call("add_open", {"rule": "door-1", "identity": "ac:v0:story", "at": now})
    for since in (now, now + 1):
        args = {"rule": "door-1", "identity": "ac:v0:story", "since": since}
        call("open_seen", args, store.open_identity_seen("door-1", "ac:v0:story", since))
    return steps


def store_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s rule-table calls on a copy of the
    data-directory fixture, for ``testdata/runtime-trust-store.json``."""
    from agentconnect import store as store_module  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 3)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    OPENED.clear()
    USED.clear()
    module = vars(store_module)  # the store's randomness, patched
    real = module["secrets"]
    fresh: list[str] = []

    def token_hex(n: int) -> str:
        fresh.append(rng.randbytes(n).hex())
        return fresh[-1]

    module["secrets"] = types.SimpleNamespace(token_hex=token_hex)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = store_module.Store(path, key)
            setup = _setup_sql()
            for sql, params in setup:
                store._db.execute(sql, params)
            steps: list[dict[str, Any]] = []
            try:
                for i in range(360):
                    fresh.clear()
                    step = _trust_op(rng, store, START_AT + i * 7)
                    step.setdefault("result", None)
                    if fresh:
                        step["fresh_key"] = fresh[0]
                    if i % 5 == 4:
                        step["tables"] = _trust_tables(store)
                    steps.append(step)
                steps += _store_story(store, START_AT + 360 * 7)
                end = {"op": "end", "args": {}, "result": None, "tables": _trust_tables(store)}
                steps.append(end)
            finally:
                store.close()
    finally:
        module["secrets"] = real
    return {"setup": setup, "steps": steps}


def render(data: dict[str, Any]) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list(data.items())
    for i, (key, value) in enumerate(items):
        comma = "," if i < len(items) - 1 else ""
        if isinstance(value, list):
            lines.append(f"{json.dumps(key)}: [")
            lines.extend(
                _compact(case) + ("," if j < len(value) - 1 else "") for j, case in enumerate(value)
            )
            lines.append("]" + comma)
        else:
            lines.append(f"{json.dumps(key)}: {_compact(value)}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _compact(value: Any) -> str:
    # ASCII only: names hold characters an editor or a hook would change.
    return json.dumps(value, separators=(",", ":"))


# --- evaluation (agentconnect.runtime.evaluation) ---------------------------------------------

EVAL_OUT = ROOT / "testdata" / "runtime-trust-evaluation.json"
E_NOW = START_AT + 10 * 86_400
E_SMALL_CAPS = {"new_per_hour": 2, "new_per_day": 3, "open_at_once": 2, "lifetime_secs": None}


def _who(label: str) -> str:
    """A canonical identity, derived from ``label``."""
    return "ac:v0:" + b64(hashlib.sha256(b"eval/" + label.encode()).digest())


E_X, E_Y, E_INTRO = _who("x"), _who("y"), _who("introducer")
E_DIRECTORY, E_LISTING, E_DOMAIN = "directory.example.org", "helper", "example.org"


def _e_fields(kind: str) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "pinned": {"entries": [{"identity": E_X}]},
        "introductions": {"from": [E_INTRO]},
        "owner_domain": {"domains": [E_DOMAIN]},
        "open": {"directory": E_DIRECTORY, "name": E_LISTING},
    }[kind]
    return trust._fields(raw, trust.KINDS[kind])


class EvalScenario:
    """One store, set up call by call, and the rules' decisions on it."""

    def __init__(self, store: Any, fresh: list[str]) -> None:
        self.store, self.fresh = store, fresh
        self.steps: list[dict[str, Any]] = []

    def _record(self, op: str, args: dict[str, Any], result: Any = None) -> None:
        step: dict[str, Any] = {"op": op, "args": args, "result": result}
        if self.fresh:
            step["fresh_key"] = self.fresh[0]
            self.fresh.clear()
        self.steps.append(step)

    def rule(  # noqa: PLR0913
        self,
        name: str,
        kind: str,
        *,
        caps: dict[str, Any] | None = None,
        fields: dict[str, Any] | None = None,
        profile: str = "standard",
        enabled: bool = True,
    ) -> dict[str, Any]:
        spec = trust.KINDS.get(kind)
        row = {
            "name": name,
            "kind": kind,
            "enabled": enabled,
            "created_at": START_AT,
            "changed_at": START_AT,
            "caps": caps
            if caps is not None
            else (dataclasses.asdict(spec.default_caps) if spec else dict(E_SMALL_CAPS)),
            "profile": profile,
            "purpose": None,
            "fields": fields if fields is not None else (_e_fields(kind) if spec else {}),
        }
        self.store.put_trust_rule(row)
        self._record("put_rule", {"rule_text": json.dumps(row)})
        return row

    def remove(self, name: str) -> None:
        """A rule removed as RuleService removes it: its row, and its uses
        renamed away."""
        self.store.delete_trust_rule(name)
        self._record("delete_rule", {"name": name})
        self.store.delete_rule_uses(name)
        self._record("delete_uses", {"rule": name})

    def use(self, rule: str, at: int, times: int = 1) -> None:
        for _ in range(times):
            self.store.add_rule_use(rule, at)
            self._record("add_use", {"rule": rule, "at": at})

    def seen(self, rule: str, identity: str, at: int) -> None:
        self.store.add_open_identity(rule, identity, at)
        self._record("add_open", {"rule": rule, "identity": identity, "at": at})

    def live(self, rule: str, identity: str) -> None:
        """A knock the rule approved, on its way: a live connection."""
        n = len(self.steps)
        sql = (
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, "
            "identity, mailbox_id, kp_ref, ts, lapses_at, received_at, status, rule) "
            "VALUES (?, ?, 'door', 'dir', 'n', ?, 'mb', 'kp', 0, 0, 0, 'auto', ?)"
        )
        params = [f"e{n}", f"eknock{n}", identity, rule]
        self.store._db.execute(sql, params)
        self._record("sql", {"sql": sql, "params": params})

    def connected(self, group: str, identity: str) -> None:
        row = {
            "group_id": group,
            "identity": identity,
            "rule": "elsewhere",
            "anchor": "pinned",
            "via": "join",
            "request_id": "c1",
            "rule_hash": "h",
            "approved_at": START_AT,
            "expires_at": None,
        }
        self.store.add_auto_connection(row)
        self._record("add_auto", {"row": row}, True)

    def quota(self, until: int) -> None:
        self.store.kv_set(evaluation.RELAY_QUOTA_KEY, str(until))
        self._record("kv_set", {"key": evaluation.RELAY_QUOTA_KEY, "value": str(until)})

    def decide(
        self, request: trust.Request, now: int, *, active: bool = True, restricted: bool = False
    ) -> None:
        d = evaluation.decide(self.store, request, active=active, now=now, restricted=restricted)
        approval = None if d.approval is None else dataclasses.asdict(d.approval)
        result = {
            "approval": approval,
            "drop": d.drop,
            "capped": [list(c) for c in d.capped],
            "pending": d.pending,
        }
        args = {
            "request": dataclasses.asdict(request),
            "now": now,
            "active": active,
            "restricted": restricted,
        }
        self._record("decide", args, result)

    def still(
        self,
        request: trust.Request,
        rule: str,
        digest: str,
        *,
        active: bool = True,
        restricted: bool = False,
    ) -> None:
        got = evaluation.still_approves(
            self.store, request, rule, digest, active=active, restricted=restricted
        )
        args = {
            "request": dataclasses.asdict(request),
            "rule": rule,
            "digest": digest,
            "active": active,
            "restricted": restricted,
        }
        self._record("still", args, got)


def _knock(identity: str = E_X, **kw: Any) -> trust.Request:
    return trust.Request(via="knock", identity=identity, **kw)


def _open_knock(identity: str = E_X) -> trust.Request:
    return _knock(identity, directory=E_DIRECTORY, name=E_LISTING)


def _intro(identity: str = E_X, *, verified: bool = True) -> trust.Introduced:
    return trust.Introduced(
        intro_id="i1", introducer=E_INTRO, origin="human", verified=verified, eligible=True
    )


def _e_order(s: EvalScenario) -> None:
    """Kind order, then name: a pinned rule before an introductions one
    named earlier; of two pinned, the earlier name; a disabled rule passed
    over; a rule of an unknown kind ignored."""
    s.rule("a-intro", "introductions")
    s.rule("z-pin", "pinned")
    s.rule("m-pin", "pinned", enabled=False)
    s.rule("0-nope", "nope")
    req = _knock(introductions=(_intro(),))
    s.decide(req, E_NOW)
    s.decide(req, E_NOW, active=False)
    s.rule("b-pin", "pinned")
    s.decide(req, E_NOW)


def _e_restricted(s: EvalScenario) -> None:
    """A rule with the restricted profile counts only with a restricted tier
    and only for a knock."""
    s.rule("r-pin", "pinned", profile="restricted")
    s.decide(_knock(), E_NOW)
    s.decide(_knock(), E_NOW, restricted=True)
    s.decide(trust.Request(via="join", identity=E_X, pinned_only=True), E_NOW, restricted=True)


def _e_walk(s: EvalScenario) -> None:
    """An unproven anchor stops the walk, though a later rule holds, keeping
    what was capped before it; a pending one stops it too; a rule that
    doesn't cover goes on to the next."""
    s.rule("a-pin", "pinned", caps=dict(E_SMALL_CAPS))
    s.use("a-pin", E_NOW - 10, 2)
    s.rule("c-domain", "owner_domain")
    s.rule("d-open", "open")
    for check in ("failed", None, "vouches"):
        req = _knock(
            directory=E_DIRECTORY, name=E_LISTING, owner_domain=E_DOMAIN, owner_check=check
        )
        s.decide(req, E_NOW)
    s.decide(_knock(E_Y, directory=E_DIRECTORY, name=E_LISTING), E_NOW)


def _e_connected(s: EvalScenario) -> None:
    """A connection a rule made in this group, under any rule, passes every
    rule over; one this rule has with the identity passes it alone over."""
    s.rule("a-pin", "pinned")
    s.rule("b-intro", "introductions")
    group = T_GROUPS[0]
    s.connected(group, E_X)
    req = trust.Request(
        via="join",
        identity=E_X,
        group_id=group,
        pinned_only=True,
        or_introduced=True,
        introductions=(_intro(),),
    )
    s.decide(req, E_NOW)
    s.decide(_knock(introductions=(_intro(),)), E_NOW)
    s.live("a-pin", E_X)
    s.decide(_knock(introductions=(_intro(),)), E_NOW)


def _e_relay_quota(s: EvalScenario) -> None:
    """The relay's quota holds every rule until its time, not at it; the
    first cap reported before the others."""
    s.rule("a-pin", "pinned", caps=dict(E_SMALL_CAPS))
    s.quota(E_NOW + 100)
    s.use("a-pin", E_NOW - 10, 2)
    s.decide(_knock(), E_NOW + 99)
    s.decide(_knock(), E_NOW + 100)


def _e_daily_ceiling(s: EvalScenario) -> None:
    """Every rule's uses in the day count, a removed rule's included: one
    under the ceiling approves, at it nothing does, and the ceiling's
    report comes before a rule's own caps."""
    s.rule("gone", "pinned")
    s.use("gone", E_NOW - 100, 40)
    s.remove("gone")
    s.rule("a-pin", "pinned")
    s.use("other", E_NOW - 100, trust.DAILY_CONNECTIONS_CEILING - 41)
    s.decide(_knock(), E_NOW)
    s.use("other", E_NOW - 100)
    s.decide(_knock(), E_NOW)
    s.decide(_knock(), E_NOW + 86_400 - 100 + 1)


def _e_windows(s: EvalScenario) -> None:
    """The hour's and the day's caps over rolling windows, a use counting
    while it is newer than a window ago: one a second newer counts, one
    exactly a window old doesn't."""
    s.rule("a-pin", "pinned", caps=dict(E_SMALL_CAPS))
    t0 = E_NOW - 86_400
    s.use("a-pin", t0 + 1)
    s.use("a-pin", t0 + 3590)
    s.decide(_knock(), t0 + 3600)
    s.decide(_knock(), t0 + 3601)
    s.use("a-pin", t0 + 7200)
    s.decide(_knock(), t0 + 86_400)
    s.decide(_knock(), t0 + 86_401)


def _e_open_at_once(s: EvalScenario) -> None:
    """The live connections: one under the cap approves, at it the rule is
    capped and the next tried."""
    s.rule("a-pin", "pinned", caps=dict(E_SMALL_CAPS))
    s.rule("b-intro", "introductions")
    s.live("a-pin", E_Y)
    req = _knock(introductions=(_intro(),))
    s.decide(req, E_NOW)
    s.live("a-pin", _who("z"))
    s.decide(req, E_NOW)


def _e_per_identity(s: EvalScenario) -> None:
    """An open rule connects one identity once a day: seen exactly a day ago
    counts, a second earlier doesn't. A rule of another kind ignores it. An
    open rule capped alone drops a knock; a trusted rule's match, capped
    too, keeps it for the human."""
    s.rule("d-open", "open")
    s.seen("d-open", E_X, E_NOW - 86_400)
    s.decide(_open_knock(), E_NOW)
    s.decide(_open_knock(), E_NOW + 1)
    s.rule("a-pin", "pinned", caps=dict(E_SMALL_CAPS))
    s.seen("a-pin", E_X, E_NOW - 10)
    s.decide(_open_knock(), E_NOW)
    s.use("a-pin", E_NOW - 10, 2)
    s.decide(_open_knock(), E_NOW)


def _e_remade(s: EvalScenario) -> None:
    """A rule removed and made again under its name: what its caps and its
    open-door memory read then, and whether an approval of the old one
    still stands."""
    s.rule("a-pin", "pinned", caps=dict(E_SMALL_CAPS))
    s.use("a-pin", E_NOW - 10, 2)
    s.decide(_knock(), E_NOW)
    s.remove("a-pin")
    s.rule("a-pin", "pinned", caps=dict(E_SMALL_CAPS))
    s.decide(_knock(), E_NOW)
    s.rule("d-open", "open")
    s.seen("d-open", E_Y, E_NOW - 10)
    s.remove("d-open")
    s.rule("d-open", "open")
    s.decide(_open_knock(E_Y), E_NOW)


def _e_clock_back(s: EvalScenario) -> None:
    """The clock earlier than the uses: they still count (a window reaches
    back from now, so later uses are inside it), the relay's quota holds,
    and an identity seen later counts as seen."""
    s.rule("a-pin", "pinned", caps=dict(E_SMALL_CAPS))
    s.use("a-pin", E_NOW, 2)
    s.decide(_knock(), E_NOW - 1000)
    s.decide(_knock(), E_NOW - 100_000)
    s.rule("d-open", "open")
    s.seen("d-open", E_Y, E_NOW)
    s.decide(_open_knock(E_Y), E_NOW - 1000)
    s.quota(E_NOW)
    s.decide(_knock(), E_NOW - 5000)


def _e_still(s: EvalScenario) -> None:
    """still_approves: only while rules count, for the rule that decided,
    unchanged and enabled, in its profile's conditions, its anchor still
    holding. A stale owner-domain check no longer holds: false."""
    pin = s.rule("a-pin", "pinned")
    digest = str(trust.rule_hash(pin))
    s.still(_knock(), "a-pin", digest)
    s.still(_knock(), "a-pin", digest, active=False)
    s.still(_knock(), "nope", digest)
    s.still(_knock(), "a-pin", "0" * 64)
    s.still(_knock(E_Y), "a-pin", digest)
    s.rule("a-pin", "pinned", caps=dict(E_SMALL_CAPS))
    s.still(_knock(), "a-pin", digest)
    s.remove("a-pin")
    s.rule("a-pin", "pinned")
    s.still(_knock(), "a-pin", digest)
    s.rule("a-pin", "pinned", enabled=False)
    s.still(_knock(), "a-pin", str(trust.rule_hash(pin | {"enabled": False})))
    r = s.rule("r-pin", "pinned", profile="restricted")
    rd = str(trust.rule_hash(r))
    s.still(_knock(), "r-pin", rd)
    s.still(_knock(), "r-pin", rd, restricted=True)
    s.still(trust.Request(via="join", identity=E_X, pinned_only=True), "r-pin", rd, restricted=True)
    dom = s.rule("c-domain", "owner_domain")
    dd = str(trust.rule_hash(dom))
    for check in ("vouches", "stale", "failed", None):
        s.still(_knock(owner_domain=E_DOMAIN, owner_check=check), "c-domain", dd)
    odd = s.rule("n-odd", "nope")
    s.still(_knock(), "n-odd", str(trust.rule_hash(odd)))


E_STORIES = (
    _e_order,
    _e_restricted,
    _e_walk,
    _e_connected,
    _e_relay_quota,
    _e_daily_ceiling,
    _e_windows,
    _e_open_at_once,
    _e_per_identity,
    _e_remade,
    _e_clock_back,
    _e_still,
)


def _e_random(s: EvalScenario, rng: random.Random) -> None:
    """Rules of every kind with small caps, uses, live connections and
    sightings at random times, then requests of every kind at random times."""
    people = [E_X, E_Y, _who("z")]
    names = []
    for i in range(rng.randint(1, 5)):
        kind = rng.choice([*trust.KIND_ORDER, "nope"])
        name = f"{rng.choice('abcde')}{i}"
        caps = dict(E_SMALL_CAPS) if rng.random() < 0.6 else None
        if kind in trust.KINDS and caps is None:
            caps = dataclasses.asdict(trust.KINDS[kind].default_caps)
        s.rule(
            name,
            kind,
            caps=caps,
            profile=rng.choice(["standard", "standard", "restricted"]),
            enabled=rng.random() < 0.85,
        )
        names.append(name)
    for _ in range(rng.randint(0, 8)):
        s.use(rng.choice(names), E_NOW - rng.randint(0, 2 * 86_400))
    for _ in range(rng.randint(0, 2)):
        s.live(rng.choice(names), rng.choice(people))
    for _ in range(rng.randint(0, 2)):
        s.seen(rng.choice(names), rng.choice(people), E_NOW - rng.randint(0, 2 * 86_400))
    if rng.random() < 0.2:
        s.quota(E_NOW + rng.randint(-100, 100))
    for _ in range(rng.randint(2, 6)):
        req = trust.Request(
            via=rng.choice(["knock", "knock", "join"]),
            identity=rng.choice(people),
            directory=rng.choice([None, E_DIRECTORY]),
            name=rng.choice([None, E_LISTING]),
            pinned_only=rng.random() < 0.5,
            owner_domain=rng.choice([None, E_DOMAIN]),
            owner_check=rng.choice([None, "vouches", "failed"]),
            or_introduced=rng.random() < 0.5,
            introductions=(_intro(verified=rng.random() < 0.7),) if rng.random() < 0.5 else (),
        )
        s.decide(req, E_NOW + rng.randint(-3600, 3600), restricted=rng.random() < 0.4)


def _e_open_capped(s: EvalScenario) -> None:
    """An open rule at its hourly cap, alone in matching a knock, drops it
    (a flood of strangers can't fill the human's queue); a join it matched
    isn't dropped, it waits for the human."""
    s.rule("d-open", "open", caps=dict(E_SMALL_CAPS))
    s.use("d-open", E_NOW - 10, 2)
    s.decide(_open_knock(), E_NOW)
    s.decide(trust.Request(via="join", identity=E_X, invite_id="i1"), E_NOW)


def _e_connected_at_a_capped_door(s: EvalScenario) -> None:
    """A pinned rule passed over for its live connection to the identity,
    and the open door at its cap: the knock waits for the human (a trusted
    anchor held), not dropped."""
    s.rule("a-pin", "pinned")
    s.rule("d-open", "open", caps=dict(E_SMALL_CAPS))
    s.use("d-open", E_NOW - 10, 2)
    s.live("a-pin", E_X)
    s.decide(_open_knock(), E_NOW)


#: Stories run after the random ones, so those keep the draws they had.
E_LATE = (_e_open_capped, _e_connected_at_a_capped_door)


def evaluation_vectors() -> dict[str, Any]:
    """The real ``decide`` and ``still_approves`` on copies of the
    data-directory fixture, for ``testdata/runtime-trust-evaluation.json``:
    a scripted scenario for each boundary, then seeded random ones."""
    from agentconnect import store as store_module  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 4)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    module = vars(store_module)  # the store's randomness, patched
    real = module["secrets"]
    fresh: list[str] = []

    def token_hex(n: int) -> str:
        fresh.append(rng.randbytes(n).hex())
        return fresh[-1]

    module["secrets"] = types.SimpleNamespace(token_hex=token_hex)
    scenarios = []
    try:
        for n in range(len(E_STORIES) + 30 + len(E_LATE)):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "daemon.sqlite3"
                shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
                store = store_module.Store(path, key)
                try:
                    setup = _setup_sql()[:3]  # the groups only
                    for sql, params in setup:
                        store._db.execute(sql, params)
                    s = EvalScenario(store, fresh)
                    if n < len(E_STORIES):
                        E_STORIES[n](s)
                        name = E_STORIES[n].__name__.removeprefix("_e_")
                    elif n >= len(E_STORIES) + 30:
                        late = E_LATE[n - len(E_STORIES) - 30]
                        late(s)
                        name = late.__name__.removeprefix("_e_")
                    else:
                        _e_random(s, rng)
                        name = f"random-{n - len(E_STORIES)}"
                    scenarios.append({"name": name, "setup": setup, "steps": s.steps})
                finally:
                    store.close()
    finally:
        module["secrets"] = real
    return {"scenarios": scenarios}


# --- the rule service's human routes (agentconnect.runtime.trust.RuleService) ------------------

SERVICE_OUT = ROOT / "testdata" / "runtime-trust-service.json"
S_NOW = START_AT + 20 * 86_400
S_GROUPS = ("gSVCAAAAAAAAAAAAAAAAAA", "gSVCBBBBBBBBBBBBBBBBBB", "gSVCCCCCCCCCCCCCCCCCCC")
#: A fourth group, for the one story that needs one.
S_GROUP_D = "gSVCDDDDDDDDDDDDDDDDDA"
S_DIRECTORY, S_LISTING = "directory.example.org", "helper"


def _s_who(label: str) -> str:
    return "ac:v0:" + b64(hashlib.sha256(b"service/" + label.encode()).digest())


S_X, S_Y, S_Z, S_W = _s_who("x"), _s_who("y"), _s_who("z"), _s_who("w")
S_INTRO = _s_who("introducer")
S_TABLES = {
    "trust_rules": "name",
    "auto_connections": "group_id, identity",
    "rule_uses": "rule, at",
    "knock_requests": "request_id",
    "groups": "group_id",
}


def _s_tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    cols = {
        "knock_requests": "request_id, status, rule, rule_hash",
        "groups": "group_id, status, tier",
    }
    return {
        t: [
            [_cell(v) for v in r]
            for r in db.execute(f"SELECT {cols.get(t, '*')} FROM {t} ORDER BY {order}")  # noqa: S608
        ]
        for t, order in S_TABLES.items()
    }


class ServiceEngine:
    """The engine as RuleService's human routes see it: the real store, and
    each effect outside them written to ``calls``. RS2's connection paths
    (``_end_now``, ``withdraw_join``, ``ends_at``), the knock service and the
    listing's withdrawal are stand-ins here, as they are host calls in Rust."""

    def __init__(self, store: Any, calls: list[list[Any]], world: dict[str, Any]) -> None:
        self.store, self.calls, self.world = store, calls, world
        self.knocks = types.SimpleNamespace(
            add_failed=lambda rid, code: calls.append(["knock_failed", rid, code]),
            wake=lambda: calls.append(["wake"]),
        )
        self.safety = types.SimpleNamespace(
            audit=lambda *_a, **kw: calls.append(["audit", kw["decision"], kw["reason"]])
        )
        self.listings = types.SimpleNamespace(
            withdrawable=lambda: world.get("listing"),
            withdraw=self._withdraw_listing,
            # The stored request is a row the daemon's and the node's own tests check.
            request_withdrawal=lambda _row: None,
            withdrawal_asked=lambda: None,
            wake=lambda: None,
        )

    def now(self) -> int:
        return int(self.world["now"])

    async def emit(self, group_id: str | None, kind: str, **data: Any) -> None:
        self.calls.append(["emit", group_id, kind, json.dumps(data)])

    async def _apply(self, _path: str, body: Any) -> str:
        with self.store.tx():
            return str(await body())

    def _defer(self, action: Any) -> None:
        action()

    async def _withdraw_listing(self, *, human: bool) -> dict[str, Any]:
        self.calls.append(["withdraw_listing", human])
        return {"status": "withdrawn"}


class ServiceScenario:
    """One store, set up by raw SQL, and the human's rule routes on it."""

    def __init__(self, store: Any) -> None:
        self.store = store
        self.calls: list[list[Any]] = []
        self.world: dict[str, Any] = {
            "now": S_NOW,
            "active": True,
            "serves_restricted": True,
            "listing": None,
        }
        self.engine = ServiceEngine(store, self.calls, self.world)
        svc = trust.RuleService(cast("Engine", self.engine))
        calls = self.calls
        self.gate_ns = types.SimpleNamespace(
            enabled=True, config_locked=True, serves_restricted=True
        )
        # The gate and RS2's connection paths, stood in (vars: the instance's
        # own attributes, over the class's).
        vars(svc).update(
            gate=self.gate_ns,
            _end_now=lambda c, reason, **_kw: calls.append(
                ["end_now", c["group_id"], c["identity"], reason]
            ),
            withdraw_join=lambda g, i, r: calls.append(["withdraw_join", g, i, r]),
            ends_at=lambda c: c["expires_at"],
        )
        self.svc = svc
        self.steps: list[dict[str, Any]] = []
        self.shown: dict[str, Any] | None = None
        self.tables = _s_tables(store)

    def gate(self, *, active: bool = True, serves_restricted: bool = True) -> None:
        self.world["active"], self.world["serves_restricted"] = active, serves_restricted
        self.gate_ns.enabled = self.gate_ns.config_locked = active
        self.gate_ns.serves_restricted = serves_restricted

    def _record(self, op: str, args: dict[str, Any], result: Any) -> None:
        step: dict[str, Any] = {"op": op, "args": args, "result": result, "calls": self.calls[:]}
        self.calls.clear()
        if self.world != self.shown:
            step["world"] = self.shown = dict(self.world)
        after = _s_tables(self.store)
        if after != self.tables:
            step["tables"] = self.tables = after
        self.steps.append(step)

    def sql(self, sql: str, params: list[Any]) -> None:
        self.store._db.execute(sql, params)
        self._record("sql", {"sql": sql, "params": params}, None)

    def call(self, op: str, args: dict[str, Any], run: Any) -> Any:
        try:
            result: Any = {"ok": run()}
        except ApiError as err:
            result = {"error": _error(err)}
        self._record(op, args, json.loads(json.dumps(result)))
        return result

    def preview(self, body: dict[str, Any]) -> str | None:
        got = self.call("preview", {"body": body}, lambda: self.svc.preview(body))
        return str(got["ok"]["hash"]) if "ok" in got else None

    def commit(self, body: dict[str, Any]) -> Any:
        return self.call("commit", {"body": body}, lambda: asyncio.run(self.svc.commit(body)))

    def create(self, name: str, kind: str, **extra: Any) -> Any:
        body = {"action": "create", "name": name, "kind": kind, **extra}
        digest = self.preview(body)
        return self.commit({**body, "hash": digest})

    def disable(self, name: str, **kw: bool) -> Any:
        args = {"name": name, **kw}
        return self.call("disable", args, lambda: asyncio.run(self.svc.disable(name, **kw)))

    def remove(self, name: str) -> Any:
        return self.call("remove", {"name": name}, lambda: asyncio.run(self.svc.remove(name)))


def _cell(v: Any) -> Any:
    return v.hex() if isinstance(v, bytes) else v


def _s_group(s: ServiceScenario, group: str, *, status: str = "active", tier: int = 0) -> None:
    s.sql(
        "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
        "last_own_commit_at, tier) VALUES (?, 'g', 'p', 'a', ?, 0, 0, ?)",
        [group, status, tier],
    )


def _s_member(s: ServiceScenario, group: str, identity: str) -> None:
    s.sql("INSERT INTO members (group_id, identity) VALUES (?, ?)", [group, identity])


def _s_auto(  # noqa: PLR0913
    s: ServiceScenario,
    group: str,
    identity: str,
    rule: str,
    anchor: str,
    *,
    via: str = "knock",
    request_id: str = "r1",
    ending: str | None = None,
    expires_at: int | None = None,
) -> None:
    s.sql(
        "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, "
        "rule_hash, approved_at, expires_at, ending) VALUES (?, ?, ?, ?, ?, ?, 'h', ?, ?, ?)",
        [group, identity, rule, anchor, via, request_id, S_NOW - 100, expires_at, ending],
    )


def _s_knock(s: ServiceScenario, request_id: str, rule: str, status: str, identity: str) -> None:
    s.sql(
        "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, identity, "
        "mailbox_id, kp_ref, ts, lapses_at, received_at, status, rule, rule_hash) "
        "VALUES (?, ?, 'door', 'dir', 'n', ?, 'mb', 'kp', 0, 0, 0, ?, ?, 'h')",
        [request_id, "k" + request_id, identity, status, rule],
    )


def _s_built(s: ServiceScenario, request_id: str) -> None:
    payload = {"intent": {"type": "knock_add", "request_id": request_id}, "env": {"t": "commit"}}
    s.sql(
        "INSERT INTO outbox (kind, group_id, payload, state, created_at) "
        "VALUES ('commit', ?, ?, 'queued', 0)",
        [S_GROUPS[0], json.dumps(payload)],
    )


def _s_approval(s: ServiceScenario, request_id: str, identity: str, status: str) -> None:
    s.sql(
        "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, "
        "display_name, mailbox_id, received_at, status) "
        "VALUES (?, 'inv', ?, '{}', ?, 'n', 'mb', 0, ?)",
        [request_id, S_GROUPS[0], identity, status],
    )


def _s_listing(s: ServiceScenario, content: str) -> None:
    s.sql(
        "INSERT INTO listings (directory, name, state, content, token, token_expires_at, "
        "created_at, updated_at) VALUES (?, ?, 'published', ?, 't', 0, 0, 0)",
        [S_DIRECTORY, S_LISTING, content],
    )


def _pins(*who: str) -> dict[str, Any]:
    return {"entries": [{"identity": w} for w in who]}


def _svc_create_and_checks(s: ServiceScenario) -> None:
    """Making rules: a pin, then each refusal of a create (a bad name, an
    unknown field, an action that isn't one, a second rule of the name, the
    singleton's name, caps.restricted on a standard rule, accept_agent
    without the restricted profile, the day's total past the ceiling)."""
    s.create("pinned", "pinned", fields=_pins(S_X))
    s.create("pinned", "pinned", fields=_pins(S_Y))
    s.create("friends", "pinned", fields=_pins(S_Y))
    s.preview({"action": "create", "name": "Bad Name", "kind": "pinned"})
    s.preview({"action": "create", "name": "a", "kind": "pinned", "colour": "red"})
    s.preview({"action": "rename", "name": "a"})
    caps = {"new_per_hour": 5, "new_per_day": 20, "open_at_once": 20, "lifetime_secs": None}
    s.preview(
        {
            "action": "create",
            "name": "intros",
            "kind": "introductions",
            "fields": {"from": [S_INTRO]},
            "caps": {**caps, "restricted": {}},
        }
    )
    s.preview(
        {
            "action": "create",
            "name": "intros",
            "kind": "introductions",
            "fields": {"from": [S_INTRO], "accept_agent": True},
            "profile": "standard",
        }
    )
    s.create(
        "big",
        "introductions",
        fields={"from": [S_INTRO]},
        caps={**caps, "new_per_hour": 70, "new_per_day": 70},
    )
    # The others take 20: 61 more is one past the ceiling, refused; 60 is
    # the ceiling exactly, and allowed.
    s.create(
        "over",
        "introductions",
        fields={"from": [S_INTRO]},
        caps={**caps, "new_per_hour": 61, "new_per_day": 61},
    )
    s.create(
        "fits",
        "introductions",
        fields={"from": [S_INTRO]},
        caps={**caps, "new_per_hour": 60, "new_per_day": 60},
    )
    # A disabled rule's caps don't count: with "fits" off, 60 more fits
    # again; enabling "fits" then would take the total past the ceiling.
    s.disable("fits")
    s.create(
        "again",
        "introductions",
        fields={"from": [S_INTRO]},
        caps={**caps, "new_per_hour": 60, "new_per_day": 60},
    )
    enable = {"action": "enable", "name": "fits"}
    s.commit({**enable, "hash": s.preview(enable)})
    s.call("list", {}, s.svc.list)
    s.call("get", {"name": "pinned"}, lambda: s.svc.get("pinned"))
    s.call("get", {"name": "nope"}, lambda: s.svc.get("nope"))


def _svc_hash_binding(s: ServiceScenario) -> None:
    """A commit carries the plan the human previewed: a body changed after
    its preview, a hash from before the rule changed, and no hash at all
    are refused, writing nothing."""
    s.create("pinned", "pinned", fields=_pins(S_X))
    body = {"action": "change", "name": "pinned", "fields": _pins(S_X, S_Y)}
    digest = s.preview(body)
    s.commit({**body, "fields": _pins(S_X, S_Z), "hash": digest})
    s.commit({"action": "change", "name": "pinned", "fields": _pins(S_X)})
    s.commit({**body, "hash": "0" * 64})
    lower = {"new_per_hour": 1, "new_per_day": 2, "open_at_once": 3, "lifetime_secs": 600}
    s.preview({"action": "change", "name": "pinned", "caps": lower, "profile": "restricted"})
    other = {"action": "change", "name": "pinned", "purpose": "colleagues"}
    other_hash = s.preview(other)
    s.commit({**body, "hash": digest})
    s.commit({**other, "hash": other_hash})


def _svc_gate(s: ServiceScenario) -> None:
    """Outside the mode, a widening change (a create, an enable, a pin) is
    refused, and a narrowing one works; a restricted rule needs a
    restricted endpoint."""
    s.create("pinned", "pinned", fields=_pins(S_X, S_Y))
    s.gate(active=False)
    s.create("intros", "introductions", fields={"from": [S_X]})
    narrow = {"action": "change", "name": "pinned", "fields": _pins(S_X)}
    s.commit({**narrow, "hash": s.preview(narrow)})
    s.disable("pinned")
    enable = {"action": "enable", "name": "pinned"}
    s.preview(enable)
    s.gate(active=True, serves_restricted=False)
    s.preview({**enable, "extra": 1})
    s.preview({**enable, "purpose": "colleagues"})
    s.commit({**enable, "hash": s.preview(enable)})
    s.create("door", "open", fields={"directory": S_DIRECTORY, "name": S_LISTING})
    s.preview({"action": "change", "name": "pinned", "kind": "open"})


def _svc_one_hop_and_open(s: ServiceScenario) -> None:
    """An introducer connected only by an introduction or an open door can't
    be listed; a second open rule for a listing, and one for a listing that
    says a human approves every connection, are refused."""
    _s_group(s, S_GROUPS[0])
    _s_member(s, S_GROUPS[0], S_INTRO)
    _s_auto(s, S_GROUPS[0], S_INTRO, "door", "open")
    s.create("friends", "introductions", fields={"from": [S_INTRO]})
    _s_group(s, S_GROUPS[1])
    _s_member(s, S_GROUPS[1], S_INTRO)
    s.create("friends", "introductions", fields={"from": [S_INTRO]})
    s.create("door", "open", fields={"directory": S_DIRECTORY, "name": S_LISTING})
    s.create("door-2", "open", fields={"directory": S_DIRECTORY, "name": S_LISTING})
    s.remove("door")
    _s_listing(s, "A human approves every connection to this agent.")
    s.create("door-3", "open", fields={"directory": S_DIRECTORY, "name": S_LISTING})


def _svc_moves(s: ServiceScenario) -> None:
    """Pinning an identity moves another rule's live, settled connections
    to the pinned rule (and out of a restricted tier unless the pin is
    restricted too); one still being made, or ending, stays. A connection
    that appears after the preview makes the commit's hash stale."""
    _s_group(s, S_GROUPS[0])
    _s_group(s, S_GROUPS[1], tier=1)
    _s_auto(
        s,
        S_GROUPS[0],
        S_X,
        "friends",
        "introduced",
        via="join",
        request_id="j1",
        expires_at=S_NOW + 500,
    )
    _s_approval(s, "j1", S_X, "approved")
    _s_auto(s, S_GROUPS[1], S_X, "door", "open", request_id="k1")
    _s_auto(s, S_GROUPS[0], S_Y, "friends", "introduced", via="join", request_id="j2")
    _s_approval(s, "j2", S_Y, "approving")
    _s_auto(s, S_GROUPS[1], S_Y, "door", "open", request_id="k2", ending="revoked")
    # Another identity's: the pin doesn't cover it.
    _s_auto(s, S_GROUPS[0], S_W, "friends", "introduced", request_id="k8")
    _s_knock(s, "k3", "door", "auto", S_Z)
    _s_auto(s, S_GROUPS[1], S_Z, "door", "open", request_id="k3")
    body = {"action": "create", "name": "pinned", "kind": "pinned", "fields": _pins(S_X, S_Y, S_Z)}
    digest = s.preview(body)
    _s_group(s, S_GROUPS[2])
    _s_auto(s, S_GROUPS[2], S_X, "friends", "introduced", request_id="k9")
    s.commit({**body, "hash": digest})
    s.commit({**body, "hash": s.preview(body)})


def _svc_disable_and_remove(s: ServiceScenario) -> None:
    """Disabling with the kill switch ends the rule's live connections;
    withdrawing ends its approvals in flight (a knock not built fails, a
    built one is marked withdrawn, a join is withdrawn); removing does the
    same with rule_removed; an open rule's listing can be withdrawn."""
    s.create("friends", "introductions", fields={"from": [S_INTRO]})
    _s_group(s, S_GROUPS[0])
    _s_auto(s, S_GROUPS[0], S_X, "friends", "pinned", request_id="k1")
    _s_knock(s, "k1", "friends", "approved", S_X)
    _s_knock(s, "k2", "friends", "auto", S_Y)
    _s_knock(s, "k3", "friends", "approving", S_Z)
    _s_built(s, "k3")
    _s_auto(s, S_GROUPS[0], S_Z, "friends", "pinned", via="join", request_id="j1")
    _s_approval(s, "j1", S_Z, "approving")
    # Another rule's connection, and a join already carried out: neither ends.
    _s_auto(s, S_GROUPS[0], S_W, "other", "pinned", request_id="k6")
    _s_auto(s, S_GROUPS[0], S_INTRO, "friends", "pinned", via="join", request_id="j2")
    _s_approval(s, "j2", S_INTRO, "approved")
    s.disable("friends", end_connections=True)
    s.disable("friends", withdraw=True)
    s.disable("nope")
    s.disable("friends", withdraw_listing=True)
    s.create("door", "open", fields={"directory": S_DIRECTORY, "name": S_LISTING})
    s.world["listing"] = {"directory": S_DIRECTORY, "name": S_LISTING}
    s.disable("door", withdraw_listing=True)
    s.world["listing"] = {"directory": S_DIRECTORY, "name": "other"}
    s.disable("door", withdraw_listing=True)
    s.create("mates", "introductions", fields={"from": [S_INTRO]})
    _s_knock(s, "k4", "mates", "auto", S_Z)
    _s_knock(s, "k5", "mates", "approving", S_Z)
    _s_built(s, "k5")
    s.sql("INSERT INTO rule_uses (rule, at) VALUES ('mates', ?)", [S_NOW - 5])
    s.remove("mates")
    s.remove("mates")


def _svc_restricted_pin(s: ServiceScenario) -> None:
    """A pin with the restricted profile moves a restricted tier's
    connection but keeps its group in the tier; a knock still being
    approved isn't settled, so its connection doesn't move."""
    _s_group(s, S_GROUPS[0], tier=1)
    _s_auto(s, S_GROUPS[0], S_X, "door", "open", request_id="k1", expires_at=S_NOW + 900)
    _s_knock(s, "k2", "door", "approving", S_Y)
    _s_auto(s, S_GROUPS[0], S_Y, "door", "open", request_id="k2")
    s.create("pinned", "pinned", fields=_pins(S_X, S_Y), profile="restricted")


def _svc_one_hop_elsewhere(s: ServiceScenario) -> None:
    """An introducer connected here only by a rule's connection can't be
    listed, and a group it left, or one it isn't in, says nothing about it;
    the human's own connection to it, in a fourth group, lets it be listed."""
    _s_group(s, S_GROUPS[0])
    _s_member(s, S_GROUPS[0], S_INTRO)
    _s_auto(s, S_GROUPS[0], S_INTRO, "door", "open")
    _s_group(s, S_GROUPS[1], status="left")
    _s_member(s, S_GROUPS[1], S_INTRO)
    _s_group(s, S_GROUPS[2])
    _s_member(s, S_GROUPS[2], S_X)
    s.create("friends", "introductions", fields={"from": [S_INTRO]})
    _s_group(s, S_GROUP_D)
    _s_member(s, S_GROUP_D, S_INTRO)
    s.create("friends", "introductions", fields={"from": [S_INTRO]})


def _svc_accept_agent(s: ServiceScenario) -> None:
    """accept_agent takes the restricted profile: its default on a create;
    a change that takes the profile away, or that makes a standard rule
    accept agents, is refused; the same change with the restricted profile
    goes through."""
    s.create("intros", "introductions", fields={"from": [S_INTRO], "accept_agent": True})
    away = {"action": "change", "name": "intros", "profile": "standard"}
    s.commit({**away, "hash": s.preview(away)})
    s.create("plain", "introductions", fields={"from": [S_X]})
    agents = {"from": [S_X], "accept_agent": True}
    change = {"action": "change", "name": "plain", "fields": agents}
    s.commit({**change, "hash": s.preview(change)})
    restricted = {**change, "profile": "restricted"}
    s.commit({**restricted, "hash": s.preview(restricted)})


def _svc_widening_outside_the_mode(s: ServiceScenario) -> None:
    """Outside the mode a change that raises a cap, or that adds a pin, is
    refused at preview and at commit."""
    caps = {"new_per_hour": 2, "new_per_day": 4, "open_at_once": 4, "lifetime_secs": None}
    s.create("pinned", "pinned", fields=_pins(S_X), caps=caps)
    s.gate(active=False)
    higher = {"action": "change", "name": "pinned", "caps": {**caps, "new_per_day": 6}}
    s.commit({**higher, "hash": s.preview(higher)})
    wider = {"action": "change", "name": "pinned", "fields": _pins(S_X, S_Y)}
    s.commit({**wider, "hash": s.preview(wider)})


def _svc_door_then_pin(s: ServiceScenario) -> None:
    """A pin covering X was disabled when X knocked, so an open door's rule
    connected it. Enabling the pin moves that connection (it widens, so
    only in the mode); unpinning Y from the disabled pin narrows: it moves
    nothing, even outside the mode, and X's connection stays as it was."""
    _s_group(s, S_GROUPS[0])
    s.create("pinned", "pinned", fields=_pins(S_X, S_Y))
    s.disable("pinned")
    _s_auto(s, S_GROUPS[0], S_X, "door", "open", request_id="k1", expires_at=S_NOW + 600)
    enable = {"action": "enable", "name": "pinned"}
    s.preview(enable)
    s.gate(active=False)
    s.preview(enable)
    narrow = {"action": "change", "name": "pinned", "fields": _pins(S_X)}
    s.commit({**narrow, "hash": s.preview(narrow)})


S_STORIES = (
    _svc_create_and_checks,
    _svc_hash_binding,
    _svc_gate,
    _svc_one_hop_and_open,
    _svc_moves,
    _svc_disable_and_remove,
    _svc_restricted_pin,
    _svc_one_hop_elsewhere,
    _svc_accept_agent,
    _svc_widening_outside_the_mode,
    _svc_door_then_pin,
)


def service_vectors() -> dict[str, Any]:
    """The real RuleService's human routes on copies of the data-directory
    fixture, for ``testdata/runtime-trust-service.json``: a scripted
    scenario for each route and refusal."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    scenarios = []
    for story in S_STORIES:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                s = ServiceScenario(store)
                tables = s.tables
                story(s)
                name = story.__name__.removeprefix("_svc_")
                scenarios.append({"name": name, "tables": tables, "steps": s.steps})
            finally:
                store.close()
    return {"scenarios": scenarios}


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {
        TIER_OUT: render(tier_vectors()),
        RULES_OUT: render(rules_vectors()),
        ANCHORS_OUT: render(anchors_vectors()),
        STORE_OUT: render(store_vectors()),
        EVAL_OUT: render(evaluation_vectors()),
        SERVICE_OUT: render(service_vectors()),
    }


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_trust_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
