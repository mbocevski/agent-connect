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

import contextlib
import dataclasses
import json
import random
import sys
from pathlib import Path
from typing import Any

from agentconnect.policy import Settings, check_changes
from agentconnect.relay import b64
from agentconnect.runtime import trust
from agentconnect.runtime.errors import ApiError
from agentconnect.runtime.tier import LIMITS, clamp_settings, restricted_limits

ROOT = Path(__file__).resolve().parents[1]
TIER_OUT = ROOT / "testdata" / "runtime-trust-tier.json"
RULES_OUT = ROOT / "testdata" / "runtime-trust-rules.json"
ANCHORS_OUT = ROOT / "testdata" / "runtime-trust-anchors.json"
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
    return {"profiles": profiles, "purposes": purposes, "rules": rules, "kinds": kinds}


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


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {
        TIER_OUT: render(tier_vectors()),
        RULES_OUT: render(rules_vectors()),
        ANCHORS_OUT: render(anchors_vectors()),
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
