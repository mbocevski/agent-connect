"""Write testdata/runtime-leaves.json: what the Python runtime's leaf modules
(``agentconnect.backoff``, ``agentconnect.limits``) answer for a fixed set
of inputs, so the Rust runtime (ADR-011) can be checked against them
(``runtime/tests/leaf_vectors.rs``). ``daemon/tests/test_runtime_vectors.py``
recomputes every answer, so the file can't drift from the Python.

usage: gen_runtime_vectors.py [--check]

A new vector file takes a module of its own in ``scripts/runtime_vector_sections/``
(its README), found by glob, so that changes that each add a file don't edit the
same lines of this one.
"""

# The probabilities and sizes below shape random test inputs; naming each
# one would say nothing more.
# ruff: noqa: PLR2004

from __future__ import annotations

import base64
import dataclasses
import hashlib
import importlib.util
import itertools
import json
import os
import random
import re
import shutil
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast, override

import agentconnect_core as ac
from agentconnect.backoff import Backoff
from agentconnect.clock import FakeClock
from agentconnect.config import Config, ConfigError, config_from_tables
from agentconnect.identity import Seeded
from agentconnect.limits import (
    MAX_DEPTH,
    MAX_PAYLOAD_DEPTH,
    DrainBudget,
    Limits,
    RateLimiter,
    _part_size,
    content_problem,
    inner_problem,
    json_too_deep,
    loads,
    parse_inner,
    part_kind,
    valid_hop,
)
from agentconnect.policy import (
    KNOBS,
    Inbound,
    KnockInbound,
    Outbound,
    PolicyError,
    SafetyPolicy,
    Settings,
    acts_on,
    apply_changes,
    check_changes,
    task_ended,
    task_of,
    task_state,
)
from agentconnect.relay import b64, unb64
from agentconnect.schemas import CANCEL_FIELDS, CARD_FIELDS, INTERFACE_FIELDS, normalize

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

    from agentconnect.store import Store

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "testdata" / "runtime-leaves.json"
POLICY_OUT = ROOT / "testdata" / "runtime-policy.json"
SCHEMAS_OUT = ROOT / "testdata" / "runtime-schemas.json"
JSON_OUT = ROOT / "testdata" / "runtime-json.json"
BASE64URL_OUT = ROOT / "testdata" / "base64url.json"
CONFIG_OUT = ROOT / "testdata" / "runtime-config.json"
INBOX_OUT = ROOT / "testdata" / "runtime-inbox.json"
EVENTS_OUT = ROOT / "testdata" / "runtime-events.json"
QUEUE_OUT = ROOT / "testdata" / "runtime-queue.json"
INBOUND_OUT = ROOT / "testdata" / "runtime-inbound.json"
ENVELOPES_OUT = ROOT / "testdata" / "runtime-envelopes.json"
JOURNAL_OUT = ROOT / "testdata" / "runtime-journal.json"
BARE_OUT = ROOT / "testdata" / "runtime-bare.json"
RECEIVE_OUT = ROOT / "testdata" / "runtime-receive.json"
SETTLE_OUT = ROOT / "testdata" / "runtime-settle.json"
EFFECTS_OUT = ROOT / "testdata" / "runtime-effects.json"
MAKE_OUT = ROOT / "testdata" / "runtime-make.json"
DELIVER_OUT = ROOT / "testdata" / "runtime-deliver.json"
EMIT_OUT = ROOT / "testdata" / "runtime-emit.json"
NOTIFY_OUT = ROOT / "testdata" / "runtime-notify.json"
RETENTION_OUT = ROOT / "testdata" / "runtime-retention.json"
VIOLATIONS_OUT = ROOT / "testdata" / "runtime-violations.json"
FORGET_OUT = ROOT / "testdata" / "runtime-forget.json"
SAFETY_PURGE_OUT = ROOT / "testdata" / "runtime-safety-purge.json"
EXPIRE_OUT = ROOT / "testdata" / "runtime-expire.json"
STORE_SCHEMA_OUT = ROOT / "testdata" / "runtime-store-schema.json"
HELD_OUT = ROOT / "testdata" / "runtime-held.json"
LOG_OUT = ROOT / "testdata" / "runtime-log.json"
GROUP = "fIdXQ_h9VnIUKzSKeIp6xw"  # the data-directory fixture's group (testdata/data-dir.json)
SEED = 2026_11_30
START = 1_735_689_600  # 2025-01-01T00:00:00Z, the fake clocks' start
ALPHABET = ['"', "\\", "[", "]", "{", "}", ",", ":", "a", " ", "\n", "é", "\U0001f600"]


def _text(rng: random.Random) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 12)))


def _value(rng: random.Random, level: int, top: int) -> Any:
    if level >= top or rng.random() < 0.3:
        return rng.choice(
            [_text(rng), rng.randint(-(2**40), 2**40), None, True, False, _float(rng)]
        )
    if rng.random() < 0.5:
        return [_value(rng, level + 1, top) for _ in range(rng.randint(0, 3))]
    return {_text(rng): _value(rng, level + 1, top) for _ in range(rng.randint(0, 3))}


def _float(rng: random.Random) -> float:
    edges = [0.5, -0.0, 1e16, 1.5e-7, 1e15, 0.0001, 1e-5, 2.5, 123456789012345678.0, 1e22]
    return rng.choice([*edges, rng.uniform(-1e6, 1e6) * 10 ** rng.randint(-12, 20)])


def backoff() -> dict[str, Any]:
    params = [(0.5, 60.0, 2.0), (1.0, 8.0, 2.0), (0.1, 30.0, 1.5), (2.0, 2.0, 3.0), (1.0, 1e9, 1.0)]
    return {
        "ceilings": [
            {
                "base": base,
                "cap": cap,
                "factor": factor,
                "attempts": [0, 1, 2, 5, 10, 63, 64, 65, 10_000],
                "ceiling": [
                    Backoff(base, cap, factor).ceiling(a)
                    for a in (0, 1, 2, 5, 10, 63, 64, 65, 10_000)
                ],
            }
            for base, cap, factor in params
        ],
        "invalid": [
            {"base": base, "cap": cap, "factor": factor}
            for base, cap, factor in [
                (0.0, 1.0, 2.0),
                (2.0, 1.0, 2.0),
                (1.0, 2.0, 0.5),
                (-1.0, 1.0, 2.0),
            ]
        ],
    }


def depth(rng: random.Random) -> list[dict[str, Any]]:
    cases = []
    for _ in range(300):
        text = json.dumps(_value(rng, 0, rng.randint(0, 9)), ensure_ascii=rng.random() < 0.5)
        if rng.random() < 0.3:  # not JSON: cut short, or a stray quote or backslash
            cut = rng.randint(0, len(text))
            text = text[:cut] + rng.choice(['"', "\\", "[", "{", "]"]) + text[cut:]
        limit = rng.randint(0, 10)
        cases.append({"text": text, "limit": limit, "deep": json_too_deep(text, limit)})
    return cases


PART_SHAPES: list[Any] = [
    {"text": "x"},
    {"kind": "text", "text": "x"},
    {"text": 1},
    {"data": {}},
    {"kind": "data", "data": None},
    {"file": {"uri": "x"}},
    {"raw": "AAAA", "mediaType": "x/y", "filename": "f"},
    {"url": "https://x", "metadata": {}},
    {"kind": "file", "url": "u"},
    {"kind": "text", "url": "u"},
    {"kind": 1, "data": {}},
    {"text": "x", "data": {}},
    {"data": {}, "extra": 1},
    {},
    "text",
    None,
    [],
]


VALID_SHAPES: list[dict[str, Any]] = [
    {"text": "x"},
    {"data": {"k": 1}},
    {"raw": "AAAA"},
    {"url": "https://x"},
    {"kind": "file", "file": {"uri": "x"}},
]


def parts(rng: random.Random) -> list[dict[str, Any]]:
    cases = [{"part": p, "kind": part_kind(p)} for p in PART_SHAPES]
    for _ in range(100):
        p = dict(rng.choice([s for s in PART_SHAPES if isinstance(s, dict)]))
        if rng.random() < 0.5:
            p[rng.choice(["kind", "metadata", "text", "data", "zz", "file"])] = _value(rng, 0, 2)
        cases.append({"part": p, "kind": part_kind(p)})
    return cases


def sizes(rng: random.Random) -> list[dict[str, Any]]:
    """A part's size as ``content_problem`` measures a ``file`` part."""
    cases = []
    for _ in range(200):
        value = {"raw": _value(rng, 0, rng.randint(0, 5)), _text(rng): _value(rng, 0, 3)}
        cases.append({"value": value, "size": _part_size(value)})
    return cases


def messages(rng: random.Random) -> list[dict[str, Any]]:
    """Inner messages of the content kinds (whose schema accepts any body),
    with ``inner_problem`` and ``content_problem`` under a few limits."""
    kinds = ["a2a.message", "a2a.task_status", "a2a.task_artifact", "x.unknown"]
    extras = [
        {},
        {"hop": 2**32 - 1},
        {"hop": 2**32},
        {"hop": None},
        {"hop": True},
        {"to": ["*"]},
        {"to": ["x"] * 51},
        {"to": ["x" * 129]},
        {"to": [1]},
        {"to": "*"},
        {"addressee": ["x" * 129]},
        {"addressee": "x"},
        {"addressee": [1]},
    ]
    limits_list: list[dict[str, Any]] = [
        {},
        {"allow_files": True},
        {"allow_files": True, "max_file_bytes": 40},
        {"allow_files": True, "max_file_bytes": 20},
        {"max_message_bytes": 100},
    ]
    cases = []
    for _ in range(300):
        kind = rng.choice(kinds[:3]) if rng.random() < 0.9 else kinds[3]
        shapes = (
            VALID_SHAPES if rng.random() < 0.7 else [s for s in PART_SHAPES if isinstance(s, dict)]
        )
        part = dict(rng.choice(shapes))
        if "raw" in part or "url" in part or "file" in part:
            part[next(k for k in ("raw", "url", "file") if k in part)] = "x" * rng.randint(0, 60)
        listed = rng.choice([[part], [part, {"text": "y"}], [part], [], "x", None])
        body: Any = {
            "a2a.message": {"parts": listed},
            "a2a.task_status": {"status": {"message": {"parts": listed}}},
            "a2a.task_artifact": {"artifact": {"parts": listed}},
            "x.unknown": {},
        }[kind]
        if rng.random() < 0.05:
            body = rng.choice([[], "x", None])
        inner = {"kind": kind, "body": body} | (rng.choice(extras) if rng.random() < 0.4 else {})
        if rng.random() < 0.05:
            inner["body"] = {"parts": [{"data": _deep(rng.randint(60, 70))}]}
        size = rng.choice([10, 10, 10, 99, 100, 101, 300_000])
        limits = rng.choice(limits_list)
        cases.append(
            {
                "inner": inner,
                "size": size,
                "limits": limits,
                "inner_problem": inner_problem(inner),
                "content_problem": content_problem(inner, size, Limits(**limits)),
            }
        )
    # A kind that isn't a string: malformed, and no known kind.
    for odd in ([], ["a2a.message"], {}, {"a2a.message": 1}, 7, 1.5, True, None):
        inner = {"kind": odd, "body": {"parts": [{"text": "x"}]}}
        cases.append(
            {
                "inner": inner,
                "size": 10,
                "limits": {},
                "inner_problem": inner_problem(inner),
                "content_problem": content_problem(inner, 10, Limits()),
            }
        )
    # The recipients' bounds from both sides: at the most allowed, kept;
    # one past it, malformed. Another shape of addressee triggers nobody and
    # isn't malformed (SPEC 9.3).
    for fields in (
        {"hop": 2**32 - 1, "to": ["*"], "addressee": ["ac:v0:x"]},
        {"to": ["x"] * 50},
        {"to": ["x"] * 51},
        {"to": ["x" * 128]},
        {"to": ["x" * 129]},
        {"addressee": ["x"] * 50},
        {"addressee": ["x"] * 51},
        {"addressee": ["x" * 128]},
        {"addressee": ["x" * 129]},
    ):
        inner = {"kind": "a2a.message", "body": {"parts": [{"text": "x"}]}} | fields
        cases.append(
            {
                "inner": inner,
                "size": 10,
                "limits": {},
                "inner_problem": inner_problem(inner),
                "content_problem": content_problem(inner, 10, Limits()),
            }
        )
    return cases


def _deep(levels: int) -> Any:
    value: Any = 0
    for n in range(levels):
        value = [value] if n % 2 else {"a": value}
    return value


def hops() -> list[dict[str, Any]]:
    values: list[Any] = [0, 1, 2**32 - 1, 2**32, -1, True, False, "1", 1.0, None, 2**64]
    return [{"value": v, "valid": valid_hop(v)} for v in values]


def rates(rng: random.Random) -> list[dict[str, Any]]:
    """Sequences of ``allow``/``allow_inner`` calls on one limiter with small
    limits, clock steps between them, and what each answered."""
    sequences = []
    for _ in range(16):
        limits: dict[str, Any] = {
            "sender_per_minute": rng.randint(1, 5),
            "group_per_minute": rng.randint(2, 12),
            "identity_rate_multiple": rng.randint(1, 3),
            "task_per_minute": rng.randint(1, 8),
            "group_task_per_minute": rng.randint(2, 16),
        }
        clock = FakeClock()  # starts at 2025-01-01T00:00:00Z, as START
        limiter = RateLimiter(clock)
        steps = []
        for _ in range(60):
            advance_ms = rng.choice([0, 0, 0, 0, 0, 500, 5_000, 30_000, 61_000])
            clock.advance(advance_ms / 1000)
            call: dict[str, Any] = {
                "advance_ms": advance_ms,
                "group": rng.choice(["g1", "g1", "g1", "g2"]),
                "sender": rng.choice(["a", "a", "b", "c"]),
                "identity": rng.choice([None, "ac:v0:x", "ac:v0:y"]),
                "direction": rng.choice(["in", "out"]),
            }
            if rng.random() < 0.3:
                call["op"] = "allow"
                answer = limiter.allow(
                    call["group"],
                    call["sender"],
                    Limits(**limits),
                    identity=call["identity"],
                    direction=call["direction"],
                )
            else:
                call["op"] = "allow_inner"
                call["kind"] = rng.choice(
                    ["a2a.message", "a2a.task_status", "a2a.task_artifact", 7]
                )
                call["body"] = rng.choice(
                    [{"taskId": "t1"}, {"taskId": "t2"}, {"taskId": ""}, {"taskId": 3}, {}, "x"]
                )
                call["requested"] = rng.random() < 0.8
                answer = limiter.allow_inner(
                    call["group"],
                    call["sender"],
                    call["kind"],
                    call["body"],
                    Limits(**limits),
                    identity=call["identity"],
                    direction=call["direction"],
                    requested=call["requested"],
                )
            steps.append(call | {"allowed": answer})
        sequences.append({"limits": limits, "steps": steps})
    return sequences


def drains(rng: random.Random) -> list[dict[str, Any]]:
    sequences = []
    for _ in range(16):
        total = rng.randint(1, 10)
        budget = DrainBudget(total=total)
        steps = []
        now = 0
        for _ in range(60):
            now += rng.choice([0, 0, 10, 600, 3599, 3600])
            if rng.random() < 0.1:
                forget = rng.random() < 0.5
                budget.reset(now if forget else None)
                steps.append({"op": "reset", "now": now if forget else None})
            else:
                sender, cap = rng.choice(["a", "b", "c"]), rng.randint(0, 4)
                steps.append(
                    {
                        "op": "take",
                        "sender": sender,
                        "cap": cap,
                        "now": now,
                        "taken": budget.take(sender, cap, now),
                    }
                )
        sequences.append({"total": total, "steps": steps})
    return sequences


# No integer past 64 bits: serde_json reads one as a float, where Python keeps
# an int; which behaviour both runtimes keep there is decided separately.
KNOB_VALUES: list[Any] = [
    0,
    1,
    2,
    3,
    5,
    30,
    31,
    60,
    120,
    1024,
    2048,
    262_144,
    262_145,
    -1,
    1.0,
    True,
    False,
    "off",
    "both",
    "inbound",
    "sometimes",
    None,
    2**63 - 1,
]


def changes(rng: random.Random) -> list[dict[str, Any]]:
    """``check_changes`` on one setting at a time (the first bad key's
    message depends on key order, which a JSON object doesn't keep)."""
    names = [k.name for k in KNOBS] + ["nope", "senders", "it's"]
    cases = []
    for _ in range(300):
        raw = {rng.choice(names): rng.choice(KNOB_VALUES)}
        sender, clear = rng.random() < 0.3, rng.random() < 0.8
        try:
            result: dict[str, Any] = {"ok": check_changes(raw, sender=sender, clear=clear)}
        except PolicyError as e:
            result = {"error": str(e)}
        cases.append({"changes": raw, "sender": sender, "clear": clear} | result)
    return cases


class _Overrides:
    """The one part of the store the policy's settings read."""

    def __init__(self) -> None:
        self.groups: dict[str, dict[str, Any]] = {}

    def safety_overrides(self, group_id: str) -> dict[str, Any]:
        return json.loads(json.dumps(self.groups.get(group_id, {})))

    def set_safety_overrides(self, group_id: str, overrides: dict[str, Any]) -> None:
        self.groups[group_id] = json.loads(json.dumps(overrides))


def _valid_change(rng: random.Random, sender: bool) -> dict[str, Any]:
    knobs = [k for k in KNOBS if k.per_sender or not sender]
    knob = rng.choice(knobs)
    if rng.random() < 0.2:
        return {knob.name: None}
    if knob.kind is bool:
        return {knob.name: rng.random() < 0.5}
    if knob.kind is str:
        return {knob.name: rng.choice(knob.choices)}
    return {knob.name: rng.randint(knob.lo, min(knob.hi, knob.lo + 40))}


def settings_sequences(rng: random.Random) -> list[dict[str, Any]]:
    """Valid changes for a group or a sender, applied one after another:
    the overrides kept, and the settings and limits they make."""
    sequences = []
    for _ in range(6):
        overrides: dict[str, Any] = {}
        steps = []
        for _ in range(15):
            sender = rng.choice([None, None, "ac:v0:alice", "ac:v0:bob"])
            change = _valid_change(rng, sender is not None)
            overrides = apply_changes(
                overrides, check_changes(change, sender=sender is not None), sender
            )
            settings = Settings().merged(overrides)
            steps.append(
                {
                    "change": change,
                    "sender": sender,
                    "overrides": overrides,
                    "settings": settings.as_json(),
                    "limits": {
                        who or "": vars(settings.limits(who))
                        for who in (None, "ac:v0:alice", "ac:v0:bob")
                    },
                    "approve_inbound": settings.approve_inbound,
                    "approve_outbound": settings.approve_outbound,
                }
            )
        sequences.append({"steps": steps})
    return sequences


def tasks(rng: random.Random) -> list[dict[str, Any]]:
    states: list[Any] = [
        "working",
        "completed",
        "input-required",
        "TASK_STATE_FAILED",
        "TASK_STATE_WORKING",
        "auth-required",
        "rejected",
        "",
        3,
        None,
        "straße",
    ]
    cases = []
    for _ in range(80):
        kind = rng.choice(["a2a.task_status", "a2a.task_artifact", "a2a.message", 7])
        task = rng.choice(["t1", "", "x" * 257, "x" * 256, 3, None])
        body: Any = rng.choice(
            [
                {"taskId": task, "status": {"state": rng.choice(states)}},
                {"taskId": task, "status": "done"},
                {"taskId": task},
                "x",
            ]
        )
        inner = {"kind": kind, "body": body}
        state = task_state(inner)
        cases.append(
            {
                "inner": inner,
                "task_of": task_of(inner),
                "task_state": state,
                "acts_on": acts_on(state),
                "task_ended": task_ended(inner),
            }
        )
    return cases


def knocks() -> list[dict[str, Any]]:
    cases = []
    for on_door in (0, 1, 3, 31, 32, 33):
        for for_identity in (0, 1):
            for most in (1, 3, 32, 100):
                d = SafetyPolicy.knock(KnockInbound("ac:v0:k", "d", on_door, for_identity, most))
                cases.append(
                    {
                        "pending_on_door": on_door,
                        "pending_for_identity": for_identity,
                        "max_pending_per_door": most,
                        "verdict": str(d.verdict),
                        "reason": d.reason,
                    }
                )
    return cases


INNERS: list[dict[str, Any]] = [
    {"kind": "a2a.message", "origin": "agent", "body": {"parts": [{"text": "hi"}]}},
    {"kind": "a2a.message", "origin": "human", "body": {"parts": [{"text": "hi"}]}},
    {"kind": "a2a.message", "body": {"parts": [{"raw": "QUFB"}]}},
    {"kind": "a2a.message", "body": {"parts": [{"raw": "Q" * 600}]}},
    {"kind": "a2a.message", "body": []},
    {"kind": "a2a.task_status", "body": {"taskId": "t1", "status": {"state": "working"}}},
    {"kind": "a2a.task_status", "body": {"taskId": "t2", "status": {"state": "completed"}}},
    {"kind": "a2a.task_artifact", "body": {"taskId": "t1", "artifact": {}}},
    {"kind": "control.resume", "origin": "agent", "body": {}},
    {"kind": "control.resume", "origin": "human", "body": {}},
    {"kind": "control.close", "body": {}},
    {"kind": "control.leave", "body": {}},
    {"kind": "x.evil", "body": {}},
]


def decisions(rng: random.Random) -> list[dict[str, Any]]:
    """Sequences of inbound and outbound decisions on one group, with
    approval off (holding needs the store's queue), settings changed between
    them, and the clock moving."""
    sequences = []
    for _ in range(10):
        clock = FakeClock()
        store = _Overrides()
        policy = SafetyPolicy(Settings(), cast("Store", store), clock)
        # Low rates, so the windows fill within a sequence.
        low = {"sender_per_minute": rng.randint(1, 4), "group_per_minute": rng.randint(2, 10)}
        policy.update("g", low)
        steps: list[dict[str, Any]] = [
            {"advance_ms": 0, "op": "update", "change": low, "sender": None}
        ]
        for _ in range(50):
            step: dict[str, Any] = {"advance_ms": rng.choice([0, 0, 0, 0, 0, 1000, 30_000, 61_000])}
            clock.advance(step["advance_ms"] / 1000)
            if rng.random() < 0.1:
                sender = rng.choice([None, "ac:v0:alice"])
                change = _valid_change(rng, sender is not None)
                if "require_approval" in change:
                    change = {"require_approval": "off"}
                if "max_message_bytes" in change and change["max_message_bytes"] is not None:
                    change = {"max_message_bytes": rng.choice([2048, 262_144])}
                policy.update("g", change, sender=sender)
                steps.append(step | {"op": "update", "change": change, "sender": sender})
                continue
            inner = json.loads(json.dumps(rng.choice(INNERS)))
            size = rng.choice([100, 100, 100, 100, 100, 2049, 300_000])
            if rng.random() < 0.6:
                fields = {
                    "sender": rng.choice(["ac:v0:alice", "ac:v0:bob"]),
                    "instance": rng.choice(["i1", "i2"]),
                    "owner": rng.choice(["ac:v0:bob", None]),
                    "hop": rng.choice([0, 1, 20, 21]),
                    "max_turns": 20,
                    "addressed": rng.random() < 0.8,
                    "replayed": rng.random() < 0.1,
                    "drain_exempt": rng.random() < 0.1,
                    "card_problem": rng.choice(["", "", "", "bad_signature"]),
                    "requested": rng.random() < 0.8,
                    "progress": rng.random() < 0.2,
                    "trigger": rng.random() < 0.2,
                }
                m = Inbound(
                    "g",
                    fields["sender"],
                    fields["instance"],
                    inner,
                    size,
                    fields["owner"],
                    fields["hop"],
                    fields["max_turns"],
                    fields["addressed"],
                    replayed=fields["replayed"],
                    drain_exempt=lambda d=fields["drain_exempt"]: d,
                    card_problem=fields["card_problem"],
                    requested=fields["requested"],
                    progress=fields["progress"],
                    trigger=fields["trigger"],
                )
                d = policy.inbound(m)
                steps.append(
                    step
                    | {"op": "inbound", "inner": inner, "size": size}
                    | fields
                    | {"verdict": str(d.verdict), "reason": d.reason}
                )
            else:
                fields = {
                    "sender": "ac:v0:bob",
                    "instance": rng.choice(["i1", "i2"]),
                    "internal": rng.random() < 0.15,
                    "grant": rng.random() < 0.1,
                    "trigger": rng.random() < 0.1,
                }
                o = Outbound(
                    "g",
                    fields["sender"],
                    fields["instance"],
                    inner,
                    size,
                    fields["internal"],
                    grant=fields["grant"],
                    trigger=fields["trigger"],
                )
                d = policy.outbound(o)
                steps.append(
                    step
                    | {"op": "outbound", "inner": inner, "size": size}
                    | fields
                    | {"verdict": str(d.verdict), "reason": d.reason}
                )
        sequences.append({"steps": steps})
    return sequences


def identities(rng: random.Random) -> list[dict[str, Any]]:
    """``Seeded.derive`` for each label it is used with, and the test-only
    identity and instance a runtime started with that seed makes: what the
    Rust runtime's ``identity`` module must make from the same seed (an
    instance's certificate carries the time, its id doesn't)."""
    cases = []
    for seed in [0, 359, 2**63 - 1, *(rng.getrandbits(63) for _ in range(5))]:
        seeded = Seeded(seed)
        identity = ac.Identity._generate_for_testing(seeded.derive("identity"))
        instance = identity._create_instance_for_testing(seed=seeded.derive("instance"))
        cases.append(
            {
                "seed": seed,
                "derive": {
                    label: seeded.derive(label) for label in ("identity", "instance", "client")
                },
                "identity": identity.id,
                "instance_id": instance.instance_id_hex,
            }
        )
    return cases


def vectors() -> dict[str, Any]:
    rng = random.Random(SEED)  # noqa: S311 - test vectors, not secrets
    return {
        "description": (
            "What the Python runtime's leaf modules (agentconnect.backoff, agentconnect.limits, "
            "agentconnect.identity's test seeding) "
            "answer for these inputs, and the default limits (default_limits, every field of "
            "Limits()); the Rust runtime must answer the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "backoff": backoff(),
        "json_too_deep": depth(rng),
        "part_kind": parts(rng),
        "part_size": sizes(rng),
        "valid_hop": hops(),
        "messages": messages(rng),
        "rates": rates(rng),
        "drains": drains(rng),
        "identities": identities(rng),
        # The limits a message is held to when nothing overrides them: every
        # field and its value, so a default that drifts on either side shows.
        "default_limits": dataclasses.asdict(Limits()),
    }


def policy_vectors() -> dict[str, Any]:
    """``agentconnect.policy``'s answers, for ``testdata/runtime-policy.json``."""
    rng = random.Random(SEED + 1)  # noqa: S311 - test vectors, not secrets
    return {
        "description": (
            "What the Python runtime's safety policy (agentconnect.policy) answers for these "
            "inputs, the held queue left out; the Rust runtime must answer the same (ADR-011). "
            "Written by scripts/gen_runtime_vectors.py."
        ),
        "check_changes": changes(rng),
        "settings": settings_sequences(rng),
        "tasks": tasks(rng),
        "knock": knocks(),
        "decisions": decisions(rng),
    }


def render(data: dict[str, Any] | None = None) -> str:
    """One case per line, compact within it."""
    lines = ["{"]
    items = list((vectors() if data is None else data).items())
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
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


_INSTANCE = "0123456789abcdef"
_BEACON = ("control.beacon", {"epoch": 3, "at": 1_800_000_000})
_WHO = "ac:v0:someone"
# Valid bodies of every kind with a schema; the cases are these, changed.
SCHEMA_TEMPLATES: list[tuple[str, dict[str, Any]]] = [
    ("control.leave", {}),
    ("control.resume", {}),
    ("control.close", {"reason": "done"}),
    ("control.pause", {"reason": "human"}),
    ("control.floor", {"holder": _WHO, "counter": 1}),
    (
        "control.floor",
        {
            "holder": None,
            "counter": 0,
            "copy": {"epoch": 3, "sender": "", "instance": "", "join": 3, "seq": 1},
        },
    ),
    (
        "control.floor",
        {
            "holder": _WHO,
            "counter": 2,
            "copy": {"epoch": 3, "sender": _WHO, "instance": _INSTANCE, "join": 3, "seq": 1},
        },
    ),
    ("control.capabilities", {"adapters": ["a2a", "webhook"], "accepts": ["text", "data"]}),
    ("a2a.task_cancel", {"id": "t1", "tenant": "t", "metadata": {"instance": _INSTANCE}}),
    (
        "a2a.agent_card",
        {
            "name": "Bob",
            "description": "Line one.\nLine two.",
            "version": "1",
            "documentationUrl": "https://example.org/doc",
            "iconUrl": "https://example.org/i.png",
            "skills": [
                {
                    "id": "s",
                    "name": "S",
                    "description": "d",
                    "tags": ["t"],
                    "examples": ["e"],
                    "inputModes": ["text/plain"],
                    "outputModes": ["text/plain"],
                    "securityRequirements": [{"schemes": {"oauth": {"list": ["r"]}}}],
                }
            ],
            "capabilities": {
                "streaming": True,
                "pushNotifications": False,
                "extendedAgentCard": False,
                "extensions": [
                    {"uri": "urn:x", "description": "d", "required": False, "params": {"a": 1}}
                ],
            },
            "provider": {"organization": "O", "url": "https://example.org"},
            "supportedInterfaces": [
                {
                    "url": "https://example.org/a2a",
                    "protocolBinding": "JSONRPC",
                    "protocolVersion": "1.0",
                    "tenant": "t",
                }
            ],
            "signatures": [{"protected": "p", "signature": "s", "header": {"kid": "k1"}}],
            "securitySchemes": {"oauth": {"type": "oauth2"}},
            "securityRequirements": [{"oauth": []}],
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
        },
    ),
]


def _schema_values(rng: random.Random) -> Any:  # noqa: PLR0911, PLR0912 - one per value kind
    """A value near a schema's edges: lengths around each cap (in ASCII,
    two-byte and astral characters), control and space characters, numbers
    around the counter bounds, and every JSON type."""
    cap = rng.choice([1, 16, 32, 64, 80, 128, 200, 256, 500, 512])
    length = cap + rng.choice([-1, 0, 1])
    pick = rng.randrange(14)
    if pick == 0:
        return rng.choice(["x", "é", "😀"]) * max(length, 0)
    if pick == 1:
        return rng.choice(["", " ", " \t", "\x1c", "\u3000", "\x1c x", "a\x07b\x85c", "\x00"])
    if pick == 2:
        return rng.choice(
            [
                _WHO,
                "ac:v0:" + "x" * 250,
                "ac:v1:x",
                _INSTANCE,
                _INSTANCE.upper(),
                _INSTANCE[:-1],
                _INSTANCE + "0",
                _INSTANCE + "\n",
            ]
        )
    if pick == 3:
        return rng.choice([0, 1, -1, 2**32 - 1, 2**32, 2**32 + 1, 2**63 - 1, 2**63, 2**64 - 1])
    if pick == 4:
        return rng.choice([1.0, 0.5, -0.0, 1e16, 1e-5])
    if pick == 5:
        return rng.choice([True, False, None])
    if pick == 6:
        return [rng.choice(["a", "text", "x" * 65, 1]) for _ in range(rng.randint(0, 20))]
    if pick == 7:
        return {"k": rng.choice(["é" * 675, "é" * 676, "😀" * 337, "😀" * 338, "x" * 4088])}
    if pick == 8:
        return {"parts": [{"text": "x"}]}
    if pick == 9:
        nested: Any = rng.choice([1, {"parts": []}])
        for _ in range(rng.choice([28, 30, 31, 32, 33])):
            nested = [nested]
        return nested
    if pick == 10:
        return [{"id": f"s{i}"} for i in range(rng.choice([1, 8, 16, 17]))]
    if pick == 11:
        return {"type": "x", "free": "y" * rng.choice([10, 4071, 4072])}
    if pick == 12:
        return []
    return {}


def _paths(value: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    out: list[tuple[Any, ...]] = []
    if isinstance(value, dict):
        for k, v in value.items():
            out.append((*prefix, k))
            out.extend(_paths(v, (*prefix, k)))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            out.append((*prefix, i))
            out.extend(_paths(v, (*prefix, i)))
    return out


def _mutate(rng: random.Random, body: dict[str, Any]) -> None:
    containers = [()] + [p for p in _paths(body) if isinstance(_at(body, p), dict)]
    paths = _paths(body)
    op = rng.randrange(5)
    if op == 0 and paths:
        path = rng.choice(paths)
        parent = _at(body, path[:-1])
        parent[path[-1]] = _schema_values(rng)
    elif op == 1 and paths:
        path = rng.choice(paths)
        parent = _at(body, path[:-1])
        if isinstance(parent, dict):
            del parent[path[-1]]
        else:
            parent.pop(path[-1])
    elif op == 2:
        target = _at(body, rng.choice(containers))
        key = rng.choice(
            [
                "future",
                "parts",
                "text",
                "data",
                "file",
                "raw",
                "metadata",
                "id",
                "name",
                "copy",
                "reason",
                "holder",
                "counter",
                "tenant",
            ]
        )
        target[key] = _schema_values(rng)
    elif op == 3:
        lists = [p for p in paths if isinstance(_at(body, p), list) and _at(body, p)]
        if lists:
            items = _at(body, rng.choice(lists))
            items.extend([items[0]] * rng.choice([1, 3, 7, 15, 16]))
    else:
        target = _at(body, rng.choice(containers))
        target[rng.choice(["x", "future"])] = rng.choice(["free text " * 30, 1])


def _at(value: Any, path: tuple[Any, ...]) -> Any:
    for key in path:
        value = value[key]
    return value


def schema_cases(rng: random.Random) -> list[dict[str, Any]]:
    """``normalize`` for each kind's valid body and for bodies changed one
    to three times from it."""
    cases = [_schema_case(k, b) for k, b in SCHEMA_TEMPLATES]
    for _ in range(250):
        kind, template = rng.choice(SCHEMA_TEMPLATES)
        body = json.loads(json.dumps(template))
        for _ in range(rng.randint(1, 3)):
            _mutate(rng, body)
        if rng.random() < 0.5:
            body = _shuffled(rng, body)
        cases.append(_schema_case(kind, body))
    # Beacons (SPEC 7.3) from an RNG of their own, after the others: the
    # cases above stay as they were before the kind existed.
    beacons = random.Random(SEED + 4)  # noqa: S311 - test vectors, not secrets
    cases.append(_schema_case(*_BEACON))
    for _ in range(25):
        body = json.loads(json.dumps(_BEACON[1]))
        for _ in range(beacons.randint(1, 3)):
            _mutate(beacons, body)
        cases.append(_schema_case(_BEACON[0], body))
    return cases


def _shuffled(rng: random.Random, value: Any) -> Any:
    """``value`` with every object's keys in a random order: the order a
    peer sends them in, which the schemas keep where they don't build the
    body themselves."""
    if isinstance(value, dict):
        keys = list(value)
        rng.shuffle(keys)
        return {k: _shuffled(rng, value[k]) for k in keys}
    if isinstance(value, list):
        return [_shuffled(rng, v) for v in value]
    return value


def _schema_case(kind: str, body: dict[str, Any]) -> dict[str, Any]:
    """The body's normal form, and what ``content_problem`` says of a
    message with it (no size limit)."""
    inner = {"kind": kind, "body": body}
    normalized = normalize(kind, body)
    return {
        "kind": kind,
        "body": body,
        "normalized": normalized,
        # As the Python store writes it: its keys in order, byte for byte.
        "normalized_text": None if normalized is None else json.dumps(normalized),
        "content_problem": content_problem(inner, 0, Limits(max_message_bytes=2**31)),
    }


def _put(body: dict[str, Any], path: tuple[Any, ...], value: Any) -> dict[str, Any]:
    """``body`` with ``value`` at ``path``, building the dicts and
    one-element lists on the way."""
    body = json.loads(json.dumps(body))
    at: Any = body
    for key, nxt in itertools.pairwise(path):
        if isinstance(at, dict) and key not in at:
            at[key] = [] if isinstance(nxt, int) else {}
        if isinstance(at, list) and len(at) <= key:
            at.append([] if isinstance(nxt, int) else {})
        at = at[key]
    if isinstance(at, list):
        at[path[-1] : path[-1] + 1] = [value]
    else:
        at[path[-1]] = value
    return body


def _sized(target: int, wrap: Any) -> list[Any]:
    """Values ``wrap(filler)`` whose Python canonical JSON is ``target`` and
    ``target + 1`` bytes."""
    out = []
    for want in (target, target + 1):
        n = want - len(json.dumps(wrap(""), sort_keys=True, separators=(",", ":")))
        out.append(wrap("x" * n))
    return out


_CARD = {"name": "Bob"}
# Each capped string field: its kind, a minimal body around it, its path and
# its cap in characters.
_CAPPED: list[tuple[str, dict[str, Any], tuple[Any, ...], int]] = [
    ("control.close", {}, ("reason",), 200),
    ("control.pause", {}, ("reason",), 64),
    ("control.capabilities", {"accepts": []}, ("adapters", 0), 64),
    ("control.capabilities", {"adapters": []}, ("accepts", 0), 64),
    ("a2a.task_cancel", {}, ("id",), 256),
    ("a2a.task_cancel", {"id": "t"}, ("tenant",), 256),
    ("a2a.agent_card", {}, ("name",), 80),
    *[
        ("a2a.agent_card", _CARD, path, cap)
        for path, cap in [
            (("description",), 500),
            (("version",), 32),
            (("documentationUrl",), 512),
            (("iconUrl",), 512),
            (("skills", 0, "id"), 80),
            (("defaultInputModes", 0), 128),
            (("defaultOutputModes", 0), 128),
            (("capabilities", "extensions", 0, "uri"), 512),
            (("provider", "organization"), 512),
            (("provider", "url"), 512),
            *[(("supportedInterfaces", 0, f), 512) for f in sorted(INTERFACE_FIELDS)],
        ]
    ],
    *[
        ("a2a.agent_card", {"name": "Bob", "skills": [{"id": "s"}]}, ("skills", 0, *path), cap)
        for path, cap in [
            (("name",), 80),
            (("description",), 500),
            (("tags", 0), 32),
            (("examples", 0), 200),
            (("inputModes", 0), 128),
            (("outputModes", 0), 128),
        ]
    ],
    (
        "a2a.agent_card",
        {"name": "Bob", "capabilities": {"extensions": [{"uri": "u"}]}},
        ("capabilities", "extensions", 0, "description"),
        500,
    ),
]
# Each capped list: kind, body, path, how many it may hold, and one item.
_LISTS: list[tuple[str, dict[str, Any], tuple[Any, ...], int, Any]] = [
    ("control.capabilities", {"accepts": []}, ("adapters",), 16, "a"),
    ("a2a.agent_card", _CARD, ("skills",), 16, {"id": "s"}),
    ("a2a.agent_card", _CARD, ("defaultInputModes",), 8, "m"),
    ("a2a.agent_card", _CARD, ("supportedInterfaces",), 8, {}),
    ("a2a.agent_card", _CARD, ("signatures",), 4, {}),
    ("a2a.agent_card", _CARD, ("capabilities", "extensions"), 8, {"uri": "u"}),
    ("a2a.agent_card", {"name": "Bob", "skills": [{"id": "s"}]}, ("skills", 0, "tags"), 8, "t"),
    ("a2a.agent_card", {"name": "Bob", "skills": [{"id": "s"}]}, ("skills", 0, "examples"), 4, "e"),
]
# Each field capped in bytes of canonical JSON: kind, body, path, cap.
_BYTES: list[tuple[str, dict[str, Any], tuple[Any, ...], int]] = [
    ("a2a.task_cancel", {"id": "t"}, ("metadata",), 4096),
    ("a2a.agent_card", _CARD, ("securitySchemes",), 4096),
    ("a2a.agent_card", _CARD, ("securityRequirements",), 4096),
    (
        "a2a.agent_card",
        {"name": "Bob", "skills": [{"id": "s"}]},
        ("skills", 0, "securityRequirements"),
        4096,
    ),
    (
        "a2a.agent_card",
        {"name": "Bob", "capabilities": {"extensions": [{"uri": "u"}]}},
        ("capabilities", "extensions", 0, "params"),
        4096,
    ),
]


def _word_cases() -> list[dict[str, Any]]:
    """Control words, `[a-z0-9._/-]{1,64}`, where each is used: accepted and
    refused (a pause reason, an adapter name, an accepted part kind)."""
    cases = []
    for word in (
        "text",
        "text/plain",
        "restricted-webhook",
        "a.b_c-d/0",
        "Text",
        "TEXT",
        "text plain",
        "a+b",
        "a:b",
        "é",
        "😀",
        "line\nbreak",
        "\x00",
        "a\\b",
    ):
        cases.append(_schema_case("control.pause", {"reason": word}))
        cases.append(_schema_case("control.capabilities", {"adapters": [word], "accepts": []}))
        cases.append(_schema_case("control.capabilities", {"adapters": [], "accepts": [word]}))
    return cases


def schema_edges() -> list[dict[str, Any]]:
    """Every cap at its edge (strings in ASCII, two-byte and astral
    characters; lists; canonical JSON bytes), the counters' bounds, the
    instance id's shape and the card name's whitespace."""
    cases = []
    for kind, body, path, cap in _CAPPED:
        # Counted in characters: a two-byte or astral string at the cap
        # fits, as an ASCII one does, and one past it doesn't.
        for value in ("x" * cap, "x" * (cap + 1), "é" * cap, "😀" * cap):
            cases.append(_schema_case(kind, _put(body, path, value)))
        cases.append(_schema_case(kind, _put(body, path, "")))
        cases.append(_schema_case(kind, _put(body, path, 7)))
    for kind, body, path, most, item in _LISTS:
        for n in (most, most + 1):
            cases.append(_schema_case(kind, _put(body, path, [item] * n)))
    for kind, body, path, cap in _BYTES:
        for value in _sized(cap, lambda f: {"k": f}) + _sized(cap, lambda f: {"k": "é" + f}):
            cases.append(_schema_case(kind, _put(body, path, value)))
    for value in _sized(4096, lambda f: {"header": {"k": f}}):
        cases.append(_schema_case("a2a.agent_card", _put(_CARD, ("signatures", 0), value)))
    for name in (
        " ",
        "\t\n",
        "\x1c",
        "\x1d\x1e\x1f",
        "\x85",
        "\xa0",
        "\u3000",
        "\u2028",
        "\u200b",
        "\x1c a",
        "\x00",
        "\x7f",
    ):
        cases.append(_schema_case("a2a.agent_card", {"name": name}))
    cases += _word_cases()
    identity = "ac:v0:"
    for holder in (
        identity,
        identity + "x" * 250,
        identity + "x" * 251,
        identity + "😀" * 250,
        identity + "😀" * 251,
        "ac:v1:x",
        "AC:v0:x",
        None,
        7,
    ):
        cases.append(_schema_case("control.floor", {"holder": holder, "counter": 1}))
    for counter in (0, 2**32, 2**32 + 1, 2**63 - 1, 2**63, 2**64 - 1, -1, 1.0, True, "1"):
        cases.append(_schema_case("control.floor", {"holder": None, "counter": counter}))
        copy = {"epoch": 1, "sender": _WHO, "instance": _INSTANCE, "join": 1, "seq": 1}
        for key in ("epoch", "join", "seq"):
            body = {"holder": None, "counter": 1, "copy": copy | {key: counter}}
            cases.append(_schema_case("control.floor", body))
    for instance in (
        _INSTANCE,
        _INSTANCE.upper(),
        _INSTANCE[:-1],
        _INSTANCE + "0",
        "",
        _INSTANCE[:-1] + "g",
        "\uff10" + _INSTANCE[1:],
        None,
    ):
        copy = {"epoch": 1, "sender": _WHO, "instance": instance, "join": 1, "seq": 1}
        cases.append(_schema_case("control.floor", {"holder": None, "counter": 1, "copy": copy}))
        drop = copy | {"sender": ""}
        cases.append(_schema_case("control.floor", {"holder": None, "counter": 0, "copy": drop}))
    return cases + _beacon_edges()


def _beacon_edges() -> list[dict[str, Any]]:
    """A beacon's epoch is a counter like a floor's; its `at` is unix
    seconds up to 2^53 - 1 (SPEC 7.3)."""
    edges = (0, 2**53 - 1, 2**53, 2**63 - 1, 2**63, 2**64 - 1, -1, 1.0, 1.5, True, "1", None)
    cases = [
        _schema_case("control.beacon", {"epoch": 1, "at": 1} | {key: value})
        for value in edges
        for key in ("epoch", "at")
    ]
    for body in ({}, {"epoch": 1}, {"at": 1}, {"epoch": 1, "at": 1, "extra": 1}):
        cases.append(_schema_case("control.beacon", body))
    return cases


def schemas_vectors() -> dict[str, Any]:
    """``agentconnect.schemas``' answers, for ``testdata/runtime-schemas.json``."""
    rng = random.Random(SEED + 2)  # noqa: S311 - test vectors, not secrets
    return {
        "description": (
            "What the Python runtime's schemas (agentconnect.schemas.normalize) make of the "
            "bodies of the kinds that carry no content: each kind's valid body, and bodies "
            "changed from it (fields set to values around their caps and types, removed, "
            "added, content members and nested parts). normalized is null for a malformed "
            "body, and content_problem is what limits.content_problem says of a message with it. "
            "card_fields and cancel_fields are the members kept of an Agent Card and a cancel. "
            "The Rust runtime must answer the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "card_fields": sorted(CARD_FIELDS),
        "cancel_fields": sorted(CANCEL_FIELDS),
        "edges": schema_edges(),
        "normalize": schema_cases(rng),
    }


# Texts at JSON's edges, where the runtimes' parsers differ unless loads
# refuses: NaN and the infinities, floats that overflow or underflow,
# integers at and past 64 bits, -0, lone and paired surrogates.
JSON_EDGES = [
    "NaN",
    "Infinity",
    "-Infinity",
    "nan",
    "inf",
    "1e400",
    "-1e400",
    "1e-400",
    "-0.0",
    "0.0",
    "1.7976931348623157e308",
    "1.7976931348623159e308",
    "5e-324",
    "2.5e-324",
    str(2**64 - 1),
    str(2**64),
    str(-(2**63)),
    str(-(2**63) - 1),
    str(2**63),
    "0",
    "-0",
    "00",
    "-",
    "1.",
    ".5",
    "1e",
    "123456789012345678901234567890",
    "-123456789012345678901234567890",
    '"\\ud800"',
    '"\\udbff"',
    '"\\udc00"',
    '"\\udfff"',
    '"\\ud83d\\ude00"',
    '"\\ude00\\ud83d"',
    '"\\ud83d"',
    '"a\\ud800b"',
    '"\\u0000"',
    '"\\u00e9"',
    '"18446744073709551616"',
    '"\\""',
    "true",
    "null",
    "[]",
    "{}",
]


def _json_atom(rng: random.Random) -> str:
    return (
        rng.choice(JSON_EDGES)
        if rng.random() < 0.5
        else rng.choice(['"x"', "1", "-2", "3.5", "true"])
    )


def _json_doc(rng: random.Random, depth: int = 0) -> str:
    if depth > 3 or rng.random() < 0.3:
        return _json_atom(rng)
    if rng.random() < 0.5:
        return "[" + ", ".join(_json_doc(rng, depth + 1) for _ in range(rng.randint(0, 3))) + "]"
    # Key names (escapes as JSON writes them), numbered so none repeats.
    names = ["k", "\\ud800", "n", "\\ud83d\\ude00", "-0"]
    return (
        "{"
        + ", ".join(
            f'"{rng.choice(names)}{i}": {_json_doc(rng, depth + 1)}'
            for i in range(rng.randint(0, 3))
        )
        + "}"
    )


#: Text the store writes as ``json.dumps`` does: key order and duplicates,
#: escapes, characters past ASCII, and float spellings.
DUMPS_EDGES = [
    '{"b": 1, "a": 2, "c": {"z": [], "y": {}}}',
    '{"a": 1, "b": 2, "a": 3}',
    '"\\u0000\\u001f\\u007f\\u0080 / \\\\ \\" \\b\\f\\n\\r\\t"',
    '"calf\u00e9 \U0001f600 \u2028"',
    "[1.0, 100.0, 1e15, 1e16, 1e-4, 1e-5, 0.1, 2.5e-7, 1E2, 1.50, -0.0, 0, -1]",
    "[123456789012345678.0, 1.7976931348623157e308, 5e-324, 4.35, 1e22, 9007199254740993.0]",
]


#: Text a lenient parser takes and JSON doesn't, and what JSON does take: white
#: space, a byte order mark, control characters, escapes, the grammar of
#: numbers, commas, comments, data after the value, repeated keys.
JSON_GRAMMAR = [
    "",
    " ",
    ' \t\r\n{ "a" :\n[ 1 , 2 ] }\r\n',
    "\ufeff{}",
    "\u00a0{}",
    "\x0c1",
    "1\x00",
    '"a\nb"',
    '"a\tb"',
    '"\x00"',
    '"\x1f"',
    '"\x7f"',
    '"\u2028\u2029"',
    '"\\x41"',
    '"\\u12"',
    '"\\u12g4"',
    '"\\u+123"',
    '"\\uD83D\\uDE00\\/"',
    '"\\ud83d\\n"',
    '"\\ud83d\\ud83d\\ude00"',
    '"open',
    '"open\\',
    '"open\\"',
    "'a'",
    "+1",
    "01",
    "-01",
    "0x10",
    "1_000",
    "1e5",
    "1E+05",
    "1e-05",
    "1.e5",
    "0e0",
    "0." + "0" * 400 + "1",
    "1" + "0" * 400 + ".0",
    "1" + "0" * 5000,
    "00000000000000000000001",
    "0.1234567890123456789012345678901234567890",
    "\u0661",
    "- 1",
    "--1",
    "1 2",
    "{} {}",
    "[1,]",
    "[,1]",
    "[1 2]",
    "[1",
    "1]",
    '{"a": 1,}',
    '{"a" 1}',
    '{"a"}',
    "{a: 1}",
    "{1: 1}",
    '{"a": 1',
    "{]",
    "/* c */ 1",
    "1 // c",
    "True",
    "None",
    "nul",
    "undefined",
    '{"a": 1, "a": {"b": 2, "b": [3]}, "": 4, "": null}',
    '{"k": "\\u0061", "a": 1, "\\u0061": 2}',
]

#: Bytes that aren't UTF-8, between those that are.
JSON_BYTES = [
    b'"\xc3\xa9"',
    b'"\xf0\x9f\x98\x80"',
    b'"\xff"',
    b'"\x80"',
    b'"\xc3"',
    b'"\xc0\xa2"',
    b'"\xe0\x80\xaf"',
    b'"\xed\xa0\x80"',
    b'"\xed\xa0\xbd\xed\xb8\x80"',
    b'"\xf4\x90\x80\x80"',
    b"\xef\xbb\xbf{}",
    '{"a": 1}'.encode("utf-16"),
    '{"a": 1}'.encode("utf-16-le"),
    '{"a": 1}'.encode("utf-32"),
]


def _nested_case(opening: str, closing: str, levels: int, limit: int) -> dict[str, Any]:
    text = opening * levels + "1" + closing * levels
    case = {"open": opening, "close": closing, "levels": levels, "limit": limit}
    try:
        loads(text, limit)
    except ValueError:
        return {**case, "refused": True}
    return {**case, "refused": False}


def _bytes_case(raw: bytes) -> dict[str, Any]:
    try:
        return {"hex": raw.hex(), "value": loads(raw)}
    except ValueError:
        return {"hex": raw.hex(), "refused": True}


def _json_case(text: str) -> dict[str, Any]:
    case: dict[str, Any] = {"text": text}
    try:
        case["value"] = loads(text)
        # What the store writes for it (``json.dumps``' defaults).
        case["dumped"] = json.dumps(case["value"])
        # ... and with its keys sorted, as the feed and the adapters' queue keep it.
        case["dumped_sorted"] = json.dumps(case["value"], sort_keys=True)
    except ValueError:
        case["refused"] = True
    if text.startswith("{"):
        case["inner"] = parse_inner(text) is not None
    return case


def json_vectors() -> dict[str, Any]:
    """``agentconnect.limits.loads`` at JSON's edges, for
    ``testdata/runtime-json.json``."""
    rng = random.Random(SEED + 3)  # noqa: S311 - test vectors, not secrets
    texts = (
        list(JSON_EDGES)
        + ["[" + e + "]" for e in JSON_EDGES]
        + ['{"x": ' + e + "}" for e in JSON_EDGES]
        + DUMPS_EDGES
        + JSON_GRAMMAR
    )
    texts += [_json_doc(rng) for _ in range(300)]
    return {
        "description": (
            "What the Python runtime's loads (agentconnect.limits) makes of JSON at its edges: "
            "NaN and the infinities, floats that overflow, integers at and past 64 bits, -0, lone "
            "and paired surrogates, each alone, in an array and in an object, and in random "
            "documents. refused is true where loads refuses; otherwise value is what it parsed, "
            "and dumped is what json.dumps writes for it, as the store keeps JSON (key order, "
            "separators, ASCII escapes, float spellings), dumped_sorted the same with sort_keys. "
            "inner is parse_inner's answer for an "
            "object. bytes are texts given as bytes, most of them not UTF-8, and nested whether "
            "levels of open and close around a 1 are refused at a limit. The Rust runtime must "
            "answer the same (ADR-011). Written by scripts/gen_runtime_vectors.py."
        ),
        "loads": [_json_case(t) for t in texts],
        "bytes": [_bytes_case(b) for b in JSON_BYTES],
        "nested": [
            _nested_case(opening, closing, levels, limit)
            for opening, closing in (("[", "]"), ('{"a":', "}"), ('[{"a":', "}]"))
            for limit in (MAX_DEPTH, MAX_PAYLOAD_DEPTH)
            for levels in (1, 32, 33, 64, 65, 128, 129, 5000)
        ],
    }


#: Texts a lenient decoder (base64.urlsafe_b64decode, padded) accepts and
#: canonical base64url refuses: padding, the standard alphabet, other
#: characters it skipped, data after a padding that completes a quad, and
#: non-zero unused bits.
BASE64URL_REFUSED = [
    "AA==",
    "AAA=",
    "AA=",
    "=",
    "====",
    "AA=A",
    "AA==AA",
    "AAA=AAAA",
    "AA=AAAA=",
    "AA=AAAA==",
    "Zg==Zg==",
    "1z1=y",
    "+/+/",
    "Zm9+",
    "Zm9/",
    "Zm 9v",
    "Zm\n9v",
    " Zm9v",
    "Zm9v ",
    "Zm9v.",
    "Zm!9v",
    "Y3!Q",
    "é",
    "AAAAé",
    "AAAA\u0000",
    "AB",
    "AAB",
    "Zh",
    "Zm9",
    "A",
    "AAAAA",
    "Zm9vY",
    "_-_-_",
]


def _base64url_case(text: str) -> dict[str, Any]:
    try:
        return {"text": text, "bytes": unb64(text).hex()}
    except ValueError:
        return {"text": text, "refused": True}


def base64url_vectors() -> dict[str, Any]:
    """Canonical base64url, as SPEC §7.1 requires of relay-sent binary
    fields, for ``testdata/base64url.json``: canonical texts of every length
    up to 40 bytes, and texts that aren't (every way a lenient decoder
    accepts them, and random mutations of canonical ones)."""
    rng = random.Random(SEED + 12)  # noqa: S311 - test vectors, not secrets
    texts = [b64(bytes(rng.getrandbits(8) for _ in range(n))) for n in range(41)]
    texts += BASE64URL_REFUSED
    for _ in range(200):
        text = list(b64(bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 24)))))
        at = rng.randrange(len(text) + 1)
        text.insert(at, rng.choice(["=", "+", "/", " ", "\n", ".", "é", "A", "-"]))
        texts.append("".join(text))
    return {
        "description": (
            "Canonical unpadded base64url (SPEC 7.1): what a receiver decodes from a relay-sent "
            "binary field, and what it refuses as malformed. bytes is the decoding in hex; "
            "refused marks a text with a character outside A-Z a-z 0-9 - _ (padding, + and /, "
            "whitespace, anything else), a length one over a multiple of four, or non-zero "
            "unused bits in its last character. It includes every text a lenient decoder "
            "(base64.urlsafe_b64decode) accepts and canonical base64url refuses. Both runtimes "
            "decode exactly these: agentconnect.relay.unb64 and agentconnect_core's b64_decode. "
            "Written by scripts/gen_runtime_vectors.py."
        ),
        "cases": [_base64url_case(t) for t in texts],
    }


# -- config (agentconnect.config) ---------------------------------------------------

HOME = "/home/agent"
FILE = "/home/agent/.config/agentconnect/config.toml"
ROOT_FILE = "/etc/agentconnect/config.toml"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _key(seed: int) -> str:
    """A directory operator's key: an identity key's public half."""
    return _b64(ac.Identity._generate_for_testing(seed).public_key)


def _plain(value: Any) -> Any:
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, bytes):
        return _b64(value)
    if isinstance(value, tuple | list):
        return [_plain(v) for v in value]
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: _plain(getattr(value, f.name)) for f in dataclasses.fields(value)}
    return value


def normalized(cfg: Config) -> dict[str, Any]:
    """Every field of the config, as JSON, and what its methods derive."""
    out = _plain(cfg)
    derived: dict[str, Any] = {
        "adapter_names": list(cfg.adapter_names),
        "a2a_enabled": cfg.a2a_enabled,
        "socket_path": str(cfg.socket_path),
    }
    if cfg.relay_url:
        derived |= {"relay_http": cfg.relay_http, "relay_ws": cfg.relay_ws}
    return {"fields": out, "derived": derived}


@contextmanager
def _home(home: str) -> Generator[None]:
    """``~`` expands from the process's HOME (Path.expanduser): the case's."""
    old = os.environ.get("HOME")
    os.environ["HOME"] = home
    try:
        yield
    finally:
        if old is None:
            del os.environ["HOME"]
        else:
            os.environ["HOME"] = old


def case(
    name: str,
    tables: dict[str, Any],
    environ: dict[str, str] | None = None,
    *,
    root_owned: bool = False,
    file: str | None = None,
) -> dict[str, Any]:
    env = {"HOME": HOME, **(environ or {})}
    path = file or (ROOT_FILE if root_owned else FILE)
    out: dict[str, Any] = {
        "name": name,
        "tables": tables,
        "environ": env,
        "file": path,
        "root_owned": root_owned,
    }
    with _home(env["HOME"]):
        try:
            out["config"] = normalized(config_from_tables(tables, root_owned, Path(path), env))
        except ConfigError as e:
            out["error"] = str(e)
    return out


def valid_cases() -> list[dict[str, Any]]:
    k1, k2 = _key(1001), _key(1002)
    return [
        case("no file: every default", {}),
        case("a wss relay; the host from the URL", {"relay": {"url": "wss://Relay.Example.org"}}),
        case("a relay URL with a port", {"relay": {"url": "wss://relay.example.org:8443/"}}),
        case("a plain ws relay on loopback", {"relay": {"url": "ws://127.0.0.1:8080"}}),
        case("plain ws to ::1", {"relay": {"url": "ws://[::1]:9000"}}),
        case(
            "an explicit relay host",
            {"relay": {"url": "wss://relay.example.org", "host": "Other.Example.org:443"}},
        ),
        case(
            "the environment's relay and host win",
            {"relay": {"url": "wss://file.example.org"}},
            {"AC_RELAY_URL": "wss://env.example.org", "AC_RELAY_HOST": "env.example.org:1"},
        ),
        case(
            "the environment's data dir, ~ expanded, not from the file's directory",
            {"daemon": {"data_dir": "data"}},
            {"AC_DATA_DIR": "~/elsewhere"},
        ),
        case("a relative data dir, from the file's directory", {"daemon": {"data_dir": "data"}}),
        case("~ in a path", {"daemon": {"data_dir": "~/ac"}, "api": {"socket": "~/ac.sock"}}),
        case(
            "XDG homes set the defaults",
            {},
            {"XDG_DATA_HOME": "/xdg/data", "XDG_CONFIG_HOME": "/xdg/config"},
        ),
        case("a blank XDG home falls back to HOME", {}, {"XDG_DATA_HOME": "  "}),
        case(
            "a root-owned file with absolute paths",
            {"daemon": {"data_dir": "/var/lib/agentconnect"}, "api": {"socket": "/run/ac.sock"}},
            root_owned=True,
        ),
        case(
            "daemon settings",
            {
                "daemon": {
                    "display_name": "build-bot",
                    "keystore": "file",
                    "adapters": ["sse", "mcp"],
                    "event_retention_days": 365,
                },
                "policy": {"auto_approve": True},
                "api": {"tcp_port": 65535},
            },
        ),
        case("a default adapter", {"daemon": {"default_adapter": "sse"}}),
        case("~ alone", {"daemon": {"data_dir": "~"}}),
        case(
            "the file's path with . and ..",
            {"api": {"socket": "./run//ac.sock"}},
            file="/home/agent/x/../.config/./agentconnect/config.toml",
        ),
        case("default adapter none", {"daemon": {"default_adapter": "none"}}),
        case(
            "a loopback webhook",
            {
                "daemon": {"adapters": ["webhook"]},
                "webhook": {"callback_url": "http://localhost:8808/hook", "timeout_secs": 3600},
                "sse": {"retention_secs": 60},
            },
        ),
        case(
            "a remote https webhook, allowed",
            {"webhook": {"callback_url": "https://hooks.example.org/", "allow_remote": True}},
        ),
        case(
            "a webhook socket alone",
            {"daemon": {"adapters": ["webhook"]}, "webhook": {"callback_socket": "hook.sock"}},
        ),
        case(
            "the A2A adapter: a local agent and a facade",
            {
                "daemon": {"adapters": ["a2a"]},
                "a2a": {
                    "local_agent_url": "http://127.0.0.1:9999/",
                    "local_agent_token_file": "agent-token",
                    "card_keys_file": "/etc/ac/card-keys.json",
                    "facade_port": 8765,
                    "context_messages": 100,
                    "frame_text": False,
                    "reply_timeout": 1,
                },
            },
        ),
        case(
            "an A2A local agent over a socket, and a facade socket",
            {
                "a2a": {
                    "local_agent_url": "http://[::1]/",
                    "local_agent_socket": "agent.sock",
                    "facade_socket": "facade.sock",
                    "context_messages": 0,
                }
            },
        ),
        case(
            "the separate-OS-user mode",
            {
                "isolation": {
                    "enabled": True,
                    "agent_dir": "/run/ac",
                    "group": 1234,
                    "agent_users": ["bot", 1001],
                    "human_users": ["alice"],
                    "restricted_users": ["guest"],
                    "restricted_dir": "/run/ac-restricted",
                    "restricted_group": "guests",
                },
                "a2a": {"restricted_agent_socket": "/run/ac-restricted/a2a.sock"},
                "webhook": {"restricted_callback_socket": "/run/ac-restricted/hook.sock"},
            },
        ),
        case(
            "safety policy keys",
            {
                "policy": {
                    "max_message_bytes": 1024,
                    "sender_per_minute": 5,
                    "require_approval": "inbound",
                    "frame_text": False,
                    "transcript": True,
                    "audit_retention_days": 1,
                    "transcript_max_bytes": 1024 * 1024,
                    "audit_max_rows_per_group": 1000,
                    "audit_max_rows_per_sender": 100,
                    "max_pending_joins_per_invite": 1,
                    "join_ledger_per_invite": 64,
                    "max_failed_joins_per_invite": 1,
                }
            },
        ),
        case(
            "two directories, one on a loopback test URL",
            {
                "directory": [
                    {"host": "Directory.Example.org", "keys": [k1, k2]},
                    {"host": "127.0.0.1:8443", "keys": [k1], "url": "http://127.0.0.1:8443/"},
                ]
            },
        ),
        case(
            "listing, knock, groups and sdk",
            {
                "listing": {
                    "card_file": "card.json",
                    "token_file": "/etc/ac/token.json",
                    "door_lifetime_secs": 7200,
                },
                "knock": {
                    "agent_may_knock": False,
                    "domain_check": False,
                    "max_outgoing": 1,
                    "per_hour": 20,
                    "failures_per_sender_per_hour": 100,
                    "ledger_capacity": 1024,
                },
                "groups": {"leave_timeout_secs": 3600, "cleanup_departed_roles": False},
                "sdk": {"handler_timeout_secs": 3600},
            },
        ),
        case(
            "the A2A adapter runs, but the adapters list leaves it out (a warning only)",
            {"daemon": {"adapters": ["sse"]}, "a2a": {"facade_port": 1}},
        ),
    ]


def refused_cases() -> list[dict[str, Any]]:  # noqa: PLR0915 - one list of cases
    k1 = _key(1001)
    bad: list[tuple[str, dict[str, Any], dict[str, str] | None, bool]] = []

    def add(
        name: str, tables: dict[str, Any], env: dict[str, str] | None = None, *, root: bool = False
    ) -> None:
        bad.append((name, tables, env, root))

    add("a section that isn't a table", {"daemon": "x"})
    add("an http relay", {"relay": {"url": "https://relay.example.org"}})
    add("a quote in a quoted value", {"relay": {"url": "https://it's"}})
    add("quotes and escapes in a quoted value", {"relay": {"url": "h:\\'\"\n\t\r\x01\x7f"}})
    add("a number for a bool", {"policy": {"auto_approve": 1}})
    add("a relay URL without a host", {"relay": {"url": "wss://"}})
    add("plain ws off loopback", {"relay": {"url": "ws://relay.example.org"}})
    add("plain ws to 127.0.0.2", {"relay": {"url": "ws://127.0.0.2"}})
    add("a bad relay host", {"relay": {"url": "wss://relay.example.org", "host": "a b"}})
    add("a relay URL that isn't a string", {"relay": {"url": 5}})
    add("a bool for an int", {"api": {"tcp_port": True}})
    add("a float for an int", {"api": {"tcp_port": 1.5}})
    add("a port out of range", {"api": {"tcp_port": 65536}})
    add("a negative port", {"api": {"tcp_port": -1}})
    add("an unknown keystore", {"daemon": {"keystore": "vault"}})
    add("an unknown default adapter", {"daemon": {"default_adapter": "pager"}})
    add("adapters and a default adapter", {"daemon": {"adapters": [], "default_adapter": "sse"}})
    add("adapters not a list", {"daemon": {"adapters": "sse"}})
    add("adapters of a number", {"daemon": {"adapters": [1]}})
    add("an unknown adapter", {"daemon": {"adapters": ["pager"]}})
    add("an adapter twice", {"daemon": {"adapters": ["sse", "sse"]}})
    add("event retention 0", {"daemon": {"event_retention_days": 0}})
    add("event retention past a year", {"daemon": {"event_retention_days": 366}})
    add("a relative path in a root-owned file", {"api": {"socket": "ac.sock"}}, root=True)
    add("~ in a root-owned file is absolute", {"daemon": {"data_dir": "rel/dir"}}, root=True)
    add("a path that isn't a string", {"api": {"socket": 1}})
    add("sse retention too short", {"sse": {"retention_secs": 59}})
    add("sse retention too long", {"sse": {"retention_secs": 604_801}})
    add("webhook timeout 0", {"webhook": {"timeout_secs": 0}})
    add("a webhook ftp callback", {"webhook": {"callback_url": "ftp://127.0.0.1/"}})
    add("a webhook callback with credentials", {"webhook": {"callback_url": "http://u:p@[::1]/"}})
    add("a remote webhook, not allowed", {"webhook": {"callback_url": "https://h.example.org/"}})
    add(
        "a remote plain-http webhook",
        {"webhook": {"callback_url": "http://h.example.org/", "allow_remote": True}},
    )
    add("the webhook adapter without a callback", {"daemon": {"adapters": ["webhook"]}})
    add("the a2a adapter without an agent", {"daemon": {"default_adapter": "a2a"}})
    add("an a2a agent off loopback", {"a2a": {"local_agent_url": "http://agent.example.org/"}})
    add("an a2a agent ftp URL", {"a2a": {"local_agent_url": "ftp://127.0.0.1/"}})
    add("an a2a agent with credentials", {"a2a": {"local_agent_url": "http://u@127.0.0.1/"}})
    add("an a2a agent bad port", {"a2a": {"local_agent_url": "http://127.0.0.1:99999/"}})
    add("an a2a agent socket alone", {"a2a": {"local_agent_socket": "a.sock"}})
    add(
        "an a2a https agent over a socket",
        {"a2a": {"local_agent_url": "https://127.0.0.1/", "local_agent_socket": "a.sock"}},
    )
    add("an a2a facade port out of range", {"a2a": {"facade_port": 70000}})
    add("an a2a facade port and socket", {"a2a": {"facade_port": 1, "facade_socket": "f.sock"}})
    add("a2a context past 100", {"a2a": {"context_messages": 101}})
    add("a2a reply timeout 0", {"a2a": {"reply_timeout": 0}})
    add("an isolation group of a bool", {"isolation": {"group": True}})
    add("an empty isolation group", {"isolation": {"group": ""}})
    add("an empty restricted group", {"isolation": {"restricted_group": ""}})
    add("isolation users not names", {"isolation": {"agent_users": [True]}})
    add("isolation users not a list", {"isolation": {"agent_users": "bot"}})
    add("restricted users while off", {"isolation": {"restricted_users": ["guest"]}})
    add("an a2a restricted socket without its tier", {"a2a": {"restricted_agent_socket": "/r"}})
    add(
        "a webhook restricted socket without its tier",
        {"webhook": {"restricted_callback_socket": "/r"}},
    )
    add("a policy knob out of range", {"policy": {"sender_per_minute": 0}})
    add("a policy knob of the wrong type", {"policy": {"frame_text": "yes"}})
    add("audit retention 0", {"policy": {"audit_retention_days": 0}})
    add("a transcript cap too small", {"policy": {"transcript_max_bytes": 1024}})
    add("an audit row cap too small", {"policy": {"audit_max_rows_per_group": 999}})
    add("a join ledger too small", {"policy": {"join_ledger_per_invite": 63}})
    add("directories not an array of tables", {"directory": {"host": "d.example.org"}})
    add(
        "auto_approve in a directory", {"directory": [{"host": "d.example.org", "auto_approve": 1}]}
    )
    add("an unknown directory key", {"directory": [{"host": "d.example.org", "zone": 1}]})
    add("a bad directory host", {"directory": [{"host": "a b", "keys": [k1]}]})
    add("a directory without keys", {"directory": [{"host": "d.example.org"}]})
    add("a directory key padded", {"directory": [{"host": "d.example.org", "keys": [k1 + "="]}]})
    add("a directory key too short", {"directory": [{"host": "d.example.org", "keys": ["AAAA"]}]})
    add("a directory key twice", {"directory": [{"host": "d.example.org", "keys": [k1, k1]}]})
    add(
        "a directory twice",
        {
            "directory": [
                {"host": "d.example.org", "keys": [k1]},
                {"host": "D.example.org", "keys": [k1]},
            ]
        },
    )
    add(
        "a directory on plain http off loopback",
        {"directory": [{"host": "d.example.org", "keys": [k1], "url": "http://d.example.org"}]},
    )
    add(
        "a directory URL with a path",
        {"directory": [{"host": "d.example.org", "keys": [k1], "url": "https://d.example.org/x"}]},
    )
    add(
        "a directory URL with a query",
        {"directory": [{"host": "d.example.org", "keys": [k1], "url": "https://d.example.org/?a"}]},
    )
    add(
        "an https directory on a private address",
        {"directory": [{"host": "d.example.org", "keys": [k1], "url": "https://10.0.0.1"}]},
    )
    add(
        "an https directory on localhost",
        {"directory": [{"host": "d.example.org", "keys": [k1], "url": "https://a.localhost"}]},
    )
    add("auto_approve in a listing", {"listing": {"auto_approve": True}})
    add("an unknown listing key", {"listing": {"cards": "x"}})
    add("a door lifetime too short", {"listing": {"door_lifetime_secs": 7199}})
    add("a knock owner domain", {"knock": {"owner_domain": "example.org"}})
    add("an unknown knock key", {"knock": {"approve": True}})
    add("a knock limit above the SPEC's", {"knock": {"per_hour": 21}})
    add("a knock ledger too small", {"knock": {"ledger_capacity": 1023}})
    add("an unknown groups key", {"groups": {"timeout": 1}})
    add("a leave timeout too short", {"groups": {"leave_timeout_secs": 3599}})
    add("an sdk timeout past an hour", {"sdk": {"handler_timeout_secs": 3601}})
    return [case(n, t, e, root_owned=r) for n, t, e, r in bad]


def differential_cases() -> list[dict[str, Any]]:
    """URLs and paths at the edges, where the two runtimes' parsers could
    differ: each answer, refusal or not, must be the same."""
    out: list[dict[str, Any]] = []
    urls = [
        "ws://localhost/",
        "ws://LOCALHOST/",
        "WS://127.0.0.1/",
        "ws://127.0.0.2/",
        "ws://127.255.255.255/",
        "ws://[::1]/",
        "ws://[::ffff:127.0.0.1]/",
        "ws://[::ffff:7f00:1]/",
        "ws://[0:0:0:0:0:ffff:127.0.0.1]/",
        "ws://[::1%25lo]/",
        "ws://[::1%lo]/",
        "ws://::1/",
        "ws://user:pw@127.0.0.1/",
        "ws://127.0.0.1@evil.example/",
        "ws://evil.example@127.0.0.1/",
        "ws://evil.example\\@127.0.0.1/",
        "ws://127.0.0.1\\@evil.example/",
        "ws://127.0.0.1:80@evil.example/",
        "ws://127.0.0.1#@evil.example/",
        "ws://127.0.0.1?@evil.example/",
        "ws://%31%32%37.0.0.1/",
        "ws://127.0.0.1%2f.evil/",
        "ws://0x7f.0.0.1/",
        "ws://2130706433/",
        "ws://0177.0.0.1/",
        "ws://127.1/",
        "ws://localhost./",
        "ws://local\thost/",
        " ws://127.0.0.1/",
        "ws://127.0.0.1 /",
        "ws://127.0.0.1:65536/",
        "ws://127.0.0.1:+80/",
        "ws://127.0.0.1:０/",  # noqa: RUF001 - a fullwidth digit, on purpose
        "ws://127.0.0.1:/",
        "ws://[::1]:99999/",
        "ws:127.0.0.1",
        "ws:/127.0.0.1",
        "ws:///127.0.0.1",
        "ws://",
        "wss://evil.example/",
        "wss://[::ffff:8.8.8.8]/",
        "http://127.0.0.1/",
        "ws+unix://x",
        "ws://[::ffff:127.0.0.1",
        "ws://127.0.0.1]/",
        "ws://[evil.example]/",
        "ws://[v1.x]/",
    ]
    for i, u in enumerate(urls):
        out.append(case(f"relay {i}: {u!r}", {"relay": {"url": u}}))
    # What an error shows of a refused URL: its scheme, host and port.
    hidden = [
        "http://user:pw@relay.example.org:9/x",
        "http://user:p@w@relay.example.org",
        "http://user:p/w@relay.example.org",
        "http://user:p?w@relay.example.org",
        "http://user:p#w@relay.example.org",
        "http://relay.example.org/x?t=a",
        "http://relay.example.org/x#t",
        "http://relay.example.org/",
        "http://relay.example.org?",
        "http://relay.example.org\\x",
        "http://relay.example.org/x?t=a@b",
        "http:/user:pw@relay.example.org",
        "user:pw@relay.example.org",
        "1http://user:pw@relay.example.org",
        " wss://user:pw@relay.example.org",
        "wss://user:pw@[relay.example.org",
        "wss://user:pw@relay.example.org:0",
        "wss://user:pw/x@relay.example.org",
        "http://us\u00e9r:pw@relay.example.org/\u00e9",
    ]
    for u in hidden:
        out.append(case(f"relay, hidden: {u!r}", {"relay": {"url": u}}))
    for u in [
        "wss://user:pw%40relay.example.org",
        "wss://user:pw%2540relay.example.org",
        "wss://user%3Apw%40relay.example.org",
        "wss://[fe80::1%25eth0]:8443",
        "wss://user:pw/x%40relay.example.org",
        "wss://user:pw#\uff20relay.example.org",
        "wss://user:pw/relay.example.org",
        "wss://relay.example.org:0/x%40y",
    ]:
        out.append(case(f"relay, hidden: {u!r}", {"relay": {"url": u}}))
    for u in [
        "user:pw@relay.example.org",
        "relay.example.org/x?t=a",
        "user:pw%40relay.example.org",
        "user%3Apw%40relay.example.org",
        "[fe80::1%eth0]",
    ]:
        out.append(case(f"relay host, hidden: {u!r}", {"relay": {"host": u}}))
        out.append(case(f"directory host, hidden: {u!r}", {"directory": [{"host": u}]}))
    for u in ["ftp://user:pw@127.0.0.1/x?t=a", "http:///x?t=a"]:
        out.append(case(f"callback, hidden: {u!r}", {"webhook": {"callback_url": u}}))
    for u in [
        "https://user%3Apw%40hook.example.org/",
        "https://user:pw%40hook.example.org/",
        "https://[fe80::1%25eth0]:8443/a%20b",
    ]:
        webhook = {"callback_url": u, "allow_remote": True}
        out.append(case(f"callback, hidden: {u!r}", {"webhook": webhook}))
    for u in [
        "ftp://user:pw@127.0.0.1/",
        "http://evil.example/?t=a",
        "http://127.0.0.1:99999/?t=a",
    ]:
        out.append(case(f"a2a, hidden: {u!r}", {"a2a": {"local_agent_url": u}}))
    for u in [
        "http://user:pw@d.example.org",
        "https://user:pw@d.example.org\x01",
        "https://user%3Apw%40d.example.org",
        "https://user:pw%40d.example.org",
    ]:
        entry = {"host": "d.example.org", "keys": [_key(1001)], "url": u}
        out.append(case(f"directory, hidden: {u!r}", {"directory": [entry]}))
    for i, u in enumerate(
        [
            "http://127.0.0.1:8808/",
            "http://[::ffff:127.0.0.1]:1/",
            "http://evil.example\\@127.0.0.1/",
            "http://localhost.evil.example/",
            "https://evil.example/",
            "http://0x7f000001/",
        ]
    ):
        out.append(case(f"callback {i}: {u!r}", {"webhook": {"callback_url": u}}))
    for i, u in enumerate(
        [
            "http://127.0.0.1:9999/",
            "http://[::ffff:127.0.0.1]:9/",
            "http://user@127.0.0.1/",
            "https://evil.example/",
            "http://127.0.0.1/x?y#z",
        ]
    ):
        out.append(case(f"a2a {i}: {u!r}", {"a2a": {"local_agent_url": u}}))
    for i, p in enumerate(
        [
            "../x.sock",
            "/abs/x.sock",
            "~/x.sock",
            "~root/x.sock",
            "~nobodyhere/x",
            "./a/../b.sock",
            "a//b.sock",
            "",
            "\x00x",
        ]
    ):
        out.append(case(f"path {i}: {p!r}", {"api": {"socket": p}}))
        out.append(case(f"path root {i}: {p!r}", {"api": {"socket": p}}, root_owned=True))
    return out


def config_vectors() -> dict[str, Any]:
    good, bad, edges = valid_cases(), refused_cases(), differential_cases()
    wrong = [c["name"] for c in good if "config" not in c]
    wrong += [c["name"] for c in bad if "error" not in c]
    cases = good + bad + edges
    if wrong or len({c["name"] for c in cases}) != len(cases):
        msg = f"config cases that don't do what their names say, or repeat: {wrong}"
        raise ValueError(msg)
    return {
        "description": (
            "What the Python runtime's config (agentconnect.config.config_from_tables) makes "
            "of a config file's tables (as TOML parses them), the environment and the file "
            "(its path, and whether root owns it as it was read). config holds every field "
            "(paths as strings, keys as unpadded base64url) and what the config's methods "
            "derive; error is the ConfigError's message. ~ expands from the case's HOME. The "
            "Rust runtime must answer the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "cases": cases,
    }


#: The inbox tables the store vectors dump, with the order to dump them in.
INBOX_TABLES = {
    "inbox": "seq",
    "inbox_acks": "inbox_seq, adapter",
    "inbox_pending_bytes": "group_id",
    "hops": "group_id, msg_id",
}


def _inbox_tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {
        t: [list(row) for row in db.execute(f"SELECT * FROM {t} ORDER BY {order}")]  # noqa: S608
        for t, order in INBOX_TABLES.items()
    }


def _inbox_row(row: Any) -> Any:
    return None if row is None else dataclasses.asdict(row)


def _delivery(rng: random.Random, sender: str) -> dict[str, Any] | None:
    if rng.random() < 0.15:
        return None
    return {
        "sender": {"identity": sender, "instance_id": f"{rng.getrandbits(64):016x}"},
        "body": _value(rng, 0, 3),
        "hop": rng.randint(0, 3),
    }


def _inbox_op(  # noqa: PLR0911, PLR0912, PLR0915 - one branch per store call
    rng: random.Random, store: Any, now: int
) -> dict[str, Any]:
    """One store call on the inbox tables, with random arguments, and what
    it answered."""
    groups = [GROUP, "g2AAAAAAAAAAAAAAAAAAAA", None]
    senders = ["ac:v0:alice", "ac:v0:bob", "mbox"]
    adapters = ["a", "b"]
    seqs = [s for (s,) in store._db.execute("SELECT seq FROM inbox")] or [0]
    seq = rng.choice([*seqs, max(seqs) + 1])
    msg_id = f"m{rng.randint(0, 40)}"
    sender = rng.choice(senders)
    group = rng.choice(groups)
    targets = rng.sample(adapters, rng.randint(0, 2))
    op = rng.choice(
        ["record"] * 6
        + ["mark_delivered"] * 3
        + ["set_state"] * 2
        + [
            "seq",
            "get",
            "state",
            "row_state",
            "pending_load",
            "mark_unacked",
            "take_unacked",
            "delivery_pending",
            "pending",
            "pending_groups",
            "delivered_to",
            "settle",
            "record_hop",
            "hops",
        ]
    )
    args: dict[str, Any]
    if op == "record":
        state = rng.choice(["pending", "pending", "done", "dropped", "processing"])
        delivery = _delivery(rng, sender)
        args = {
            "sender": sender,
            "msg_id": msg_id,
            "group_id": group,
            "state": state,
            "now": now,
            # As text: the order of its keys is part of what is stored.
            "delivery": None if delivery is None else json.dumps(delivery),
            "hop": rng.choice([None, rng.randint(0, 5)]),
        }
        store.record_inbox(sender, msg_id, group, state, now, delivery=delivery, hop=args["hop"])
        return {"op": op, "args": args, "result": None}
    if op == "seq":
        args = {"sender": sender, "msg_id": msg_id}
        return {"op": op, "args": args, "result": store.inbox_seq(sender, msg_id)}
    if op == "get":
        return {"op": op, "args": {"seq": seq}, "result": _inbox_row(store.inbox_row(seq))}
    if op == "state":
        args = {"sender": sender, "msg_id": msg_id}
        return {"op": op, "args": args, "result": store.inbox_state(sender, msg_id)}
    if op == "row_state":
        return {"op": op, "args": {"seq": seq}, "result": store.inbox_row_state(seq)}
    if op == "pending_load":
        g = group or GROUP
        return {"op": op, "args": {"group_id": g}, "result": list(store.pending_load(g))}
    if op == "mark_unacked":
        store.mark_unacked(sender, msg_id)
        return {"op": op, "args": {"sender": sender, "msg_id": msg_id}, "result": None}
    if op == "take_unacked":
        args = {"group_id": group or GROUP, "pending_too": rng.random() < 0.5}
        result = store.take_unacked(args["group_id"], pending_too=args["pending_too"])
        return {"op": op, "args": args, "result": result}
    if op == "delivery_pending":
        args = {"group_id": group or GROUP, "identity": sender, "msg_id": msg_id}
        return {"op": op, "args": args, "result": store.delivery_pending(**args)}
    if op == "pending":
        args = {
            "group_id": group,
            "limit": rng.choice([-1, 1, 3]),
            "adapter": rng.choice([None, *adapters]),
            "after": rng.choice([0, seq]),
        }
        rows = store.pending_deliveries(
            args["group_id"], args["limit"], adapter=args["adapter"], after=args["after"]
        )
        return {"op": op, "args": args, "result": [_inbox_row(row) for row in rows]}
    if op == "pending_groups":
        return {"op": op, "args": {}, "result": store.pending_groups()}
    if op == "mark_delivered":
        # Mostly both adapters, so a row is often taken by one of them only.
        targets = rng.choice([adapters, adapters, adapters, targets])
        args = {"seq": seq, "adapter": rng.choice(adapters), "targets": targets}
        return {"op": op, "args": args, "result": store.mark_delivered(**args)}
    if op == "delivered_to":
        args = {"seq": seq, "adapter": rng.choice(adapters)}
        return {"op": op, "args": args, "result": store.delivered_to(**args)}
    if op == "settle":
        args = {"group_id": group or GROUP, "targets": targets}
        return {"op": op, "args": args, "result": store.settle_deliveries(**args)}
    if op == "set_state":
        args = {"seq": seq, "state": rng.choice(["pending", "done", "dropped", "processing"])}
        store.set_inbox_state(**args)
        return {"op": op, "args": args, "result": None}
    if op == "record_hop":
        args = {"group_id": group or GROUP, "msg_id": msg_id, "hop": rng.randint(0, 9), "now": now}
        store.record_hop(**args)
        return {"op": op, "args": args, "result": None}
    ids = [f"m{rng.randint(0, 40)}" for _ in range(rng.randint(0, 4))]
    args = {"group_id": group or GROUP, "msg_ids": ids}
    return {"op": "hops", "args": args, "result": store.inbox_hops(**args)}


def _events_tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {
        "events": [list(r) for r in db.execute("SELECT * FROM events ORDER BY seq")],
        "event_acks": [
            list(r) for r in db.execute("SELECT * FROM event_acks ORDER BY event_id, adapter")
        ],
        "kv": [
            list(r)
            for r in db.execute(
                "SELECT key, value FROM kv WHERE key LIKE 'events/%' "
                "OR key = 'schema/agent_seq' ORDER BY key"
            )
        ],
    }


EVENT_KINDS = ["member_joined", "epoch_changed", "message_held", "send_failed", "joined"]


def _events_op(  # noqa: PLR0911, PLR0912 - one branch per store call
    rng: random.Random, store: Any, now: int
) -> dict[str, Any]:
    """One store call on the events tables, with random arguments, and what
    it answered."""
    group = rng.choice([GROUP, "g2AAAAAAAAAAAAAAAAAAAA", None])
    adapters = ["a", "b"]
    event_id = f"e{rng.randint(0, 50)}"
    hidden = rng.sample(EVENT_KINDS, rng.randint(0, 2))
    after = rng.randint(0, 30)
    limit = rng.choice([1, 5, 200])
    op = rng.choice(
        ["add"] * 8
        + ["mark"] * 3
        + [
            "number",
            "release",
            "visible",
            "unnotified",
            "notified",
            "mark_notified",
            "purge",
            "purged",
            "restricted_purged",
            "read",
            "unnotified_groups",
            "settle_unseen",
            "unnotified_for",
            "settle",
            "marked",
            "all",
            "agent",
            "restricted",
            "reset_numbering",
        ]
    )
    if op == "add":
        data = {"n": rng.randint(0, 9), "x": _value(rng, 0, 2)}
        args = {
            "group_id": group,
            "kind": rng.choice(EVENT_KINDS),
            "data": json.dumps(data),  # as text: its key order is stored
            "now": now,
            "event_id": event_id,
            "agent": rng.random() < 0.6,
            "restricted": rng.random() < 0.3,
        }
        result = store.add_event(
            group,
            args["kind"],
            data,
            now,
            event_id,
            agent=args["agent"],
            restricted=args["restricted"],
        )
        return {"op": op, "args": args, "result": result}
    if op == "number":
        store.number_agent_events(frozenset(hidden))
        return {"op": op, "args": {"hidden": hidden}, "result": None}
    if op == "reset_numbering":
        store.kv_set("schema/agent_seq", "0")
        return {"op": op, "args": {}, "result": None}
    if op == "release":
        args = {"group_id": group or GROUP, "hidden": hidden, "restricted": rng.random() < 0.3}
        out = store.release_agent_events(
            args["group_id"], frozenset(hidden), restricted=args["restricted"]
        )
        return {"op": op, "args": args, "result": out}
    if op == "visible":
        return {"op": op, "args": {"event_id": event_id}, "result": store.agent_visible(event_id)}
    if op == "unnotified":
        return {"op": op, "args": {}, "result": store.unnotified_events()}
    if op == "notified":
        args = {"event_id": event_id}
        return {"op": op, "args": args, "result": store.event_notified(event_id)}
    if op == "mark_notified":
        store.mark_notified(event_id)
        return {"op": op, "args": {"event_id": event_id}, "result": None}
    if op == "purge":
        args = {"before": now - rng.randint(0, 200), "keep": rng.choice([3, 10, 1000])}
        store.events_purge(**args)
        return {"op": op, "args": args, "result": None}
    if op == "purged":
        return {"op": op, "args": {}, "result": list(store.events_purged())}
    if op == "restricted_purged":
        return {"op": op, "args": {}, "result": store.restricted_purged()}
    if op == "read":
        store.events_read(after)
        return {"op": op, "args": {"seq": after}, "result": None}
    if op == "unnotified_groups":
        return {"op": op, "args": {}, "result": sorted(store.unnotified_groups(), key=str)}
    if op == "settle_unseen":
        return {"op": op, "args": {}, "result": store.settle_unseen_events()}
    if op == "unnotified_for":
        args = {"group_id": group, "adapter": rng.choice(adapters), "limit": limit}
        return {"op": op, "args": args, "result": store.unnotified_for(**args)}
    if op == "settle":
        args = {"group_id": group, "targets": rng.sample(adapters, rng.randint(0, 2))}
        return {"op": op, "args": args, "result": store.settle_events(**args)}
    if op == "marked":
        args = {"event_id": event_id, "adapter": rng.choice(adapters)}
        return {"op": op, "args": args, "result": store.event_marked(**args)}
    if op == "mark":
        args = {"event_id": event_id, "adapter": rng.choice(adapters)}
        store.mark_event(**args)
        return {"op": op, "args": args, "result": None}
    reader = {
        "all": store.events,
        "agent": store.agent_events,
        "restricted": store.restricted_events,
    }
    args = {"after": after, "limit": limit, "group_id": group}
    return {"op": op, "args": args, "result": reader[op](**args)}


def _events_edges(store: Any, now: int) -> list[dict[str, Any]]:
    """After the seeded calls, the edges they seldom meet: an event marked
    notified answers so, an adapter's mark answers for that adapter only and
    hides the event from it, and a purge past the restricted tier's events
    keeps the one holding its highest number."""
    steps: list[dict[str, Any]] = []

    def call(op: str, args: dict[str, Any], result: Any) -> None:
        steps.append({"op": op, "args": args, "result": result})

    def add(event_id: str, *, agent: bool = True, restricted: bool = False) -> None:
        args = {
            "group_id": GROUP,
            "kind": "member_joined",
            "data": "{}",
            "now": now,
            "event_id": event_id,
            "agent": agent,
            "restricted": restricted,
        }
        result = store.add_event(
            GROUP, "member_joined", {}, now, event_id, agent=agent, restricted=restricted
        )
        call("add", args, result)

    add("x-1")
    add("x-2")
    store.mark_notified("x-1")
    call("mark_notified", {"event_id": "x-1"}, None)
    for event_id in ("x-1", "x-2"):
        call("notified", {"event_id": event_id}, store.event_notified(event_id))
    store.mark_event("x-2", "a")
    call("mark", {"event_id": "x-2", "adapter": "a"}, None)
    for adapter in ("a", "b"):
        args = {"event_id": "x-2", "adapter": adapter}
        call("marked", args, store.event_marked(**args))
        args = {"group_id": GROUP, "adapter": adapter, "limit": 200}
        call("unnotified_for", args, store.unnotified_for(**args))
    for n in range(4):
        add(f"t-{n}", agent=False, restricted=True)
        store.mark_notified(f"t-{n}")
        call("mark_notified", {"event_id": f"t-{n}"}, None)
    args = {"before": now + 1, "keep": 1000}
    store.events_purge(**args)
    call("purge", args, None)
    call("restricted_purged", {}, store.restricted_purged())
    args = {"after": 0, "limit": 200, "group_id": None}
    call("restricted", args, store.restricted_events(**args))
    steps[-1]["tables"] = _events_tables(store)
    return steps


def events_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s event calls on a copy of the data-directory
    fixture, for ``testdata/runtime-events.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 5)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            for i in range(400):
                step = _events_op(rng, store, START + 10 * i)
                if i % 25 == 24:
                    step["tables"] = _events_tables(store)
                steps.append(step)
            steps += _events_edges(store, START + 10 * 400)
            steps.append({"op": "end", "args": {}, "result": None, "tables": _events_tables(store)})
        finally:
            store.close()
    return {
        "description": (
            "The Python store's event calls (agentconnect.store: add_event, the agent's and the "
            "restricted tier's sequences, release_agent_events, notification and per-adapter "
            "acks, events_purge and its marks, and the three readers) in a seeded random order "
            "on a copy of testdata/data-dir/daemon.sqlite3: each call's arguments (an event's "
            "data as its JSON text) and answer, and every 25 calls the rows of events, "
            "event_acks and the events' kv keys as stored. The Rust store must answer and store "
            "the same (ADR-011). After the seeded calls, scripted ones reach an event "
            "notified and an adapter's mark answering true, and a purge past the restricted "
            "tier's events. Written by scripts/gen_runtime_vectors.py."
        ),
        "steps": steps,
    }


def _queue_tables(store: Any) -> dict[str, list[list[Any]]]:
    db = store._db  # the vectors read the rows as stored
    return {
        "adapter_events": [
            list(r) for r in db.execute("SELECT * FROM adapter_events ORDER BY seq")
        ],
        "handled": [list(r) for r in db.execute("SELECT * FROM handled ORDER BY seq")],
        "feed": [list(r) for r in db.execute("SELECT * FROM feed ORDER BY seq")],
        "feed_restricted": [
            list(r) for r in db.execute("SELECT * FROM feed_restricted ORDER BY seq")
        ],
        "kv": [
            list(r)
            for r in db.execute("SELECT key, value FROM kv WHERE key LIKE 'feed_%' ORDER BY key")
        ],
    }


def _queue_payload(rng: random.Random, group: str | None, identity: str) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "sender": {"identity": identity, "instance_id": rng.choice(["i1", "i2", "i3"])},
        "x": _value(rng, 0, 2),
    }
    if group is not None:
        payload["group"] = {"id": group, "name": "g"}
    return payload


def _queue_op(  # noqa: PLR0911, PLR0912 - one branch per store call
    rng: random.Random, store: Any, now: int
) -> dict[str, Any]:
    """One store call on the delivery queue, the handled ids or a feed,
    with random arguments, and what it answered."""
    group = rng.choice([GROUP, "g2AAAAAAAAAAAAAAAAAAAA", None])
    adapter = rng.choice(["a", "b"])
    identity = rng.choice(["ac:v0:alice", "ac:v0:bob"])
    instances = rng.choice([None, ["i1"], ["i2", "i3"]])
    audience = rng.choice(["agent", "restricted"])
    key = f"k{rng.randint(0, 40)}"
    seqs = [s for (s,) in store._db.execute("SELECT seq FROM adapter_events")] or [0]
    seq = rng.choice([*seqs, max(seqs) + 1])
    keep = rng.choice([4, 10_000])
    op = rng.choice(
        ["add"] * 6
        + ["feed_add"] * 6
        + [
            "of",
            "groups",
            "done",
            "rows",
            "withdraw",
            "finish",
            "handled_has",
            "handled_add",
            "feed_purge",
            "feed_purged",
            "feed_withdraw",
            "feed_since",
            "feed_last",
        ]
    )
    if op == "add":
        payload = _queue_payload(rng, group, identity)
        args = {
            "adapter": adapter,
            "event_id": key,
            "payload": json.dumps(payload),
            "keep": keep,
            "addressed": rng.random() < 0.4,
        }
        result = store.adapter_event_add(adapter, key, payload, keep, addressed=args["addressed"])
        return {"op": op, "args": args, "result": result}
    if op == "of":
        args = {"adapter": adapter, "group_id": group, "limit": rng.choice([1, 100])}
        return {"op": op, "args": args, "result": store.adapter_events(**args)}
    if op == "groups":
        return {
            "op": op,
            "args": {"adapter": adapter},
            "result": store.adapter_event_groups(adapter),
        }
    if op == "done":
        store.adapter_event_done(seq)
        return {"op": op, "args": {"seq": seq}, "result": None}
    if op == "rows":
        args = {
            "adapter": adapter,
            "group_id": group,
            "skip": rng.sample(seqs, min(len(seqs), rng.randint(0, 2))),
            "limit": rng.choice([1, 3, 100]),
            "addressed": rng.random() < 0.4,
            "before": rng.choice([None, seq]),
        }
        return {"op": op, "args": args, "result": store.queue_rows(**args)}
    if op == "withdraw":
        args = {"adapter": adapter, "group_id": group or GROUP, "identity": identity}
        result = store.adapter_events_withdraw(**args, instances=instances)
        return {"op": op, "args": {**args, "instances": instances}, "result": result}
    if op == "finish":
        args = {"adapter": adapter, "seq": seq}
        return {"op": op, "args": args, "result": store.adapter_event_finish(**args)}
    if op == "handled_has":
        return {"op": op, "args": {"key": key}, "result": store.handled_has(key)}
    if op == "handled_add":
        args = {"key": key, "keep": rng.choice([3, 50])}
        store.handled_add(**args)
        return {"op": op, "args": args, "result": None}
    if op == "feed_add":
        payload = _queue_payload(rng, group, identity)
        args = {
            "audience": audience,
            "key": key,
            "group_id": group,
            "payload": json.dumps(payload),
            "now": now,
            "keep": keep,
        }
        result = store.feed_add(key, group, payload, now, keep, audience=audience)
        return {"op": op, "args": args, "result": result}
    if op == "feed_purge":
        args = {"audience": audience, "before": now - rng.randint(0, 100)}
        return {
            "op": op,
            "args": args,
            "result": store.feed_purge(args["before"], audience=audience),
        }
    if op == "feed_purged":
        args = {"audience": audience}
        return {"op": op, "args": args, "result": store.feed_purged(audience=audience)}
    if op == "feed_withdraw":
        args = {"audience": audience, "group_id": group or GROUP, "identity": identity}
        result = store.feed_withdraw(args["group_id"], identity, instances, audience=audience)
        return {"op": op, "args": {**args, "instances": instances}, "result": result}
    if op == "feed_since":
        args = {
            "audience": audience,
            "after": rng.randint(0, 20),
            "group_id": group,
            "limit": rng.choice([1, 100]),
        }
        result = store.feed_since(args["after"], group, args["limit"], audience=audience)
        return {"op": op, "args": args, "result": result}
    return {
        "op": "feed_last",
        "args": {"audience": audience},
        "result": store.feed_last(audience=audience),
    }


def queue_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s delivery queue, handled ids and feeds on a
    copy of the data-directory fixture, for ``testdata/runtime-queue.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 6)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            for i in range(400):
                step = _queue_op(rng, store, START + 10 * i)
                if i % 25 == 24:
                    step["tables"] = _queue_tables(store)
                steps.append(step)
            steps.append({"op": "end", "args": {}, "result": None, "tables": _queue_tables(store)})
        finally:
            store.close()
    return {
        "description": (
            "The Python store's in-process adapters' queue (adapter_event_add, queue_rows, "
            "adapter_events_withdraw, adapter_event_finish and the rest), its handled ids, and "
            "each audience's SSE feed (feed_add, feed_purge, feed_withdraw, feed_since, "
            "feed_last) in a seeded random order on a copy of testdata/data-dir/daemon.sqlite3: "
            "each call's arguments (a payload as its JSON text) and answer, and every 25 calls "
            "the rows of adapter_events, handled, feed, feed_restricted and the feeds' kv keys "
            "as stored. The Rust store must answer and store the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "steps": steps,
    }


MAILBOX_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _mailbox(rng: random.Random) -> str:
    """A mailbox id's shape (SPEC 2): 22 base64url characters, seeded. A
    readable name padded out, not random ones: a vector's journal key
    holds it, and random text there reads as a leaked key."""
    name = rng.choice(["alice", "bob", "carol", "dave", "erin", "frank"])
    return name.ljust(22, "_")


# A sender that isn't a mailbox id (SPEC 7.1): each the one wrong character
# in an otherwise well-formed id, or a wrong length.
SENDER_ODD_VALUES: list[Any] = [
    "A" * 21 + c
    for c in (
        "\x00",
        "\x1b",
        "\x7f",
        "\x85",
        "\u2028",
        "\u202e",
        "\u2066",
        "\u200b",
        "\u200d",
        "\ufeff",
        "\u0410",
        "\uff21",
        "\u00e9",
        " ",
        "+",
        "=",
        "/",
        ".",
        ":",
    )
] + ["A" * 23, "A" * 21 + "-", "_" * 22, "ac:v0:" + "a" * 16]


def _envelope_base(rng: random.Random, kind: str) -> dict[str, Any]:
    env: dict[str, Any] = {
        "v": 0,
        "kind": kind,
        "msg_id": b64(bytes(rng.getrandbits(8) for _ in range(16))),
        "sender": _mailbox(rng),
        "ct": "Y3Q",
    }
    if kind == "knock":
        env["door_id"] = b64(bytes(rng.getrandbits(8) for _ in range(16)))
        return env
    if kind != "join_request" or rng.random() < 0.5:
        env["group_id"] = b64(bytes(rng.getrandbits(8) for _ in range(16)))
    if kind in ("commit", "proposal", "application"):
        env["epoch"] = rng.randint(0, 2**40)
    if rng.random() < 0.4:
        env["to"] = [_mailbox(rng) for _ in range(rng.randint(0, 2))]
    if kind == "commit" and rng.random() < 0.5:
        env["routing"] = {
            k: [_mailbox(rng)] for k in rng.sample(["add", "remove"], rng.randint(0, 2))
        }
    return env


ENVELOPE_ODD_VALUES: list[Any] = [
    None,
    True,
    False,
    0,
    -1,
    1,
    0.0,
    1.5,
    "",
    "x",
    "x" * 64,
    "x" * 65,
    "é" * 64,
    "é" * 65,
    [],
    ["x"],
    [""],
    ["x" * 65],
    [1],
    {},
    {"add": ["x"]},
    {"add": "x"},
    {"remove": [1]},
    {"other": 1},
    2**63,
    "AAAAAAAAAAAAAAAAAAAAAA",
    "AAAAAAAAAAAAAAAAAAAAAB",
    "AAAAAAAAAAAAAAAAAAAAA",
    "AAAAAAAAAAAAAAAAAAAA+A",
    "AAAAAAAAAAAAAAAAAAAA=A",
]


def envelope_vectors() -> dict[str, Any]:
    """``Engine._envelope_problem`` on envelopes of each kind, each field
    swapped for odd values and removed, and random envelopes, for
    ``testdata/runtime-envelopes.json``."""
    from agentconnect.runtime.engine import _envelope_problem  # noqa: PLC0415 - the vectors' subject

    rng = random.Random(SEED + 7)  # noqa: S311 - test vectors, not secrets
    kinds = sorted(
        ["commit", "proposal", "application", "welcome_wrapped", "join_request", "knock"]
    )
    fields = ["v", "kind", "msg_id", "sender", "ct", "door_id", *GROUP_FIELDS_ALL]
    envs: list[Any] = []
    for kind in [*kinds, "other"]:
        base = _envelope_base(rng, kind if kind != "other" else "commit")
        if kind == "other":
            base["kind"] = "other"
        envs.append(base)
        for f in fields:
            envs.append({k: v for k, v in base.items() if k != f})
            envs.extend({**base, f: value} for value in _odd_values(f))
    for _ in range(150):
        env = _envelope_base(rng, rng.choice(kinds))
        for _ in range(rng.randint(0, 2)):
            f = rng.choice(fields)
            env[f] = rng.choice(_odd_values(f))
        envs.append(env)
    return {
        "description": (
            "Engine._envelope_problem, why a delivered envelope is malformed (SPEC 7.1), on "
            "envelopes of each kind with each field removed or swapped for odd values (types, "
            "lengths in characters, ids that aren't canonical base64url of 16 bytes) and on "
            "random envelopes: problem is the reason, or null. The Rust runtime must answer the "
            "same (ADR-011). Written by scripts/gen_runtime_vectors.py."
        ),
        "envelopes": [{"env": e, "problem": _envelope_problem(e)} for e in envs],
        "senders": _sender_vectors(),
        "texts": _envelope_texts(),
    }


def _envelope_texts() -> list[dict[str, Any]]:
    """Frames whose text no envelope check sees: a sender spelled with a lone
    surrogate's escape, which ``limits.loads`` refuses as the frame is read
    (JSON can spell one; neither runtime's strings can hold it). ``loaded``
    is whether it was read."""

    out = []
    for escape in ("\\ud800", "\\udfff", "\\ud83d", "\\ud83d\\ude00"):
        env = f'{{"v": 0, "kind": "application", "msg_id": "{b64(bytes(16))}", "sender": "'
        text = (
            env + "s" * 21 + escape + f'", "group_id": "{b64(bytes(16))}", "epoch": 1, "ct": ""}}'
        )
        try:
            loads(text, MAX_PAYLOAD_DEPTH)
            loaded = True
        except ValueError:
            loaded = False
        out.append({"text": text, "loaded": loaded})
    return out


def _sender_vectors() -> list[dict[str, Any]]:
    """The key spaces (SPEC 7.1): what ``inbox_sender``,
    ``unchecked_sender`` and ``journal_key`` make of an envelope of each
    kind, and of one with no kind."""
    from agentconnect.runtime.engine import (  # noqa: PLC0415
        ENVELOPE_KINDS,
        inbox_sender,
        journal_key,
        unchecked_sender,
    )

    envs: list[dict[str, Any]] = [
        {"kind": kind, "sender": "ac:v0:s", "msg_id": "m"}
        for kind in [*sorted(ENVELOPE_KINDS), "other"]
    ]
    envs.append({"sender": "ac:v0:s", "msg_id": "m"})
    return [
        {
            "env": env,
            "inbox_sender": inbox_sender(env),
            "unchecked_sender": unchecked_sender(env),
            "journal_key": journal_key(inbox_sender(env), str(env["msg_id"])),
        }
        for env in envs
    ]


GROUP_FIELDS_ALL = ["group_id", "epoch", "to", "routing"]


def _replay_step(context: bytes, welcome: bool, key: str = "k") -> dict[str, Any]:
    """What ``Engine._replay_entry`` does with an entry: the call it makes,
    and its arguments, recorded by a stand-in engine."""
    import asyncio  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    from agentconnect.runtime.engine import Engine  # noqa: PLC0415 - the vectors' subject

    done: list[dict[str, Any]] = []

    async def finish_knock(env: dict[str, Any], knock_id: str, _gid: bytes, *, sender: str) -> None:
        done.append({"knock_welcome": {"env": env, "knock_id": knock_id, "sender": sender}})

    async def finish_welcome(
        env: dict[str, Any], invite_id: str, _gid: bytes, *, sender: str
    ) -> None:
        done.append({"welcome": {"env": env, "invite_id": invite_id, "sender": sender}})

    async def finish(
        env: dict[str, Any], event: dict[str, Any], *, from_relay: bool, path: str
    ) -> None:
        if event.get("replayed") is not True:
            raise ValueError(event)
        done.append({"message": {"env": env, "from_relay": from_relay, "path": path}})

    engine = SimpleNamespace(
        client=SimpleNamespace(journal_consume=lambda *_: done.append({"drop": True})),
        knocks=SimpleNamespace(finish_welcome=finish_knock),
        _finish_welcome=finish_welcome,
        _finish=finish,
    )
    entry = {"key": key, "welcome": welcome, "group_id": b"g", "context": context, "event": {}}
    asyncio.run(Engine._replay_entry(cast("Engine", engine), entry))
    if len(done) != 1:
        raise ValueError(done)
    return done[0]


def journal_vectors() -> dict[str, Any]:
    """``Engine._replay_entry``'s reading of journal contexts, for
    ``testdata/runtime-journal.json``."""
    from agentconnect.runtime.engine import journal_context  # noqa: PLC0415

    rng = random.Random(SEED + 8)  # noqa: S311 - test vectors, not secrets
    texts: list[str] = []
    for kind in ["application", "commit", "welcome_wrapped", "join_request", "knock"]:
        env = _envelope_base(rng, kind)
        for from_relay in (True, False):
            texts.append(journal_context(env, from_relay=from_relay).decode())
            texts.append(journal_context(env, from_relay=from_relay, invite_id="inv").decode())
            texts.append(journal_context(env, from_relay=from_relay, knock_id="kn").decode())
    base = json.loads(texts[0])
    odd: list[Any] = [True, False, None, 0, 1, 2.5, "", "x", [], ["x"], {}, {"a": 1}]
    for value in odd:
        texts.append(json.dumps({**base, "from_relay": value}))
        texts.append(json.dumps({**base, "invite_id": value}))
        texts.append(json.dumps({**base, "knock_id": value}))
        texts.append(json.dumps({**base, "env": value}))
    texts.append(json.dumps({k: v for k, v in base.items() if k != "from_relay"}))
    texts.append(json.dumps({k: v for k, v in base.items() if k != "env"}))
    texts.append(json.dumps({**base, "env": {**base["env"], "kind": "other"}}))
    texts.append(json.dumps({**base, "env": {**base["env"], "ct": 5}}))
    texts += ["[]", "1", "null", "{", "NaN", '{"env": {}}', "[1e400]"]
    cases = []
    for text in texts:
        for welcome in (False, True):
            if (
                any(isinstance(json.loads(text).get(f), list | dict) for f in ("invite_id",))
                if text.startswith("{") and _parses(text)
                else False
            ):
                continue  # str() of a list or an object: no runtime writes one there
            for key in _entry_keys(text) if welcome else ["k"]:
                cases.append(
                    {
                        "context": text,
                        "welcome": welcome,
                        "key": key,
                        "step": _replay_step(text.encode(), welcome, key),
                    }
                )
    return {
        "description": (
            "Engine._replay_entry's reading of a journal entry's context (ADR-004): contexts "
            "journal_context writes for envelopes of each kind, from the relay or confirmed, "
            "with an invite or a knock, and contexts with each field swapped for odd values or "
            "missing, and ones that aren't JSON objects; for a Welcome's entry and a message's. "
            "step is the call it made: drop (the entry consumed), knock_welcome, welcome or "
            "message, with the arguments it passed. The Rust runtime must read them the same "
            "(ADR-011). Written by scripts/gen_runtime_vectors.py."
        ),
        "contexts": cases,
    }


def _entry_keys(text: str) -> list[str]:
    """The keys a Welcome's entry is tried under: one no runtime writes,
    the envelope's own (``inbox_sender``) and an older daemon's (the
    envelope's sender alone, ``entry_sender``'s legacy case)."""
    from agentconnect.runtime.engine import inbox_sender, journal_key  # noqa: PLC0415

    keys = ["k"]
    ctx = json.loads(text) if _parses(text) else None
    env = ctx.get("env") if isinstance(ctx, dict) else None
    if isinstance(env, dict):
        msg_id = str(env.get("msg_id"))
        keys.append(journal_key(inbox_sender(env), msg_id))
        keys.append(journal_key(str(env.get("sender")), msg_id))
    return list(dict.fromkeys(keys))


def _receive_calls(
    env: dict[str, Any],
    inbox_state: str | None,
    group_status: str | None,
    may_join: bool,
    follows: bool = False,
) -> list[str]:
    """The engine calls ``Engine._handle_env_inner`` makes for ``env``, in
    order, recorded by a stand-in engine answering the three lookups."""
    import asyncio  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    from agentconnect.runtime.engine import Engine  # noqa: PLC0415 - the vectors' subject

    calls: list[str] = []

    def call(name: str) -> Any:
        async def record(*_args: Any) -> None:
            calls.append(name)

        return record

    async def malformed(_env: dict[str, Any], problem: str) -> None:
        calls.append(f"malformed:{problem}")

    async def ack_recorded(_s: str, _m: str, _g: Any, state: str) -> None:
        calls.append(f"ack_recorded:{state}")

    async def settle(_env: dict[str, Any]) -> None:
        calls.append("settle")

    async def ack(_msg_id: str) -> None:
        calls.append("ack")

    async def on_group(group: Any, _env: dict[str, Any]) -> None:
        calls.append(f"group:{group.group_id}")

    def record_inbox(_s: str, _m: str, _g: Any, state: str, _now: int) -> None:
        calls.append(f"record_inbox:{state}")

    def group(gid: str) -> Any:
        return None if group_status is None else SimpleNamespace(group_id=gid, status=group_status)

    engine = SimpleNamespace(
        _malformed=malformed,
        _settle_recorded=settle,
        _ack_recorded=ack_recorded,
        _ack=ack,
        now=lambda: START,
        knocks=SimpleNamespace(on_knock=call("knock")),
        _on_join_request=call("join_request"),
        _on_welcome_env=call("welcome"),
        _may_join=lambda: may_join,
        _park=lambda gid, _env: calls.append(f"park:{gid}"),
        _on_group_message=on_group,
        groups=SimpleNamespace(
            mismatch_leaves=SimpleNamespace(keeps=lambda _g: follows, follow=call("follow"))
        ),
        joined_again=lambda _g: False,
        store=SimpleNamespace(
            inbox_state=lambda s, _m: calls.append(f"inbox_state:{s}") or inbox_state,
            group=group,
            record_inbox=record_inbox,
        ),
    )
    asyncio.run(Engine._handle_env_inner(cast("Engine", engine), env))
    return calls


def _before_core_calls(
    env: dict[str, Any],
    head: dict[str, Any] | None,
    core_epoch: int,
    core_error: str | None = None,
    epoch_read: str = "ok",
) -> list[str]:
    """The engine calls ``Engine._on_group_message`` makes up to and around
    ``client.process``, with the MLS header peek answering ``head`` (``None``:
    it fails), recorded by a stand-in engine."""
    import asyncio  # noqa: PLC0415
    from types import MethodType, SimpleNamespace  # noqa: PLC0415
    from unittest import mock  # noqa: PLC0415

    import agentconnect_core as ac  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415 - the vectors' subject

    calls: list[str] = []

    def peek(_ct: bytes) -> dict[str, Any]:
        if head is None:
            raise ac.AgentConnectError("unparsable")
        return {**head, "group_id": bytes.fromhex(head["group_id"])}

    async def malformed(_env: dict[str, Any], problem: str) -> None:
        calls.append(f"malformed:{problem}")

    async def rejected(_g: str, _env: dict[str, Any], _e: Exception) -> None:
        calls.append("rejected")

    async def ack(_m: str) -> None:
        calls.append("ack")

    async def emit(_g: Any, kind: str, *, cause: str | None = None, **data: Any) -> None:
        calls.append(f"emit:{kind}:{data.get('reason')}:{cause}")

    def process(_gid: bytes, ct: bytes, **kw: Any) -> dict[str, Any]:
        calls.append(f"process:{ct.hex()}:{kw['sender']}")
        if core_error is not None:
            error = ac.AgentConnectError(core_error)
            error.kind = core_error
            raise error
        return {}

    async def finish(*_a: Any, **_kw: Any) -> None:
        calls.append("finish")

    def record_inbox(_s: str, _m: str, _g: Any, state: str, _now: int) -> None:
        calls.append(f"record_inbox:{state}")

    async def mark_out_of_sync(_g: str, reason: str, *, cause: str | None = None) -> None:
        calls.append(f"out_of_sync:{reason}:{cause}")

    def epoch(_gid: bytes) -> int:
        # The core's epoch, read now: a failure that may pass (a panic), or
        # a refusal (a group the core doesn't hold).
        calls.append("core_epoch")
        if epoch_read == "transient":
            raise ac.CoreError("panicked")
        if epoch_read == "refused":
            error = ac.AgentConnectError("unknown group")
            error.kind = "malformed"
            raise error
        return core_epoch

    engine = SimpleNamespace(
        mark_out_of_sync=mark_out_of_sync,
        _malformed=malformed,
        _rejected=rejected,
        _ack=ack,
        emit=emit,
        now=lambda: START,
        failpoints=SimpleNamespace(hit=lambda _n: None),
        client=SimpleNamespace(process=process, epoch=epoch),
        _finish=finish,
        store=SimpleNamespace(record_inbox=record_inbox),
    )
    for name in ("_core_epoch", "_core_epoch_strict", "_dropped_before_core"):
        setattr(engine, name, MethodType(getattr(Engine, name), engine))
    engine._labelled_commit_moved_the_relay = MethodType(
        Engine._labelled_commit_moved_the_relay, engine
    )
    group = SimpleNamespace(group_id=env["group_id"], epoch=core_epoch)
    with mock.patch.object(ac, "peek_header", peek):
        try:
            asyncio.run(Engine._on_group_message(cast("Engine", engine), cast("Any", group), env))
        except ac.CoreError:
            # Retried by the inbound worker: nothing judged, nothing acked.
            calls.append("raised:transient")
    return calls


def _epoch_read_vectors(gid: bytes) -> list[dict[str, Any]]:
    """The core's epoch, read to judge a proposal's or a commit label's
    epoch: a read that may pass retries the message, never judging it
    against epoch 0; a refusal is read as epoch 0, as before."""
    cases: list[dict[str, Any]] = []
    for epoch_read in ("transient", "refused"):
        for kind, head_kind, epoch in (
            ("proposal", "proposal", 5),
            ("commit", "application", 5),
        ):
            env = {
                "v": 0,
                "kind": kind,
                "msg_id": "m",
                "sender": "s",
                "group_id": b64(gid),
                "epoch": epoch,
                "ct": "Y3Q",
            }
            head = {"group_id": gid.hex(), "epoch": epoch, "content_type": head_kind}
            cases.append(
                {
                    "env": env,
                    "head": head,
                    "core_epoch": 5,
                    "epoch_read": epoch_read,
                    "calls": _before_core_calls(env, head, 5, None, epoch_read),
                }
            )
    return cases


def before_core_vectors(rng: random.Random) -> list[dict[str, Any]]:
    """The checks before the core, for ``testdata/runtime-receive.json``."""
    gid = bytes(rng.getrandbits(8) for _ in range(16))
    other = bytes(rng.getrandbits(8) for _ in range(16))
    cases: list[dict[str, Any]] = []
    for kind in ("application", "proposal", "commit"):
        for ct in ("Y3Q", "AAA", "A", "é", "Y3!Q"):
            for head_kind in (None, "application", "proposal", "commit"):
                for head_gid in (gid, other):
                    for head_epoch in (5, 6):
                        for core_epoch in (5, 4):
                            env = {
                                "v": 0,
                                "kind": kind,
                                "msg_id": "m",
                                "sender": "s",
                                "group_id": b64(gid),
                                "epoch": 5,
                                "ct": ct,
                            }
                            head = (
                                None
                                if head_kind is None
                                else {
                                    "group_id": head_gid.hex(),
                                    "epoch": head_epoch,
                                    "content_type": head_kind,
                                }
                            )
                            cases.append(
                                {
                                    "env": env,
                                    "head": head,
                                    "core_epoch": core_epoch,
                                    "calls": _before_core_calls(env, head, core_epoch),
                                }
                            )
                            if head_kind is None:
                                break
                        if head_kind is None:
                            break
    # A commit-labelled envelope whose content is no commit, at an epoch
    # before the core's (the relay replaying old relabelled traffic: only the
    # alert) and at the core's (the relay moved past every member).
    for core_epoch in (5, 4):
        for head_kind in ("application", "proposal"):
            env = {
                "v": 0,
                "kind": "commit",
                "msg_id": "m",
                "sender": "s",
                "group_id": b64(gid),
                "epoch": 4,
                "ct": "Y3Q",
            }
            head = {"group_id": gid.hex(), "epoch": 4, "content_type": head_kind}
            cases.append(
                {
                    "env": env,
                    "head": head,
                    "core_epoch": core_epoch,
                    "calls": _before_core_calls(env, head, core_epoch),
                }
            )
    cases += _epoch_read_vectors(gid)
    # The core refuses a message that passed the checks: another member's
    # message under the envelope's sender (SPEC 7.1), or any other refusal.
    for kind in ("application", "proposal", "commit"):
        for core_error in ("sender_mismatch", "unauthorized"):
            env = {
                "v": 0,
                "kind": kind,
                "msg_id": "m",
                "sender": "s",
                "group_id": b64(gid),
                "epoch": 5,
                "ct": "Y3Q",
            }
            head = {"group_id": gid.hex(), "epoch": 5, "content_type": kind}
            cases.append(
                {
                    "env": env,
                    "head": head,
                    "core_epoch": 5,
                    "core_error": core_error,
                    "calls": _before_core_calls(env, head, 5, core_error),
                }
            )
    return cases


def _finish_calls(
    recorded: str | None,
    group_status: str | None,
    outcome: str,
    *,
    from_relay: bool,
    pending_over: bool,
) -> list[str]:
    """The engine calls ``Engine._finish`` makes (with the real
    ``_ack_recorded``), recorded by a stand-in engine. ``outcome`` is the
    state the effects record, or ``transient``/``fails`` for their failure."""
    import asyncio  # noqa: PLC0415
    import contextlib  # noqa: PLC0415
    import functools  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    from agentconnect.runtime.engine import Engine, TransientError  # noqa: PLC0415

    calls: list[str] = []

    async def apply(_path: str, body: Any) -> str:
        calls.append("apply")
        return str(await body())

    async def effects(*_a: Any, **_kw: Any) -> str:
        calls.append("effects")
        if outcome == "transient":
            raise TransientError("g", "x")
        if outcome == "fails":
            raise ValueError("x")
        return outcome

    async def settle(_env: dict[str, Any]) -> None:
        calls.append("settle")

    async def fail_message(_env: Any, e: Exception, _event: Any) -> str:
        calls.append(f"fail_message:{type(e).__name__}")
        return "failed"

    async def ack(_m: str) -> None:
        calls.append("ack")

    def record_inbox(_s: str, _m: str, _g: Any, state: str, _now: int) -> None:
        calls.append(f"record_inbox:{state}")

    def group(_g: str) -> Any:
        return None if group_status is None else SimpleNamespace(group_id="g", status=group_status)

    engine = SimpleNamespace(
        store=SimpleNamespace(
            inbox_state=lambda _s, _m: recorded,
            group=group,
            record_inbox=record_inbox,
            mark_unacked=lambda _s, _m: calls.append("mark_unacked"),
        ),
        _settle_recorded=settle,
        _causing=lambda _scope: contextlib.nullcontext(),
        _apply=apply,
        _effects=effects,
        _refresh=lambda _g: calls.append("refresh"),
        _fail_message=fail_message,
        client=SimpleNamespace(journal_consume=lambda *_: calls.append("consume")),
        failpoints=SimpleNamespace(hit=lambda _n: None),
        _delivery_wake=SimpleNamespace(set=lambda: calls.append("wake")),
        _pending_over=lambda _g: pending_over,
        _ack=ack,
        _pulse=lambda: calls.append("pulse"),
        now=lambda: START,
    )
    engine._ack_recorded = functools.partial(Engine._ack_recorded, cast("Engine", engine))
    env = {"group_id": "Zw", "sender": "s", "msg_id": "m"}
    try:
        asyncio.run(
            Engine._finish(cast("Engine", engine), env, {}, from_relay=from_relay, path="receive")
        )
    except TransientError:
        calls.append("raised")
    return calls


def finish_vectors() -> list[dict[str, Any]]:
    """``Engine._finish`` across its inputs, for ``testdata/runtime-receive.json``."""
    cases = []
    for recorded in (None, "done", "pending"):
        for group_status in (None, "left", "active"):
            for outcome in ("pending", "done", "dropped", "transient", "fails"):
                for from_relay in (True, False):
                    for pending_over in (False, True):
                        calls = _finish_calls(
                            recorded,
                            group_status,
                            outcome,
                            from_relay=from_relay,
                            pending_over=pending_over,
                        )
                        cases.append(
                            {
                                "recorded": recorded,
                                "group_status": group_status,
                                "outcome": outcome,
                                "from_relay": from_relay,
                                "pending_over": pending_over,
                                "calls": calls,
                            }
                        )
    return cases


def _effects_calls(case: dict[str, Any]) -> tuple[list[str], str | None]:  # noqa: PLR0915
    """The calls ``Engine._effects`` makes for one case, and the state it
    returns, recorded by a stand-in engine answering from the case."""
    import asyncio  # noqa: PLC0415
    from types import MethodType, SimpleNamespace  # noqa: PLC0415
    from unittest import mock  # noqa: PLC0415

    from agentconnect.policy import Decision, Verdict  # noqa: PLC0415
    from agentconnect.runtime import engine as engine_module  # noqa: PLC0415

    calls: list[str] = []

    async def emit(_g: Any, kind: str, **data: Any) -> None:
        # Unsorted: an event's data is stored in its keys' order.
        calls.append(f"emit:{kind}:{json.dumps(data)}")

    def record_inbox(
        _s: str, _m: str, _g: Any, state: str, _now: int, *, delivery: Any = None, hop: Any = None
    ) -> None:
        calls.append(f"record:{state}:{json.dumps(delivery)}:{hop}")

    made = case.get("made")
    delivery = None
    if made is not None and made["delivery"] is not None:
        d = made["delivery"]
        delivery = SimpleNamespace(
            to_json=lambda: d,
            hop=d["hop"],
            kind=d["kind"],
            body=d["body"],
            sender=SimpleNamespace(identity=d["sender"]["identity"]),
            inner=d,
        )

    def make_delivery(_group: Any, _msg_id: str, _event: Any, *, replayed: bool) -> Any:
        calls.append(f"make_delivery:{replayed}")
        if made is None:
            raise ValueError("no delivery made")
        decision = Decision(Verdict(made["verdict"]), made["reason"])
        return delivery, decision, made["kind"], made["hop"]

    def audit(_g: str, _dir: str, **kw: Any) -> None:
        calls.append(
            f"audit:{kw['sender']}:{kw['kind']}:{kw['size']}:{kw['decision']}:{kw['reason']}"
        )

    def violation(_g: str, identity: str, reason: str) -> Any:
        calls.append(f"violation:{identity}:{reason}")
        return case.get("alert")

    def daemon_only(_group: Any, _event: Any) -> bool:
        calls.append("daemon_only")
        return bool(case.get("daemon_only"))

    async def loop_guard(_group: Any, _msg_id: str, identity: str, hop: int) -> None:
        calls.append(f"loop_guard:{identity}:{hop}")

    async def accept(_g: str, _epoch: int, _identity: str, _inst: str, grant: Any) -> None:
        calls.append(f"floor:{json.dumps(grant, sort_keys=True)}")

    async def hold(_group: Any, _sender: str, _delivery: Any, size: int) -> None:
        calls.append(f"hold:{size}")

    async def after_commit(_g: str, _event: Any, _env: Any, *, own: bool) -> None:
        calls.append(f"after_commit:{own}")

    async def removed(_g: str, _event: Any, *, legacy: bool) -> None:
        calls.append("removed")

    async def leave_proposed(_g: str, _member: Any) -> None:
        calls.append("leave_proposed")

    def outbox_woken() -> None:
        pass

    def defer(fn: Any) -> None:
        # The outbox's wake after a commit is the Rust host's own, in its
        # `after_commit` and `removed`: only the delivery's is a call here.
        if fn is not outbox_woken:
            calls.append("defer_wake")

    engine = SimpleNamespace(
        now=lambda: START,
        store=SimpleNamespace(
            record_inbox=record_inbox,
            bump_messages=lambda _g: calls.append("bump"),
            kv_set=lambda k, _v: calls.append(
                "own_confirmed" if k.startswith("own-commit-confirmed/") else "close_pending"
            ),
        ),
        emit=emit,
        _daemon_only=daemon_only,
        _make_delivery=make_delivery,
        safety=SimpleNamespace(
            audit=audit,
            violation=violation,
            transcribe=lambda *_a: calls.append("transcribe"),
        ),
        _tier_turns=lambda _g: None,
        _loop_guard=loop_guard,
        floor=SimpleNamespace(accept=accept),
        _hold_inbound=hold,
        _defer=defer,
        _delivery_wake=SimpleNamespace(set=lambda: None),
        _outbox_wake=SimpleNamespace(set=outbox_woken),
        groups=SimpleNamespace(
            after_commit=after_commit, on_removed=removed, on_leave_proposed=leave_proposed
        ),
        _journalled_by_an_older_daemon=lambda _k: False,
    )
    engine._record_done = MethodType(engine_module.Engine._record_done, engine)

    async def heard(_group: Any, mailbox: str, epoch: int, *, replayed: bool) -> None:
        calls.append(f"heard:{mailbox}:{epoch}:{replayed}")

    engine.forks = SimpleNamespace(heard=heard)

    async def on_beacon(_group: Any, identity: str, epoch: int, body: Any) -> None:
        calls.append(f"on_beacon:{identity}:{epoch}:{json.dumps(body, sort_keys=True)}")

    engine.freshness = SimpleNamespace(on_beacon=on_beacon)
    engine._count_message = MethodType(engine_module.Engine._count_message, engine)
    group = SimpleNamespace(group_id="g", policy={})
    event = case["event"]
    env = {"sender": "s", "msg_id": "m", "epoch": case["env_epoch"]}
    with (
        mock.patch.object(engine_module, "_max_turns", return_value=case["max_turns"]),
        mock.patch.object(engine_module, "_floor_inner", return_value=case.get("grant")),
    ):
        try:
            state = asyncio.run(
                engine_module.Engine._effects(
                    cast("Any", engine), cast("Any", group), env, event, from_relay=True
                )
            )
        except ValueError:
            return calls, None
    return calls, state


def effects_vectors() -> dict[str, Any]:
    """``Engine._effects`` across its branches, for ``testdata/runtime-effects.json``."""
    delivery = {
        "kind": "a2a.message",
        "hop": 2,
        "body": {"text": "x"},
        "sender": {"identity": "ac:v0:p", "mailbox_id": "mb"},
    }
    close = {**delivery, "kind": "control.close", "body": {"reason": "r" * 250}}
    close_no_reason = {**delivery, "kind": "control.close", "body": {"reason": 5}}
    # SPEC 9.5: a beacon names the epoch it was sealed in, or it is dropped.
    beacon = {**delivery, "kind": "control.beacon", "hop": None, "body": {"epoch": 1, "at": START}}
    beacon_elsewhere = {**beacon, "body": {"epoch": 2, "at": START}}
    no_hop = {**delivery, "hop": None}
    close_no_sender = {**close, "sender": {"identity": None, "mailbox_id": "mb"}}
    makes: list[Any] = [None]
    for verdict, d in (
        ("deliver", delivery),
        ("deliver_as_context", delivery),
        ("hold_for_approval", delivery),
        ("deliver", close),
        ("hold_for_approval", close),
        ("deliver", close_no_reason),
        ("deliver", beacon),
        ("deliver", beacon_elsewhere),
        ("deliver", no_hop),
        ("deliver", close_no_sender),
        ("drop", None),
    ):
        for hop in (None, 3, 30):
            makes.append(
                {
                    "delivery": d,
                    "verdict": verdict,
                    "reason": "" if d is not None else "rate",
                    "kind": "k",
                    "hop": hop,
                }
            )
    cases: list[dict[str, Any]] = []
    for etype in ("commit", "own_commit_confirmed", "removed", "leave_proposed", "other"):
        cases.append({"event": {"type": etype, "member": "x"}, "env_epoch": 1, "max_turns": 20})
    for make in makes:
        for daemon_only in (False, True):
            for grant in (None, {"holder": "x"}):
                for replayed in (False, True):
                    for alert in (None, {"count": 3}):
                        event = {
                            "type": "application",
                            "epoch": 1,
                            "sender": {
                                "identity": "ac:v0:p",
                                "instance_id_hex": "00",
                                "mailbox_id": "mb",
                            },
                            "plaintext": "héllo",
                        }
                        if replayed:
                            event["replayed"] = True
                        cases.append(
                            {
                                "event": event,
                                "env_epoch": 1,
                                "max_turns": 20,
                                "made": make,
                                "daemon_only": daemon_only,
                                "grant": grant,
                                "alert": alert,
                            }
                        )
    cases.append(
        {
            "event": {
                "type": "application",
                "epoch": 2,
                "plaintext": "x",
                "sender": {"identity": "p", "mailbox_id": "mb"},
            },
            "env_epoch": 1,
            "max_turns": 20,
        }
    )
    for case in cases:
        case["calls"], case["state"] = _effects_calls(case)
        case["size"] = len(case["event"].get("plaintext", ""))
    return {
        "description": (
            "Engine._effects, one processed group event's effects inside its transaction: for "
            "each event type, and for an application message across the delivery made (none, "
            "each verdict, a close request with a long reason or none or no sender, "
            "a beacon in its epoch or another, a delivery with no hop), its hop against the "
            "loop guard's limit, a daemon-only message, a floor grant, a replay, a violation "
            "alert and an epoch that disagrees: calls is what it asked of the pieces, in order, "
            "and state the inbox state it recorded (null: making the delivery failed). size is "
            "the plaintext's length. The Rust runtime must do the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "cases": cases,
    }


def _inbound_fields(m: Any) -> str:
    """The fields of a policy ``Inbound`` the runtime fills, as one string."""
    fields = (
        "group_id",
        "sender",
        "instance",
        "size",
        "owner",
        "hop",
        "max_turns",
        "addressed",
        "replayed",
        "requested",
        "progress",
        "trigger",
        "card_changed",
        "card_problem",
        "admitted",
    )
    return json.dumps({f: getattr(m, f) for f in fields}, sort_keys=True)


def _make_calls(case: dict[str, Any]) -> dict[str, Any]:
    """What ``Engine._make_delivery`` asks and makes for one case, recorded
    by a stand-in engine answering from the case."""
    from types import SimpleNamespace  # noqa: PLC0415

    from agentconnect.policy import Decision, Verdict  # noqa: PLC0415
    from agentconnect.runtime.engine import Engine  # noqa: PLC0415

    calls: list[str] = []
    answers = case["answers"]

    def task_facts(_group: Any, identity: str, instance: str, _inner: Any) -> Any:
        calls.append(f"task_facts:{identity}:{instance}")
        facts = answers["facts"]
        if facts is None:
            raise ValueError("facts")
        return facts["hop"], facts["addressed"], facts["granting"], facts["state"], facts["trigger"]

    def decision(answer: Any) -> Any:
        return None if answer is None else Decision(Verdict(answer[0]), answer[1])

    def admit(m: Any) -> Any:
        calls.append(f"admit:{_inbound_fields(m)}")
        return decision(answers["admit"])

    def inbound(m: Any) -> Any:
        calls.append(f"inbound:{_inbound_fields(m)}")
        return decision(answers["inbound"])

    def ending(_g: str, identity: str, _instance: str) -> Any:
        calls.append(f"ending:{identity}")
        return decision(answers["ending"])

    def judge(_g: str, epoch: int, identity: str, _instance: str, _inner: Any) -> Any:
        calls.append(f"floor:{epoch}:{identity}")
        return None if answers["floor_ignores"] else object()

    engine = SimpleNamespace(
        me="ac:v0:me",
        now=lambda: START,
        _dropped_hop=lambda _g, _inner: answers["dropped_hop"],
        _task_facts=task_facts,
        _ending=ending,
        _tier_turns=lambda _g: None,
        _drain_exempt=lambda _g, _i: False,
        _card_changed=lambda _g, _i, _inner: answers["card_changed"],
        _card_problem=lambda _inner: answers["card_problem"],
        safety=SimpleNamespace(
            admit=admit,
            inbound=inbound,
            settings=lambda _g: SimpleNamespace(frame_text=answers["frame_text"]),
        ),
        floor=SimpleNamespace(judge=judge),
        store=SimpleNamespace(
            record_hop=lambda _g, msg_id, hop, _now: calls.append(f"record_hop:{msg_id}:{hop}"),
            record_asked=lambda _g, msg_id, *, task_id, sender, now: calls.append(
                f"record_asked:{msg_id}:{task_id}:{sender}"
            ),
            task_entered=lambda _g, granting, identity, state, *, terminal: calls.append(
                f"task_entered:{granting}:{identity}:{state}:{terminal}"
            ),
            members=lambda _g: [SimpleNamespace(identity="ac:v0:p", verified=answers["verified"])],
        ),
        _reset_loop_guard=lambda _g: calls.append("reset_loop_guard"),
        _triggered=lambda _g, hop, msg_id, identity: calls.append(
            f"triggered:{hop}:{msg_id}:{identity}"
        ),
        _display_name=lambda _g, _i: answers["display_name"],
        groups=SimpleNamespace(trust_of=lambda _g, _i, verified: tuple(answers["trust_of"])),
        _trust_state=lambda _g: {"verified": "1 of 2"},
    )
    group = SimpleNamespace(
        group_id="g",
        policy={"owner": "ac:v0:owner", "loop_guard": {"max_agent_turns": answers["max_turns"]}},
        purpose="Ops",
    )
    event = {
        "plaintext": case["plaintext"].encode(),
        "epoch": 3,
        "sender": {"identity": case["identity"], "instance_id_hex": "0a"},
    }
    try:
        delivery, made, kind, hop = Engine._make_delivery(
            cast("Any", engine), cast("Any", group), "m1", event, replayed=case["replayed"]
        )
    except ValueError:
        return {"calls": calls, "raised": True}
    return {
        "calls": calls,
        "delivery": None if delivery is None else json.dumps(delivery.to_json()),
        "verdict": str(made.verdict),
        "reason": made.reason,
        "kind": kind,
        "hop": hop,
    }


def make_vectors() -> dict[str, Any]:
    """``Engine._make_delivery`` across its branches, for
    ``testdata/runtime-make.json``."""
    rng = random.Random(SEED + 11)  # noqa: S311 - test vectors, not secrets
    texts = [
        json.dumps(
            {
                "kind": "a2a.message",
                "body": {"parts": [{"text": "hé"}], "b": 1, "a": 2},
                "hop": 2,
                "to": ["ac:v0:me"],
                "reply_to": ["x"],
            }
        ),
        json.dumps({"kind": "a2a.message", "origin": "human", "body": {"parts": [{"text": "x"}]}}),
        json.dumps({"kind": "a2a.task_cancel", "body": {"id": "t1"}, "hop": 1}),
        json.dumps({"kind": "a2a.message", "body": {"taskId": "t" * 300, "parts": []}, "hop": 1}),
        json.dumps({"kind": "a2a.task_status", "body": {"taskId": "t1", "status": {}}, "hop": 3}),
        json.dumps({"kind": "control.floor", "body": {"mode": "open"}, "hop": 0}),
        json.dumps({"kind": "control.resume", "origin": "human", "body": {"zz": 1}}),
        json.dumps({"kind": "control.close", "body": {"reason": "done", "extra": 1}}),
        json.dumps({"kind": "control.close", "hop": 0}),
        json.dumps({"kind": "a2a.task_cancel", "body": {"id": "t1"}, "hop": 1}),
        json.dumps({"kind": "a2a.task_cancel", "hop": 1}),
        json.dumps(
            {
                "kind": "a2a.agent_card",
                "body": {
                    "url": "https://agent.example.org",
                    "name": "Agent",
                    "version": "1",
                    "description": "d",
                    "skills": [],
                    "extra": 1,
                },
            }
        ),
        json.dumps({"kind": "a2a.message", "body": "not an object"}),
        json.dumps({"kind": "x.unknown", "body": {}}),
        json.dumps({"kind": 5}),
        json.dumps({"kind": "a2a.message", "hop": -1}),
        "not json",
        "[1]",
    ]
    facts_options: list[Any] = [
        None,
        {"hop": 2, "addressed": True, "granting": None, "state": None, "trigger": False},
        {"hop": 3, "addressed": False, "granting": "t1", "state": "completed", "trigger": True},
        {"hop": 30, "addressed": True, "granting": "t1", "state": "working", "trigger": True},
    ]
    verdicts: list[Any] = [
        ["deliver", ""],
        ["deliver_as_context", "not_addressed"],
        ["hold_for_approval", "require_approval"],
        ["drop", "rate_limited"],
    ]
    cases = []
    for text in texts:
        for facts in facts_options:
            for inbound in verdicts:
                for admit in (None, ["drop", "rate_limited"]):
                    answers = {
                        "facts": facts,
                        "admit": admit,
                        "inbound": inbound,
                        "ending": rng.choice([None, None, None, ["drop", "connection_ending"]]),
                        "floor_ignores": rng.random() < 0.5,
                        "dropped_hop": rng.choice([None, 4]),
                        "card_changed": rng.random() < 0.5,
                        "card_problem": rng.choice(["", "malformed"]),
                        "frame_text": rng.random() < 0.5,
                        "verified": rng.random() < 0.5,
                        "display_name": rng.choice([None, "Pat"]),
                        "trust_of": rng.choice([["verified", None], ["auto", "anchor-1"]]),
                        "max_turns": 20,
                    }
                    case = {
                        "plaintext": text,
                        "identity": rng.choice(["ac:v0:p", "ac:v0:me"]),
                        "replayed": rng.random() < 0.3,
                        "answers": answers,
                    }
                    case["made"] = _make_calls(case)
                    cases.append(case)
    return {
        "description": (
            "Engine._make_delivery, a received application message's safety decision and "
            "delivery: inner messages of each kind (content, a human's, requests, a task "
            "update, a floor grant, a resume, a close, a non-object body, unknown and "
            "malformed), across the task facts read or failing, the connection ending, the "
            "policy's admission and decision, the floor's judgement and the rest of what the "
            "runtime answers: made.calls is what it asked, in order, with the policy Inbound "
            "fields it filled; made.delivery is Delivery.to_json's JSON text, or raised where "
            "reading the facts failed after the message was counted. The Rust runtime must "
            "make the same (ADR-011). Written by scripts/gen_runtime_vectors.py."
        ),
        "cases": cases,
    }


_DELIVER_DEFAULTS: dict[str, Any] = {
    "pending_groups": [],
    "pending": [],
    "row_state": "pending",
    "pending_load": [0, None],
    "delivered_to": False,
    "take_unacked": [],
    "settle": 0,
    "mark": False,
    "flags": None,
    "record": None,
    "unavailable": None,
    "gated": False,
    "ending": False,
    "view": {"group_id": "g"},
    "members": [],
    "trust_of": ["unverified", None],
    "trust_state": {"verified": False},
    "tier": False,
    "triggered": None,
    "deliver": "ack",
    "failed_report": 1,
}

# The calls a store or adapter failure can end a worker at: the rest are
# in memory (or a transaction's bounds) and can't fail.
_DELIVER_FALLIBLE = (
    "pending_groups",
    "pending",
    "row_state",
    "pending_load",
    "delivered_to",
    "take_unacked",
    "settle",
    "mark",
    "flags",
    "kv_set",
    "record",
    "set_state",
    "audit",
    "put_card",
    "display_name",
    "unavailable",
    "names",
    "gated",
    "ending",
    "view",
    "members",
    "trust_of",
    "trust_state",
    "tier",
    "triggered",
    "emit",
    "ack",
)


def _deliver_calls(case: dict[str, Any]) -> dict[str, Any]:  # noqa: PLR0915 - one stand-in per call
    """What ``Engine._deliver_group`` (or ``Engine._start_deliveries``) asks
    of a stand-in engine answering from ``case["answers"]``, in order; and
    what it leaves behind. A call at index ``fail_at`` raises a store
    error after it is recorded."""
    import asyncio  # noqa: PLC0415
    import copy  # noqa: PLC0415
    import sqlite3  # noqa: PLC0415
    from types import MethodType, SimpleNamespace  # noqa: PLC0415
    from unittest import mock  # noqa: PLC0415

    from agentconnect.adapter import DeliveryResult  # noqa: PLC0415
    from agentconnect.runtime import engine as engine_module  # noqa: PLC0415

    calls: list[str] = []
    answers = {k: list(v) for k, v in case["answers"].items()}

    def call(line: str, method: str | None = None) -> Any:
        calls.append(line)
        if len(calls) - 1 == case.get("fail_at"):
            raise sqlite3.OperationalError("injected")
        if method is None:
            return None
        # Each a copy: the engine extends lists it is handed (``acks += ...``),
        # and the generator's answers share them.
        queue = answers.get(method)
        if queue is not None and queue:
            return copy.deepcopy(queue.pop(0))
        return copy.deepcopy(case["names"] if method == "names" else _DELIVER_DEFAULTS[method])

    class Tx:
        def __enter__(self) -> None:
            calls.append("tx")

        def __exit__(self, exc: Any, *_rest: Any) -> None:
            if exc is None:
                calls.append("commit")

    def row(r: dict[str, Any]) -> Any:
        return SimpleNamespace(**r)

    def flagged(key: str) -> Any:
        got = call(f"flags:{key}", "flags")
        return None if got is None else json.dumps(got)

    store = SimpleNamespace(
        tx=Tx,
        pending_groups=lambda: call("pending_groups", "pending_groups"),
        pending_deliveries=lambda g, limit=None, adapter=None, after=0: [
            row(r) for r in call(f"pending:{g}:{limit}:{adapter}:{after}", "pending")
        ],
        inbox_row_state=lambda seq: call(f"row_state:{seq}", "row_state"),
        pending_load=lambda g: tuple(call(f"pending_load:{g}", "pending_load")),
        delivered_to=lambda seq, n: call(f"delivered_to:{seq}:{n}", "delivered_to"),
        take_unacked=lambda g, pending_too=False: call(
            f"take_unacked:{g}:{pending_too}", "take_unacked"
        ),
        settle_deliveries=lambda g, names: call(f"settle:{g}:{json.dumps(names)}", "settle"),
        mark_delivered=lambda seq, n, names: call(f"mark:{seq}:{n}:{json.dumps(names)}", "mark"),
        kv_get=flagged,
        kv_set=lambda key, text: call(f"kv_set:{key}:{text}"),
        set_inbox_state=lambda seq, state: call(f"set_state:{seq}:{state}"),
        members=lambda g: [SimpleNamespace(**m) for m in call(f"members:{g}", "members")],
        put_card=lambda g, i, body: call(f"put_card:{g}:{i}:{json.dumps(body)}"),
        set_display_name=lambda g, i, name: call(f"display_name:{g}:{i}:{name}"),
    )

    def audit(g: str, _direction: str, **kw: Any) -> None:
        decision = getattr(kw["decision"], "value", kw["decision"])
        call(
            f"audit:{g}:{kw['sender']}:{kw['msg_id']}:{kw['kind']}:{kw['size']}:"
            f"{decision}:{kw['reason']}"
        )

    def record(g: str, kind: str, cause: str, data: Any) -> Any:
        return call(f"record:{g}:{kind}:{cause}:{json.dumps(data)}", "record")

    async def emit(g: str, kind: str, **kw: Any) -> None:
        call(f"emit:{g}:{kind}:{json.dumps(kw)}")

    async def ack(msg_id: str) -> None:
        call(f"ack:{msg_id}")

    async def sleep(_seconds: float) -> None:
        call("sleep")

    def tier_limits(g: str) -> Any:
        return {"max_turns": 1} if call(f"tier:{g}", "tier") else None

    def ending(g: str, identity: str, instance: str) -> Any:
        return "ending" if call(f"ending:{g}:{identity}:{instance}", "ending") else None

    def triggered(g: str, delivery: Any) -> Any:
        return call(f"triggered:{g}:{json.dumps(delivery.to_json())}", "triggered")

    engine: Any = SimpleNamespace(
        me="ac:v0:me",
        now=lambda: START,
        store=store,
        safety=SimpleNamespace(audit=audit),
        groups=SimpleNamespace(
            trust_of=lambda g, i, v: tuple(call(f"trust_of:{g}:{i}:{v}", "trust_of"))
        ),
        options=SimpleNamespace(backoff_rng=random.Random(0)),  # noqa: S311 - jitter only
        failpoints=SimpleNamespace(hit=lambda _name: None),
        adapter_names=lambda g: call(f"names:{g}", "names"),
        unavailable=lambda g: call(f"unavailable:{g}", "unavailable"),
        _gated=lambda g: call(f"gated:{g}", "gated"),
        _ending=ending,
        _view=lambda g: call(f"view:{g}", "view"),
        _trust_state=lambda g: call(f"trust_state:{g}", "trust_state"),
        tier_limits=tier_limits,
        _triggered_adapter=triggered,
        _failed_report=lambda key: call(f"failed_report:{key[0]}:{key[1]}", "failed_report"),
        _failed_counted=lambda key, *, reported: call(
            f"failed_counted:{key[0]}:{key[1]}:{reported}"
        ),
        emit=emit,
        _ack=ack,
        _record=record,
        _notify_soon=lambda events: call(f"notify:{json.dumps(events)}"),
        _pulse=lambda: call("pulse"),
        _sleep=sleep,
        _settled={("inbox", g): tuple(n) for g, n in case.get("settled", {}).items()},
        _cursors={("g", "a"): case["cursor"]} if case.get("cursor") else {},
        _cursor_gen={},
    )
    for name in (
        "_flagged",
        "_check_held",
        "_check_stalled",
        "_pending_over",
        "_release",
        "_drop_if_ending",
        "_framed",
        "_keep_card",
        "_hand_over",
        "_undeliverable",
    ):
        setattr(engine, name, MethodType(getattr(engine_module.Engine, name), engine))

    def rewind(g: str) -> None:
        for key in [k for k in engine._cursors if k[0] == g]:
            del engine._cursors[key]
        engine._cursor_gen[g] = engine._cursor_gen.get(g, 0) + 1

    async def deliver(view: Any, _sender: Any, _to: Any, delivery: Any) -> Any:
        got = call(
            f"deliver:a:{json.dumps(view)}:{json.dumps(delivery.to_json())}",
            "deliver",
        )
        if got == "raise":
            raise RuntimeError("adapter")
        if got == "unicode":
            raise UnicodeEncodeError("utf-8", "x", 0, 1, "lone surrogate")
        if got == "ack_rewind":
            rewind("g")
            return DeliveryResult.ACK
        return DeliveryResult.ACK if got == "ack" else DeliveryResult.RETRY

    adapter = SimpleNamespace(name="a", deliver=deliver)

    def start_worker(g: str, adapter: Any) -> Any:
        calls.append(f"start:{g}:{adapter.name}")
        return asyncio.sleep(0)

    engine._deliver_group = start_worker
    engine.adapters = {n: SimpleNamespace(name=n) for n in ("a", "b", "c")}

    async def run() -> None:
        if case["run"] == "start":
            workers = {(g, n): asyncio.ensure_future(asyncio.sleep(0)) for g, n in case["running"]}
            await engine_module.Engine._start_deliveries(engine, workers)
        else:
            await engine_module.Engine._deliver_group(engine, "g", cast("Any", adapter))

    failed = False
    with mock.patch.object(engine_module, "LOG"):
        try:
            asyncio.run(run())
        except (sqlite3.OperationalError, KeyError):
            failed = True
    out: dict[str, Any] = {"calls": calls, "failed": failed}
    if case["run"] == "start":
        out["settled"] = {g: list(n) for (_, g), n in engine._settled.items()}
    else:
        out["cursor"] = engine._cursors.get(("g", "a"), 0)
        out["generation"] = engine._cursor_gen.get("g", 0)
    return out


def _stored_delivery(rng: random.Random, seq: int) -> dict[str, Any]:
    """A pending row's delivery as the runtimes store it, or an older or
    odd variant of it."""
    kind = rng.choice(["a2a.message", "a2a.message", "a2a.agent_card", "control.capabilities"])
    body: dict[str, Any] = {"text": "hé"}
    if kind == "a2a.agent_card":
        # In the order a card is laid out (name, version, description, skills),
        # which isn't sorted: the stored text is compared as it is.
        body = {
            "name": rng.choice(["Pat", "N" * 100, "", 5, "Zoë"]),
            "version": "1",
            "description": "d",
            "skills": [],
        }
        if rng.random() < 0.2:
            del body["name"]
    d: dict[str, Any] = {
        "group_id": "g",
        "msg_id": f"m{seq}",
        "kind": kind,
        "body": body,
        "sender": {
            "identity": rng.choice(["ac:v0:p", "ac:v0:p", "ac:v0:me", "ac:v0:q"]),
            "instance_id": rng.choice(["00", "01"]),
            "display_name": rng.choice(["Pat", None]),
            "verified": rng.random() < 0.3,
            "trust": rng.choice(["unverified", "auto", "verified"]),
            "anchor": rng.choice([None, "anchor-1"]),
        },
        "to": rng.choice([[], ["ac:v0:me"]]),
        "addressed_to_me": rng.random() < 0.6,
        "scope": "s",
        "trust_state": {"verified": False},
        "origin": "o",
        "hop": rng.randint(0, 9),
        "inner": {"kind": kind, "body": body, "msg_id": f"m{seq}"},
        "untrusted": True,
        "frame_text": rng.random() < 0.7,
        "tier": rng.choice([None, None, "restricted"]),
    }
    for key in ("trust", "anchor", "display_name"):
        if rng.random() < 0.15:
            del d["sender"][key]
    for key in ("untrusted", "frame_text", "tier"):
        if rng.random() < 0.15:
            del d[key]
    if rng.random() < 0.2:
        items = list(d.items())
        rng.shuffle(items)
        d = dict(items)
    if rng.random() < 0.02:
        del d["to"]  # not a delivery either runtime writes: the worker ends
    return d


def _deliver_answers(rng: random.Random, rows: list[dict[str, Any]]) -> dict[str, Any]:
    def some(options: list[Any], n: int = 4) -> list[Any]:
        return [rng.choice(options) for _ in range(n)]

    pending = [rows]
    if rng.random() < 0.4:
        pending.append(rows[: rng.randint(0, len(rows))])
    return {
        "pending": pending,
        "names": some([["a", "b"], ["a", "b"], ["a"], ["b"]], 6),
        "gated": some([False] * 8 + [True], 6),
        "row_state": some(["pending"] * 6 + ["done", None]),
        "ending": some([False] * 6 + [True]),
        "members": some(
            [
                [],
                [{"identity": "ac:v0:p", "verified": True, "display_name": "Pat"}],
                [{"identity": "ac:v0:p", "verified": False, "display_name": None}],
                [{"identity": "ac:v0:q", "verified": True, "display_name": "Q"}],
            ]
        ),
        "trust_of": some([["unverified", None], ["auto", "anchor-1"], ["verified", None]]),
        "trust_state": some([{"verified": False}, {"verified": True, "epoch": 3}]),
        "tier": some([False] * 4 + [True]),
        "triggered": some([None, "a", "b"]),
        "view": some([{"group_id": "g", "name": "G"}] * 5 + [None]),
        "deliver": some(["ack"] * 5 + ["retry", "raise", "unicode", "ack_rewind"], 6),
        "failed_report": some([1, 3, None]),
        "mark": some([False, True]),
        "flags": some([None, None, {}, {"g": ["a"]}, {"h": ["b"]}]),
        "pending_load": some([[0, None], [10, START - 5], [(64 << 20) + 1, START - 1]]),
        "delivered_to": some([False, True]),
        "take_unacked": some([[], [], ["m1"], ["m7", "m8"]]),
        "record": some([None, {"event_id": "e1"}]),
    }


def _start_answers(rng: random.Random) -> dict[str, Any]:
    def some(options: list[Any], n: int = 4) -> list[Any]:
        return [rng.choice(options) for _ in range(n)]

    return {
        "pending_groups": [rng.choice([[], ["g"], ["g", "h"], ["h", "g"]])],
        "flags": some([None, {}, {"g": ["a"]}, {"k": []}, {"h": None}, {"g": None}], 8),
        "pending_load": some([[0, None], [10, START - 5], [(64 << 20) + 1, None]], 8),
        "pending": some([[], [{"seq": 4, "msg_id": "m4", "group_id": "g", "delivery": {}}]]),
        "delivered_to": some([False, True], 6),
        "take_unacked": some([[], ["m1"], ["m2", "m3"]], 6),
        "record": some([None, {"event_id": "e1"}, {"event_id": "e2"}], 6),
        "unavailable": some([None, None, ["x"], []]),
        "names": some([["a", "b"], ["a"], [], ["c", "a"]], 8),
        "settle": some([0, 0, 2]),
        "gated": some([False, False, True]),
    }


def deliver_vectors() -> dict[str, Any]:
    """``Engine._deliver_group`` and ``Engine._start_deliveries``, for
    ``testdata/runtime-deliver.json``."""
    rng = random.Random(SEED + 12)  # noqa: S311 - test vectors, not secrets
    cases: list[dict[str, Any]] = []
    for _ in range(75):
        rows: list[dict[str, Any]] = [
            {
                "seq": seq,
                "msg_id": f"m{seq}",
                "group_id": "g",
                "delivery": _stored_delivery(rng, seq),
            }
            for seq in sorted(rng.sample(range(1, 40), rng.randint(1, 4)))
        ]
        if rng.random() < 0.1:
            rows[0]["delivery"] = None
        cases.append(
            {
                "run": "deliver_group",
                "names": ["a", "b"],
                "cursor": rng.choice([0, 0, 3]),
                "answers": _deliver_answers(rng, rows),
            }
        )
    for _ in range(64):
        cases.append(
            {
                "run": "start",
                "names": ["a"],
                "running": rng.choice([[], [["g", "a"]], [["h", "c"]]]),
                "settled": rng.choice([{}, {"g": ["a", "b"]}, {"g": ["a"]}]),
                "answers": _start_answers(rng),
            }
        )
    out = []
    for case in cases:
        case["want"] = _deliver_calls(case)
        fallible = [
            i
            for i, line in enumerate(case["want"]["calls"])
            if line.split(":")[0] in _DELIVER_FALLIBLE
        ]
        out.append(case)
        if fallible and rng.random() < 0.5:
            failing = {**case, "fail_at": rng.choice(fallible)}
            del failing["want"]
            failing["want"] = _deliver_calls(failing)
            out.append(failing)
    return {
        "description": (
            "Engine._deliver_group, one group's pending deliveries to one adapter, and "
            "Engine._start_deliveries, which group and adapter gets a worker, run against a "
            "stand-in engine answering each call from answers (each list in call order, then "
            "a default): rows of every stored variant (older ones without the later fields, "
            "keys in another order, an Agent Card, a row the runtimes don't write), the group "
            "gated or its adapter taken out, rows settled meanwhile or whose sender's "
            "connection is ending, framing with the sender's current trust, a restricted "
            "tier and the triggered adapter, each adapter outcome (ack, retry, raising, "
            "unencodable, an older row turning pending meanwhile), and the pending limits "
            "and held adapters checked on release. A case with fail_at raises a store error "
            "at that call: the worker ends there. want.calls is every call in order, the "
            "delivery handed over as Delivery.to_json's JSON text; want.failed whether it "
            "ended on an error, and the cursors or settled lists it left. The Rust runtime "
            "must do the same (ADR-011). Written by scripts/gen_runtime_vectors.py."
        ),
        "cases": out,
    }


def _emit_calls(case: dict[str, Any]) -> dict[str, Any]:
    """What ``Engine.emit`` asks of a stand-in engine for a case's emits, in
    order, inside the case's scope (``_causing``) and batch, if any."""
    import asyncio  # noqa: PLC0415
    import copy  # noqa: PLC0415
    from types import MethodType, SimpleNamespace  # noqa: PLC0415
    from unittest import mock  # noqa: PLC0415

    from agentconnect.runtime import engine as engine_module  # noqa: PLC0415

    calls: list[str] = []
    answers = {k: list(v) for k, v in case["answers"].items()}

    def answer(method: str, default: Any) -> Any:
        queue = answers.get(method)
        return copy.deepcopy(queue.pop(0)) if queue is not None and queue else default

    def ask(line: str, method: str, default: Any) -> Any:
        calls.append(line)
        return answer(method, default)

    def add_event(  # noqa: PLR0913 - the store's signature
        g: Any, kind: str, data: Any, now: int, event_id: str, *, agent: bool, restricted: bool
    ) -> bool:
        line = f"add:{g}:{kind}:{json.dumps(data)}:{now}:{event_id}"
        return bool(ask(f"{line}:{agent}:{restricted}", "new", True))

    store = SimpleNamespace(
        add_event=add_event,
        event_notified=lambda event_id: ask(f"notified:{event_id}", "notified", False),
        agent_visible=lambda event_id: ask(f"agent_visible:{event_id}", "agent_visible", True),
        mark_notified=lambda event_id: calls.append(f"mark:{event_id}"),
    )
    engine: Any = SimpleNamespace(
        now=lambda: START,
        store=store,
        hidden_from_agent=lambda g: ask(f"hidden:{g}", "hidden", False),
        visible_to_restricted=lambda g: ask(f"restricted:{g}", "restricted", False),
        _event_wake=SimpleNamespace(set=lambda: calls.append("wake")),
        _pulse=lambda: calls.append("pulse"),
        _cause=None,
        _batch=[] if case["batch"] else None,
    )
    for name in ("_record", "_event_id", "_causing", "_notify", "_queue_event"):
        setattr(engine, name, MethodType(getattr(engine_module.Engine, name), engine))

    async def run() -> None:
        for e in case["emits"]:
            await engine_module.Engine.emit(
                engine, e["group_id"], e["kind"], cause=e["cause"], **e["data"]
            )

    with (
        mock.patch.object(engine_module, "LOG"),
        mock.patch.object(engine_module, "new_msg_id", return_value="ONE-OFF"),
    ):
        if case["scope"] is None:
            asyncio.run(run())
        else:
            with engine._causing(case["scope"]):
                asyncio.run(run())
    batch = None if engine._batch is None else [e.event_id for e in engine._batch]
    return {"calls": calls, "batch": batch}


def _emit_value(rng: random.Random) -> Any:
    return rng.choice(["m1", "réq", "", 0, 7, -3, True, False, 1.5, None])


def emit_vectors() -> dict[str, Any]:
    """``Engine.emit`` and the ids it derives, for ``testdata/runtime-emit.json``."""
    rng = random.Random(SEED + 13)  # noqa: S311 - test vectors, not secrets
    from agentconnect.runtime.engine import HUMAN_EVENTS  # noqa: PLC0415

    kinds = [*sorted(HUMAN_EVENTS)[:4], "member_joined", "epoch_changed", "joined", "sené"]
    fields = ["msg_id", "request_id", "invite_id", "knock_id", "epoch", "reason", "count"]
    cases = []
    for _ in range(220):
        emits = []
        for _ in range(rng.randint(1, 3)):
            data = {f: _emit_value(rng) for f in rng.sample(fields, rng.randint(0, 3))}
            emits.append(
                {
                    "group_id": rng.choice([None, "g", "gé"]),
                    "kind": rng.choice(kinds),
                    "cause": rng.choice([None, None, "c1", "kné/9"]),
                    "data": data,
                }
            )

        def some(options: list[Any]) -> list[Any]:
            return [rng.choice(options) for _ in range(6)]

        case = {
            "scope": rng.choice([None, None, "s:m1/env"]),
            "batch": rng.random() < 0.3,
            "emits": emits,
            "answers": {
                "hidden": some([False, False, True]),
                "restricted": some([False, True]),
                "new": some([True, True, False]),
                "notified": some([False, True]),
                "agent_visible": some([True, True, False]),
            },
        }
        case["want"] = _emit_calls(case)
        cases.append(case)
    return {
        "description": (
            "Engine.emit, recording an event and telling the events worker, run against a "
            "stand-in engine answering each call from answers (each list in call order, then "
            "a default): sequences of emits inside a message's scope or not, in a transaction's "
            "batch or not, with a cause given or read from the data's fields, for human-only "
            "and other kinds, groups hidden from the agent or the restricted tier's, events "
            "recorded already and notified or not. want.calls is every call in order, with "
            "each event's stable id (ONE-OFF where it has no cause and its id is random); "
            "want.batch the ids batched. human_events is the Python's HUMAN_EVENTS. The Rust "
            "runtime must do the same (ADR-011). Written by scripts/gen_runtime_vectors.py."
        ),
        "human_events": sorted(HUMAN_EVENTS),
        "cases": cases,
    }


_NOTIFY_FALLIBLE = (
    "unnotified_groups",
    "names",
    "unavailable",
    "settle",
    "unnotified_for",
    "mark_notified",
    "view",
    "mark_event",
    "event_marked",
)


def _notify_calls(case: dict[str, Any]) -> dict[str, Any]:
    """What ``Engine._notify_group`` (or ``Engine._start_event_workers``)
    asks of a stand-in engine answering from ``case["answers"]``, in order.
    A call at index ``fail_at`` raises a store error after it is recorded."""
    import asyncio  # noqa: PLC0415
    import copy  # noqa: PLC0415
    import sqlite3  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415
    from unittest import mock  # noqa: PLC0415

    from agentconnect.runtime import engine as engine_module  # noqa: PLC0415

    calls: list[str] = []
    answers = {k: list(v) for k, v in case["answers"].items()}
    defaults: dict[str, Any] = {
        "unnotified_groups": [],
        "names": case["names"],
        "unavailable": None,
        "settle": 0,
        "unnotified_for": [],
        "view": {"group_id": "g"},
        "on_event": "ok",
        "event_marked": True,
    }

    def call(line: str, method: str | None = None) -> Any:
        calls.append(line)
        if len(calls) - 1 == case.get("fail_at"):
            raise sqlite3.OperationalError("injected")
        if method is None:
            return None
        queue = answers.get(method)
        return copy.deepcopy(queue.pop(0) if queue is not None and queue else defaults[method])

    class Tx:
        def __enter__(self) -> None:
            calls.append("tx")

        def __exit__(self, exc: Any, *_rest: Any) -> None:
            if exc is None:
                calls.append("commit")

    store = SimpleNamespace(
        tx=Tx,
        unnotified_groups=lambda: call("unnotified_groups", "unnotified_groups"),
        settle_events=lambda g, names: call(f"settle:{g}:{json.dumps(list(names))}", "settle"),
        unnotified_for=lambda g, a: call(f"unnotified_for:{g}:{a}", "unnotified_for"),
        mark_notified=lambda event_id: call(f"mark_notified:{event_id}"),
        mark_event=lambda event_id, a: call(f"mark_event:{event_id}:{a}"),
        event_marked=lambda event_id, a: call(f"event_marked:{event_id}:{a}", "event_marked"),
    )

    async def on_event(view: Any, event: Any) -> None:
        shown = "None" if view is None else json.dumps(view)
        data = json.dumps(event.data)
        got = call(
            f"on_event:a:{shown}:{event.type}:{event.group_id}:{data}:{event.event_id}",
            "on_event",
        )
        if got == "raise":
            raise RuntimeError("adapter")

    async def sleep(_seconds: float) -> None:
        call("sleep")

    adapter = SimpleNamespace(name="a", on_event=on_event)

    def start_worker(g: Any, a: Any) -> Any:
        calls.append(f"start:{g}:{a.name}")
        return asyncio.sleep(0)

    engine: Any = SimpleNamespace(
        store=store,
        options=SimpleNamespace(backoff_rng=random.Random(0)),  # noqa: S311 - jitter only
        failpoints=SimpleNamespace(hit=lambda _name: None),
        adapter_names=lambda g: call(f"names:{g}", "names"),
        unavailable=lambda g: call(f"unavailable:{g}", "unavailable"),
        _view=lambda g: call(f"view:{g}", "view"),
        _pulse=lambda: calls.append("pulse"),
        _sleep=sleep,
        _settled={("events", g): tuple(n) for g, n in case.get("settled", [])},
        _notify_group=start_worker,
        # The hand-over's timeout and kept handlers (_hand_event) are the
        # adapter boundary's; here it is the adapter's own answer.
        _hand_event=lambda _g, a, view, event: a.on_event(view, event),
        adapters={n: SimpleNamespace(name=n) for n in ("a", "b", "c")},
    )

    async def run() -> None:
        if case["run"] == "start":
            workers = {(g, n): asyncio.ensure_future(asyncio.sleep(0)) for g, n in case["running"]}
            engine_module.Engine._start_event_workers(engine, workers)
        else:
            await engine_module.Engine._notify_group(engine, case["group_id"], cast("Any", adapter))

    failed = False
    with mock.patch.object(engine_module, "LOG"):
        try:
            asyncio.run(run())
        except sqlite3.OperationalError:
            failed = True
    out: dict[str, Any] = {"calls": calls, "failed": failed}
    if case["run"] == "start":
        out["settled"] = sorted(
            ([g, list(n)] for (_, g), n in engine._settled.items()), key=lambda x: str(x[0])
        )
    return out


def _notify_rows(rng: random.Random, group: str | None) -> list[dict[str, Any]]:
    from agentconnect.runtime.engine import HUMAN_EVENTS  # noqa: PLC0415

    kinds = ["member_joined", "epoch_changed", "floor_changed", sorted(HUMAN_EVENTS)[0]]
    return [
        {
            "event_id": f"e{n}",
            "type": rng.choice(kinds),
            "group_id": group,
            "data": rng.choice([{}, {"epoch": 3}, {"name": "Zoë", "n": [1, 2]}]),
        }
        for n in range(rng.randint(1, 3))
    ]


def notify_vectors() -> dict[str, Any]:
    """``Engine._notify_group`` and ``Engine._start_event_workers``, for
    ``testdata/runtime-notify.json``."""
    rng = random.Random(SEED + 14)  # noqa: S311 - test vectors, not secrets

    def some(options: list[Any], n: int = 6) -> list[Any]:
        return [rng.choice(options) for _ in range(n)]

    cases: list[dict[str, Any]] = []
    for _ in range(110):
        group = rng.choice(["g", "g", None])
        rows = [_notify_rows(rng, group)]
        if rng.random() < 0.5:
            rows.append(_notify_rows(rng, group))
        cases.append(
            {
                "run": "notify_group",
                "group_id": group,
                "names": ["a", "b"],
                "answers": {
                    "unnotified_for": rows,
                    "names": some([["a", "b"], ["a", "b"], ["a"], ["b"]]),
                    "view": some([{"group_id": "g"}, {"group_id": "g"}, None]),
                    "on_event": some(["ok", "ok", "ok", "raise"]),
                    "event_marked": some([True, True, False], 10),
                },
            }
        )
    for _ in range(70):
        cases.append(
            {
                "run": "start",
                "names": ["a"],
                "running": rng.choice([[], [["g", "a"]], [[None, "b"]]]),
                "settled": rng.choice([[], [["g", ["a", "b"]]], [[None, ["a"]]]]),
                "answers": {
                    "unnotified_groups": [rng.choice([[], ["g"], [None, "g"], ["h", None]])],
                    "names": some([["a", "b"], ["a"], [], ["c", "a"]]),
                    "unavailable": some([None, None, ["x"]]),
                    "settle": some([0, 0, 2]),
                },
            }
        )
    out = []
    for case in cases:
        case["want"] = _notify_calls(case)
        fallible = [
            i
            for i, line in enumerate(case["want"]["calls"])
            if line.split(":")[0] in _NOTIFY_FALLIBLE
        ]
        out.append(case)
        if fallible and rng.random() < 0.5:
            failing = {**case, "fail_at": rng.choice(fallible)}
            del failing["want"]
            failing["want"] = _notify_calls(failing)
            out.append(failing)
    return {
        "description": (
            "Engine._notify_group, one group's events to one adapter, and "
            "Engine._start_event_workers, which group and adapter gets an events worker, run "
            "against a stand-in engine answering each call from answers (each list in call "
            "order, then a default): events of a group or of none, human-only ones among them, "
            "the adapter taken out of the group, an adapter that raises, events every adapter "
            "has or not, held groups and changed adapter lists. A case with fail_at raises a "
            "store error at that call: the worker ends there. want.calls is every call in "
            "order; want.failed whether it ended on an error, and the settled lists it left. "
            "The Rust runtime must do the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "cases": out,
    }


def _trim_calls(case: dict[str, Any]) -> dict[str, Any]:
    """What ``Engine._trim_tables`` asks of a stand-in store over the case's
    steps (a time each), the store failing at call ``fail_at``."""
    import sqlite3  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    from agentconnect.runtime import engine as engine_module  # noqa: PLC0415

    calls: list[str] = []

    def call(line: str) -> None:
        calls.append(line)
        if len(calls) - 1 == case.get("fail_at"):
            raise sqlite3.OperationalError("injected")

    import agentconnect_core as ac  # noqa: PLC0415

    def journal_pending() -> list[dict[str, Any]]:
        # Not a store call: it fails only as the core does.
        calls.append("journal_pending")
        if case.get("journal_fails"):
            raise ac.CoreError("journal")
        return [{"key": key} for key in case["journal"]]

    engine: Any = SimpleNamespace(
        _trimmed_at=-engine_module.RETENTION_EVERY_SECS,
        config=SimpleNamespace(event_retention_days=case["days"]),
        store=SimpleNamespace(
            events_purge=lambda *, before, keep: call(f"events_purge:{before}:{keep}"),
            attempts_purge=lambda *, before: call(f"attempts_purge:{before}"),
            purge_settled=lambda before: call(f"purge_settled:{before}"),
            checkpoint=lambda: call("checkpoint") or True,
            purge_settled_inbox=lambda before, keep=(): call(
                f"purge_settled_inbox:{before}:{json.dumps(list(keep))}"
            ),
        ),
        client=SimpleNamespace(journal_pending=journal_pending),
    )
    steps = []
    for now in case["steps"]:
        before = len(calls)
        try:
            engine_module.Engine._trim_tables(engine, now)
            failed = False
        except sqlite3.OperationalError:
            failed = True
        steps.append({"calls": calls[before:], "failed": failed})
    return {"steps": steps}


def retention_vectors() -> dict[str, Any]:
    """The retention limits and ``Engine._trim_tables``, for
    ``testdata/runtime-retention.json``."""
    from agentconnect import config, deliveries, sse, store  # noqa: PLC0415
    from agentconnect.runtime import engine  # noqa: PLC0415

    rng = random.Random(SEED + 15)  # noqa: S311 - test vectors, not secrets
    limits = {
        "MAX_EVENT_ROWS": engine.MAX_EVENT_ROWS,
        "RETENTION_EVERY_SECS": engine.RETENTION_EVERY_SECS,
        "HOP_MEMORY_SECS": engine.HOP_MEMORY_SECS,
        "DAY_SECS": engine.DAY_SECS,
        "DEFAULT_EVENT_RETENTION_DAYS": config.DEFAULT_EVENT_RETENTION_DAYS,
        "MAX_EVENT_RETENTION_DAYS": config.MAX_EVENT_RETENTION_DAYS,
        "QUEUE_KEEP": deliveries.QUEUE_KEEP,
        "FEED_KEEP": sse.FEED_KEEP,
        "FEED_RETENTION_SECS": sse.RETENTION_SECS,
        "HANDLED_KEEP": store.HANDLED_KEEP,
    }
    cases = []
    for _ in range(80):
        # Near zero, the first trim depends on the time it was "last" done.
        now = rng.choice([START + rng.randint(0, 10_000), rng.randint(0, 90)])
        steps = []
        for _ in range(rng.randint(1, 5)):
            steps.append(now)
            now += rng.choice([0, 1, 59, 60, 61, 3600])
        case: dict[str, Any] = {
            "days": rng.choice([1, 30, 365]),
            "steps": steps,
            "journal": rng.sample(["s/a", "s/b", "t/c"], rng.randint(0, 3)),
        }
        if rng.random() < 0.2:
            case["journal_fails"] = True
        if rng.random() < 0.4:
            case["fail_at"] = rng.randint(0, 6)
        case["want"] = _trim_calls(case)
        cases.append(case)
    return {
        "description": (
            "The retention limits the Python runtime trims its tables to (the engine's, the "
            "config's, the adapter queue's, the SSE feeds' and the handled ids'), and "
            "Engine._trim_tables over a sequence of times against a stand-in store, the store "
            "failing at call fail_at and the core's journal (pending keys journal) failing if "
            "journal_fails: for each step, the purges it asked for and whether it failed. "
            "inbox_purge: Store.purge_settled_inbox on copies of testdata/data-dir/daemon.sqlite3 "
            "after recording inbox rows of each state around the cutoff, some unacked and some "
            "with adapter acks: the rows purged and the inbox and inbox_acks rows left. "
            "settled_purge: Store.purge_settled on copies of the fixture after setting up held "
            "messages, join approvals and outbox rows around the cutoff (setup: SQL and its "
            "arguments, run as is): the rows left. The "
            "Rust runtime must keep the same limits and trim the same way (ADR-011). Written "
            "by scripts/gen_runtime_vectors.py."
        ),
        "limits": limits,
        "cases": cases,
        "inbox_purge": _inbox_purge_vectors(rng),
        "settled_purge": _settled_purge_vectors(rng),
        "settled_dumps": SETTLED_DUMPS,
    }


def _settled_purge_vectors(rng: random.Random) -> list[dict[str, Any]]:
    """``Store.purge_settled`` on copies of the data-directory fixture:
    held messages, join approvals and outbox rows of each state around the
    cutoff, with open and closed invites, a connection naming one request
    and a floor grant waiting on one send; then a case named ``approving``,
    an approval still being approved beside a decided one. Each case's setup
    (SQL and its arguments, run as is by both runtimes) and the rows left."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    cutoff = START + 1000

    def run(setup: list[list[Any]]) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                with store.tx():
                    for sql, args in setup:
                        store._db.execute(sql, args)
                store.purge_settled(cutoff)
                left = {
                    table: [list(r) for r in store._db.execute(sql).fetchall()]
                    for table, sql in SETTLED_DUMPS.items()
                }
            finally:
                store.close()
        return {"setup": setup, "before": cutoff, "left": left}

    out = []
    for _ in range(10):
        ats = [cutoff - 3600, cutoff - 1, cutoff, cutoff + 1]
        setup: list[list[Any]] = [
            [
                "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, "
                "status) "
                "VALUES (?, 'g', 0, 1, 0, ?)",
                [name, status],
            ]
            for name, status in (("inv-open", "open"), ("inv-closed", "closed"))
        ]
        for i in range(rng.randint(3, 8)):
            setup.append(
                [
                    "INSERT INTO held (hold_id, group_id, direction, sender, msg_id, kind, size, "
                    "created_at, expires_at, status) "
                    "VALUES (?, 'g', 'in', 's', ?, 'k', 1, ?, 0, ?)",
                    [
                        f"h{i}",
                        f"m{i}",
                        rng.choice(ats),
                        rng.choice(["pending", "delivered", "expired", "dropped"]),
                    ],
                ]
            )
        requests = [f"r{i}" for i in range(rng.randint(3, 8))]
        for request in requests:
            setup.append(
                [
                    "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, "
                    "display_name, mailbox_id, received_at, status) "
                    "VALUES (?, ?, 'g', '{}', 'i', 'n', 'mb', ?, ?)",
                    [
                        request,
                        rng.choice(["inv-open", "inv-closed", "inv-gone"]),
                        rng.choice(ats),
                        rng.choice(["pending", "approved", "rejected", "expired", "failed"]),
                    ],
                ]
            )
        setup.append(
            [
                "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, "
                "rule_hash, approved_at) VALUES ('g', 'i', 'r', 'a', 'v', ?, 'h', 0)",
                [rng.choice(requests)],
            ]
        )
        setup.append(
            [
                "INSERT INTO floor_state (group_id, holder, state) VALUES ('g', NULL, ?)",
                [json.dumps({"pending": {"f1": {}}})],
            ]
        )
        for _ in range(rng.randint(3, 8)):
            msg = rng.choice(["f1", "o2", None])
            payload = json.dumps({} if msg is None else {"msg_id": msg})
            setup.append(
                [
                    "INSERT INTO outbox (kind, group_id, payload, state, created_at) "
                    "VALUES ('k', 'g', ?, ?, ?)",
                    [payload, rng.choice(["queued", "sent", "failed"]), rng.choice(ats)],
                ]
            )
        out.append(run(setup))
    # Named: an approval still being approved stays, however old and whatever
    # its invite, as only the decided ones go; a decided one beside it goes.
    approving = [
        [
            "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at, status) "
            "VALUES ('inv-closed', 'g', 0, 1, 0, 'closed')",
            [],
        ],
        *(
            [
                "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, "
                "display_name, mailbox_id, received_at, status) "
                "VALUES (?, 'inv-closed', 'g', '{}', 'i', 'n', 'mb', ?, ?)",
                [request, cutoff - 3600, status],
            ]
            for request, status in (("r0", "approving"), ("r1", "approved"))
        ),
    ]
    out.append({"name": "approving", **run(approving)})
    return out


#: What the settled-purge vectors read back, per table.
SETTLED_DUMPS = {
    "held": "SELECT hold_id, status, created_at FROM held ORDER BY hold_id",
    "approvals": (
        "SELECT request_id, invite_id, status, received_at FROM approvals ORDER BY request_id"
    ),
    "outbox": "SELECT seq, payload, state, created_at FROM outbox ORDER BY seq",
}


def _inbox_purge_vectors(rng: random.Random) -> list[dict[str, Any]]:
    """``Store.purge_settled_inbox`` on copies of the data-directory
    fixture: inbox rows of each state, received around the cutoff, some
    still to be acked at the relay and some with adapter acks; then the
    purge, with some rows' journal keys kept. Each case's steps and the
    inbox and inbox_acks rows left."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    out = []
    for _ in range(12):
        cutoff = START + 1000
        steps: list[list[Any]] = []
        names = [(f"s{i % 3}", f"m{i}") for i in range(rng.randint(4, 14))]
        for sender, msg_id in names:
            state = rng.choice(["pending", "held", "done", "dropped", "failed"])
            at = cutoff + rng.choice([-3600, -1, 0, 1, 60])
            steps.append(["record", sender, msg_id, rng.choice([GROUP, None]), state, at])
            if rng.random() < 0.3:
                steps.append(["unacked", sender, msg_id])
            if rng.random() < 0.4:
                steps.append(["ack", sender, msg_id, rng.choice(["a", "b"])])
        # Most often a row the purge would take, so keeping it shows.
        unacked = {(st[1], st[2]) for st in steps if st[0] == "unacked"}
        purgeable = [
            (st[1], st[2])
            for st in steps
            if st[0] == "record"
            and st[4] in ("done", "dropped", "failed")
            and st[5] < cutoff
            and (st[1], st[2]) not in unacked
        ]
        picked = rng.sample(purgeable, min(len(purgeable), rng.randint(0, 2)))
        picked += rng.sample(names, rng.randint(0, 1))
        keep = list(dict.fromkeys(f"{s}/{m}" for s, m in picked))
        steps.append(["purge", cutoff, keep])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                purged = None
                for step in steps:
                    if step[0] == "record":
                        store.record_inbox(*step[1:])
                    elif step[0] == "unacked":
                        store.mark_unacked(step[1], step[2])
                    elif step[0] == "ack":
                        with store.tx():
                            store._db.execute(
                                "INSERT OR IGNORE INTO inbox_acks (inbox_seq, adapter) "
                                "SELECT seq, ? FROM inbox WHERE sender = ? AND msg_id = ?",
                                (step[3], step[1], step[2]),
                            )
                    else:
                        purged = store.purge_settled_inbox(step[1], keep=step[2])
                inbox = [
                    list(r)
                    for r in store._db.execute(
                        "SELECT sender, msg_id, state, received_at, unacked FROM inbox ORDER BY seq"
                    ).fetchall()
                ]
                acks = [
                    list(r)
                    for r in store._db.execute(
                        "SELECT inbox_seq, adapter FROM inbox_acks ORDER BY inbox_seq, adapter"
                    ).fetchall()
                ]
            finally:
                store.close()
        out.append({"steps": steps, "purged": purged, "inbox": inbox, "acks": acks})
    return out


class _Retaining(_Overrides):
    """The policy's settings, and the retention it runs (as no-ops)."""

    def task_states_purge(self, _before: int) -> None:
        pass

    def audit_purge(self, _before: int, _keep: int) -> None:
        pass

    def transcript_groups(self) -> list[str]:
        return []


def _violation_state(policy: Any) -> list[list[Any]]:
    return [
        [g, s, list(times), policy._alerted.get((g, s))]
        for (g, s), times in policy._violations.items()
    ]


def violations_vectors() -> dict[str, Any]:
    """Sequences of ``SafetyPolicy.violation``, ``.violations``,
    ``.forget_group`` and ``.purge`` on two groups, for
    ``testdata/runtime-violations.json``."""
    from unittest import mock  # noqa: PLC0415

    from agentconnect import policy as policy_module  # noqa: PLC0415

    rng = random.Random(SEED + 16)  # noqa: S311 - test vectors, not secrets
    reasons = [*sorted(policy_module.VIOLATIONS), "rate", "duplicate", "unknown"]
    sequences = []
    for _ in range(40):
        max_tracked = rng.choice([policy_module.MAX_TRACKED, 2, 3])
        clock = FakeClock()
        store = _Retaining()
        steps: list[dict[str, Any]] = []
        with mock.patch.object(policy_module, "MAX_TRACKED", max_tracked):
            policy = SafetyPolicy(Settings(), cast("Store", store), clock)
            start = policy._now()
            for group in ("g", "h"):
                change = {
                    "violation_threshold": rng.randint(1, 4),
                    "violation_window_secs": rng.choice([60, 61, 120, 600]),
                }
                policy.update(group, change)
                steps.append({"advance": 0, "op": "update", "group": group, "change": change})
            for _ in range(60):
                advance = rng.choice([0, 0, 0, 1, 20, 59, 60, 61, 119, 600])
                clock.advance(advance)
                group = rng.choice(["g", "h"])
                sender = rng.choice(["ac:v0:a", "ac:v0:b", "ac:v0:c", "ac:v0:d"])
                roll = rng.random()
                step: dict[str, Any] = {"advance": advance, "group": group, "sender": sender}
                if roll < 0.65:
                    reason = rng.choice(reasons)
                    alert = policy.violation(group, sender, reason)
                    step |= {"op": "violation", "reason": reason, "alert": alert}
                elif roll < 0.8:
                    step |= {"op": "violations", "count": policy.violations(group, sender)}
                elif roll < 0.85:
                    policy.forget_group(group)
                    step |= {"op": "forget_group"}
                else:
                    pruned: list[bool] = []
                    real = policy._prune_violations

                    def prune(now: int, real: Any = real, pruned: list[bool] = pruned) -> None:
                        pruned.append(True)
                        real(now)

                    with mock.patch.object(policy, "_prune_violations", prune):
                        policy.purge()
                    step |= {"op": "purge", "ran": bool(pruned)}
                step["state"] = _violation_state(policy)
                steps.append(step)
        sequences.append({"max_tracked": max_tracked, "start": start, "steps": steps})
    return {
        "description": (
            "SafetyPolicy's violation counters (SPEC 10.2): sequences of violation, "
            "violations, forget_group and purge on two groups with their own threshold and "
            "window, the clock moving between steps, some with MAX_TRACKED lowered so "
            "counters are evicted. Each step has its answer (the repeated_violations alert, "
            "the count, whether purge ran its pruning) and state, every counter oldest "
            "counted first with its times and last alert. violations and max_tracked are the "
            "Python's VIOLATIONS and MAX_TRACKED, purge_every_secs its PURGE_EVERY_SECS. The "
            "Rust runtime must count, alert and forget the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "violations": sorted(policy_module.VIOLATIONS),
        "max_tracked": policy_module.MAX_TRACKED,
        "purge_every_secs": policy_module.PURGE_EVERY_SECS,
        "sequences": sequences,
    }


#: The hop-memory tables, each with its columns and the order to read it in.
HOP_MEMORY_TABLES: dict[str, tuple[list[str], str]] = {
    "hops": (["group_id", "msg_id", "hop", "at"], "group_id, msg_id"),
    "sent_via": (["group_id", "msg_id", "adapter", "at"], "group_id, msg_id"),
    "task_requests": (
        ["group_id", "msg_id", "task_id", "asked", "instance", "at"],
        "group_id, msg_id",
    ),
    "answered_tasks": (["group_id", "task_id", "msg_id", "at"], "group_id, task_id"),
    "asked_requests": (
        ["group_id", "msg_id", "task_id", "sender", "sent", "ended", "at"],
        "group_id, msg_id",
    ),
    "request_tasks": (
        ["group_id", "msg_id", "responder", "instance", "task_id", "triggered", "ended", "at"],
        "group_id, msg_id, responder",
    ),
    "a2a_agent_tasks": (
        ["task_id", "group_id", "requester", "instance", "msg_id", "at"],
        "task_id",
    ),
}


def _hop_rows(rng: random.Random, before: int) -> dict[str, list[list[Any]]]:
    rows: dict[str, list[list[Any]]] = {}
    for table, (columns, _) in HOP_MEMORY_TABLES.items():
        rows[table] = []
        for n in range(rng.randint(1, 4)):
            at = rng.choice([before - 1, before, before + 1, before - 86_400, before + 60])
            row: list[Any] = []
            for column in columns:
                if column == "at":
                    row.append(at)
                elif column in ("hop", "ended"):
                    row.append(rng.randint(0, 3))
                elif column in ("sent", "triggered"):
                    row.append("[]")
                else:
                    row.append(f"{column}-{n}")
            rows[table].append(row)
    return rows


def _hop_tables(store: Any) -> dict[str, list[list[Any]]]:
    tables = {}
    for table, (cols, order) in HOP_MEMORY_TABLES.items():
        query = f"SELECT {', '.join(cols)} FROM {table} ORDER BY {order}"  # noqa: S608 - fixed names
        tables[table] = [list(r) for r in store._all(query)]
    return tables


def _forget_old_calls(case: dict[str, Any]) -> dict[str, Any]:
    """What ``Engine._forget_old`` asks of a stand-in store and core."""
    import sqlite3  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    from agentconnect.runtime import engine as engine_module  # noqa: PLC0415

    calls: list[str] = []

    def forget_hops(before: int) -> None:
        calls.append(f"forget_hops:{before}")
        if case["store_fails"]:
            raise sqlite3.OperationalError("injected")

    def journal_purge(before: int) -> int:
        calls.append(f"journal_purge:{before}")
        if case["core_fails"]:
            raise engine_module.ac.CoreError("injected")
        return 0

    engine: Any = SimpleNamespace(
        store=SimpleNamespace(forget_hops=forget_hops),
        client=SimpleNamespace(journal_purge=journal_purge),
    )
    try:
        engine_module.Engine._forget_old(engine, case["now"])
        failed = False
    except sqlite3.OperationalError:
        failed = True
    return {"calls": calls, "failed": failed}


def forget_vectors() -> dict[str, Any]:
    """``Store.forget_hops`` on the data-directory fixture, and
    ``Engine._forget_old``, for ``testdata/runtime-forget.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 17)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    stores = []
    for _ in range(8):
        before = START + rng.randint(0, 10_000)
        rows = _hop_rows(rng, before)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                for table, table_rows in rows.items():
                    columns = HOP_MEMORY_TABLES[table][0]
                    marks = ", ".join("?" for _ in columns)
                    for row in table_rows:
                        store._db.execute(
                            f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({marks})",  # noqa: S608 - fixed names
                            row,
                        )
                store.forget_hops(before)
                kept = _hop_tables(store)
            finally:
                store.close()
        stores.append({"before": before, "rows": rows, "kept": kept})
    steps = []
    for store_fails in (False, True):
        for core_fails in (False, True):
            case = {"now": START, "store_fails": store_fails, "core_fails": core_fails}
            case["want"] = _forget_old_calls(case)
            steps.append(case)
    return {
        "description": (
            "Store.forget_hops on copies of testdata/data-dir/daemon.sqlite3: rows put in each "
            "hop-memory table (hops, sent_via, task_requests, answered_tasks, asked_requests, "
            "request_tasks, a2a_agent_tasks) stamped around before, and the rows kept after "
            "(tables lists each table's columns and order). And Engine._forget_old against a "
            "stand-in store and core, either failing: the calls made and whether it failed "
            "(a core failure is suppressed). The Rust runtime must forget the same (ADR-011). "
            "Written by scripts/gen_runtime_vectors.py."
        ),
        "tables": {t: {"columns": c, "order": o} for t, (c, o) in HOP_MEMORY_TABLES.items()},
        "stores": stores,
        "forget_old": steps,
    }


def _dispatch_case(
    frame: dict[str, Any], group: dict[str, Any] | None, gave_up: int
) -> dict[str, Any]:
    """The calls ``Engine._dispatch_frame`` makes for ``frame``, the group
    it names held as ``group`` (status and epoch; ``None``: not held), and
    the connection the last given-up frame came on: recorded by a stand-in
    engine."""
    import asyncio  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    from agentconnect.runtime.engine import Engine  # noqa: PLC0415 - the vectors' subject

    calls: list[str] = []

    async def note(name: str) -> None:
        calls.append(name)

    async def handle_env(_env: dict[str, Any]) -> None:
        calls.append("handle_env")

    async def emit(_g: Any, kind: str, *, cause: str | None = None, **data: Any) -> None:
        calls.append(f"emit:{kind}:{cause}:{json.dumps(data)}")

    async def mark_out_of_sync(_g: str, reason: str, **kw: Any) -> None:
        calls.append(f"out_of_sync:{reason}:{json.dumps(kw)}")

    async def ack(msg_id: str) -> None:
        calls.append(f"ack:{msg_id}")

    def held(group_id: str) -> Any:
        if group is None:
            return None
        return SimpleNamespace(group_id=group_id, epoch=group["epoch"], status=group["status"])

    engine = SimpleNamespace(
        _replay_journal=lambda: note("replay_journal"),
        _renotify=lambda: note("renotify"),
        _handle_env=handle_env,
        _note_online=lambda force: calls.append(f"note_online:{force}"),
        _gave_up=gave_up,
        _caught_up=0,
        _outbox_wake=SimpleNamespace(set=lambda: calls.append("outbox_wake")),
        groups=SimpleNamespace(
            wake=lambda: calls.append("groups_wake"),
            mismatch_leaves=SimpleNamespace(wake=lambda: calls.append("mismatch_leaves_wake")),
        ),
        store=SimpleNamespace(group=held),
        emit=emit,
        mark_out_of_sync=mark_out_of_sync,
        _ack=ack,
    )
    asyncio.run(Engine._dispatch_frame(cast("Engine", engine), frame))
    return {
        "frame": frame,
        "group": group,
        "gave_up": gave_up,
        "calls": calls,
        "caught_up": engine._caught_up,
    }


def dispatch_vectors() -> list[dict[str, Any]]:
    """``Engine._dispatch_frame``, for ``testdata/runtime-receive.json``."""
    frames: list[dict[str, Any]] = [
        {"t": "_replay_journal"},
        {"t": "deliver", "env": {"v": 0, "kind": "application"}},
        {"t": "deliver", "env": "not an object"},
        {"t": "deliver"},
        {"t": "_caught_up", "connection": 3},
        {"t": "_caught_up", "connection": 1},
        {"t": "_caught_up"},
        {"t": "accepted", "msg_id": "m"},
        {"t": "error", "code": "rate_limited"},
        {"t": None},
    ]
    for lost in ("application", "handshake", None):
        frame: dict[str, Any] = {
            "t": "queue_overflow",
            "group_id": "Z3JvdXA",
            "msg_id": "m-9",
            "epoch": 4,
        }
        if lost is not None:
            frame["lost"] = lost
        frames.append(frame)
    frames.append({"t": "queue_overflow", "group_id": "Z3JvdXA"})
    cases = []
    for frame in frames:
        for group in (None, {"status": "active", "epoch": 4}):
            for gave_up in (0, 2):
                cases.append(_dispatch_case(frame, group, gave_up))
    return cases


def _malformed_case(
    env: dict[str, Any], problem: str, group: dict[str, Any] | None
) -> dict[str, Any]:
    """The calls ``Engine._malformed`` makes, recorded by a stand-in engine."""
    import asyncio  # noqa: PLC0415
    from types import SimpleNamespace  # noqa: PLC0415

    from agentconnect.runtime.engine import Engine  # noqa: PLC0415 - the vectors' subject

    calls: list[str] = []

    async def emit(_g: Any, kind: str, *, cause: str | None = None, **data: Any) -> None:
        calls.append(f"emit:{kind}:{cause}:{json.dumps(data)}")

    async def mark_out_of_sync(
        _g: str, reason: str, *, cause: str | None = None, **_kw: Any
    ) -> None:
        calls.append(f"out_of_sync:{reason}:{cause}")

    async def malformed_join(_env: dict[str, Any], kind: str, problem: str) -> None:
        calls.append(f"malformed_join:{kind}:{problem}")

    async def ack(msg_id: str) -> None:
        calls.append(f"ack:{msg_id}")

    def held(group_id: Any) -> Any:
        if group is None:
            return None
        return SimpleNamespace(group_id=group_id, epoch=group["epoch"])

    engine = SimpleNamespace(
        store=SimpleNamespace(group=held),
        emit=emit,
        mark_out_of_sync=mark_out_of_sync,
        _malformed_join=malformed_join,
        _ack=ack,
    )
    asyncio.run(Engine._malformed(cast("Engine", engine), env, problem))
    return {"env": env, "problem": problem, "group": group, "calls": calls}


def malformed_vectors() -> list[dict[str, Any]]:
    """``Engine._malformed``, for ``testdata/runtime-receive.json``."""
    cases = []
    for kind in (
        "application",
        "commit",
        "proposal",
        "join_request",
        "welcome_wrapped",
        "knock",
        7,
    ):
        for group_id in ("Z3JvdXA", None, 5):
            for msg_id in ("m-1", None, 3):
                env: dict[str, Any] = {"v": 0, "kind": kind}
                if group_id is not None:
                    env["group_id"] = group_id
                if msg_id is not None:
                    env["msg_id"] = msg_id
                for group in (None, {"epoch": 6}):
                    cases.append(_malformed_case(env, "ct", group))
    return cases


def frame_key_vectors() -> list[dict[str, Any]]:
    """``Engine._frame_key``, for ``testdata/runtime-receive.json``."""
    from types import SimpleNamespace  # noqa: PLC0415

    from agentconnect.runtime.engine import Engine  # noqa: PLC0415 - the vectors' subject

    envs: list[Any] = [
        {"sender": "ac:v0:a", "msg_id": "m-1", "kind": "application"},
        {"sender": "ac:v0:a", "msg_id": "m-1", "kind": "welcome_wrapped"},
        {"sender": "ac:v0:a", "msg_id": "m-1", "kind": "join_request"},
        {"sender": "ac:v0:a", "msg_id": "m-1", "kind": "knock"},
        {"sender": 4, "msg_id": "m-1"},
        {"sender": "ac:v0:a", "msg_id": 4},
        "not an object",
    ]
    cases = []
    for t in ("deliver", "accepted"):
        for env in envs:
            for recorded in ("none", "recorded", "raises"):

                def inbox_state(_s: str, _m: str, recorded: str = recorded) -> str | None:
                    if recorded == "raises":
                        raise RuntimeError("store")
                    return "done" if recorded == "recorded" else None

                engine = SimpleNamespace(store=SimpleNamespace(inbox_state=inbox_state))
                frame = {"t": t, "env": env}
                key = Engine._frame_key(cast("Engine", engine), frame)
                cases.append({"frame": frame, "recorded": recorded, "key": key})
    return cases


def receive_vectors() -> dict[str, Any]:
    """``Engine._handle_env_inner``'s routing of delivered envelopes, for
    ``testdata/runtime-receive.json``."""
    rng = random.Random(SEED + 9)  # noqa: S311 - test vectors, not secrets
    kinds = ["application", "commit", "proposal", "welcome_wrapped", "join_request", "knock"]
    envs: list[dict[str, Any]] = [_envelope_base(rng, k) for k in kinds for _ in range(2)]
    envs += [{**_envelope_base(rng, "application"), "v": 1}, {"v": 0, "kind": "commit"}]
    cases = []
    for env in envs:
        for inbox_state in (None, "done", "pending"):
            for group_status in (None, "active", "left"):
                for may_join in (False, True):
                    calls = _receive_calls(env, inbox_state, group_status, may_join)
                    cases.append(
                        {
                            "env": env,
                            "inbox_state": inbox_state,
                            "group_status": group_status,
                            "may_join": may_join,
                            "calls": calls,
                        }
                    )
    # A group left after a mismatch, whose leave is still under way.
    cases += [
        {
            "env": env,
            "inbox_state": inbox_state,
            "group_status": "left",
            "may_join": False,
            "follows": True,
            "calls": _receive_calls(env, inbox_state, "left", may_join=False, follows=True),
        }
        for env in envs
        for inbox_state in (None, "done")
    ]
    before = before_core_vectors(rng)
    finishes = finish_vectors()
    return {
        "description": (
            "Engine._handle_env_inner's routing of a delivered envelope (SPEC 7.1, ADR-004): "
            "envelopes of each kind and malformed ones, with the message recorded already or "
            "not, the group held active, held and ended or not held, and a join pending or "
            "not; calls is what the engine was asked to do, in order (malformed, settle and "
            "ack_recorded, knock, join_request then ack, welcome, park, group, or record_inbox "
            "then ack; follow then ack for a group whose leave after a mismatch is under way, "
            "`follows`). before_core: Engine._on_group_message's checks before the core, for "
            "each kind, ciphertexts that decode or don't, an MLS header that doesn't parse or "
            "names the group and epoch or not, and the core's epoch: the calls it made "
            "(malformed, rejected, record_inbox and ack and emit, or process then finish). "
            "finish: Engine._finish (with the real _ack_recorded) for a message recorded or "
            "not, its group held active, ended or not, its effects recording each state or "
            "failing transiently or for good, from the relay or not, and its group's pending "
            "messages over their limits or not: the calls it made. dispatch: "
            "Engine._dispatch_frame for each frame type (the journal replay, a delivery, the "
            "drain caught up after a frame was given up or not, a queue overflow that lost "
            "application or handshake messages, others ignored), the group held or not: the "
            "calls and the caught-up connection after. malformed: Engine._malformed for each "
            "kind, a group held or not and a msg_id that is text or not: the calls. "
            "frame_key: Engine._frame_key for frames delivered or not, envelopes whose sender "
            "and msg_id are text or not, the message recorded, not, or the lookup failing. The "
            "Rust runtime must route them the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "cases": cases,
        "before_core": before,
        "finish": finishes,
        "dispatch": dispatch_vectors(),
        "malformed": malformed_vectors(),
        "frame_key": frame_key_vectors(),
    }


def _parses(text: str) -> bool:
    try:
        json.loads(text)
    except ValueError:
        return False
    return True


def _odd_values(field: str) -> list[Any]:
    """The odd values a field is swapped for. Not a list or an object for
    ``kind``: the Python check raises on those rather than answering."""
    if field == "kind":
        return [v for v in ENVELOPE_ODD_VALUES if not isinstance(v, list | dict)]
    if field in ("sender", "msg_id", "group_id"):
        return ENVELOPE_ODD_VALUES + SENDER_ODD_VALUES
    good = "alice".ljust(22, "_")
    if field == "to":
        # SPEC 7.1: mailbox ids only, as the relay checks them ("*" is the
        # inner message's `to`, never the envelope's).
        bad = [*SENDER_ODD_VALUES, "*"]
        return [*ENVELOPE_ODD_VALUES, [good], [good, good], *([good, b] for b in bad)]
    if field == "routing":
        bad = [*SENDER_ODD_VALUES, "*"]
        return [
            *ENVELOPE_ODD_VALUES,
            {"add": [good], "remove": [good]},
            {"add": None},
            *({k: [good, b]} for b in bad for k in ("add", "remove")),
        ]
    return ENVELOPE_ODD_VALUES


def inbox_vectors() -> dict[str, Any]:
    """``agentconnect.store``'s inbox calls on a copy of the data-directory
    fixture, for ``testdata/runtime-inbox.json``."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    rng = random.Random(SEED + 4)  # noqa: S311 - test vectors, not secrets
    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "daemon.sqlite3"
        shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
        store = Store(path, key)
        steps: list[dict[str, Any]] = []
        try:
            for i in range(400):
                step = _inbox_op(rng, store, START + i)
                if i % 25 == 24:
                    step["tables"] = _inbox_tables(store)
                steps.append(step)
            # The asks the seeded calls never make: a limit of 0, with rows
            # to give or not, and a group that has none.
            for group_id, limit, adapter in (
                (GROUP, -1, None),
                (GROUP, 0, None),
                (None, 0, "a"),
                ("nobody", -1, None),
                ("nobody", 3, "a"),
            ):
                args = {"group_id": group_id, "limit": limit, "adapter": adapter, "after": 0}
                rows = store.pending_deliveries(group_id, limit, adapter=adapter, after=0)
                steps.append(
                    {"op": "pending", "args": args, "result": [_inbox_row(r) for r in rows]}
                )
            steps.append({"op": "end", "args": {}, "result": None, "tables": _inbox_tables(store)})
        finally:
            store.close()
    return {
        "description": (
            "The Python store's inbox calls (agentconnect.store: record_inbox, set_inbox_state, "
            "mark_delivered, settle_deliveries, take_unacked, pending_deliveries and the rest), "
            "in a seeded random order on a copy of testdata/data-dir/daemon.sqlite3: each call's "
            "arguments (a delivery as its JSON text) and answer, and every 25 calls the rows of "
            "inbox, inbox_acks, "
            "inbox_pending_bytes and hops as stored; then pending deliveries asked with a limit "
            "of 0 and for a group with no rows. The Rust store must answer and store the "
            "same (ADR-011). Written by scripts/gen_runtime_vectors.py."
        ),
        "steps": steps,
    }


class _Kept(Exception):  # noqa: N818 - named for the Rust kind it stands for
    """A failure kept for another try though it isn't transient: the
    bookkeeping of a Welcome the core has joined (``Engine._retried``)."""


INBOUND_KINDS = ("fails", "transient", "waits_unbounded", "kept")


def _inbound_error(kind: str) -> Exception:
    """An exception of each kind the inbound worker tells apart."""
    from agentconnect.keystore import KeystoreError  # noqa: PLC0415 - only these vectors
    from agentconnect.runtime.engine import TransientError  # noqa: PLC0415

    if kind == "transient":
        return TransientError("g", "transient")
    if kind == "waits_unbounded":
        return KeystoreError("locked")
    if kind == "kept":
        return _Kept()
    return ValueError("fails")


def _inbound_kind(e: BaseException) -> str:
    """The kind an exception from :func:`_inbound_error` stands for, or
    ``exhausted`` for the worker's own :class:`RetriesExhausted`."""
    from agentconnect.keystore import KeystoreError  # noqa: PLC0415 - only these vectors
    from agentconnect.runtime.engine import RetriesExhausted, TransientError  # noqa: PLC0415

    if isinstance(e, RetriesExhausted):
        return "exhausted"
    if isinstance(e, TransientError):
        return "transient"
    if isinstance(e, KeystoreError):
        return "waits_unbounded"
    return "kept" if isinstance(e, _Kept) else "fails"


def _inbound_case(case: dict[str, Any]) -> dict[str, Any]:
    """Run the real ``Engine._process_frame`` (and ``_fail_alone``,
    ``_count``, ``_uncount``, ``_stopped_at``) on one frame against a
    stand-in engine: ``case`` says what each handling meets, what the
    handlings were counted at before, and which failure records succeed.
    Returns ``case`` with the calls made and the counts after."""
    import asyncio  # noqa: PLC0415 - only these vectors run the worker
    import types  # noqa: PLC0415

    from agentconnect.runtime import engine as eng  # noqa: PLC0415

    replay = case["frame"] == "replay"
    key = None if replay else "message"
    counts: dict[str, int] = {"entry" if replay else "message": case["count"]}
    script = list(case["script"])
    calls: list[list[Any]] = []
    stop: dict[str, str | None] = {"at": "entry" if replay else None}

    def attempt(k: str, _now: int) -> int:
        counts[k] = counts.get(k, 0) + 1
        return counts[k]

    def clear(k: str) -> None:
        counts.pop(k, None)

    async def dispatch(_frame: dict[str, Any]) -> None:
        calls.append(["dispatch"])
        if script:
            failure = _inbound_error(script.pop(0))
            if stop["at"] is not None:
                engine._replaying = {"key": stop["at"], "welcome": False}
            raise failure

    async def sleep(_seconds: float) -> None:
        calls.append(["sleep"])

    async def fail_frame(_frame: dict[str, Any], e: Exception, *, exhausted: bool = False) -> bool:
        calls.append(["fail_frame", _inbound_kind(e), exhausted])
        if not case["report_fails"]:
            return True
        if not exhausted:
            return False
        calls.append(["bare"])
        return not case["bare_fails"]

    def consumed(goes: bool) -> bool:
        if goes:
            stop["at"] = None  # the replay goes on past it
        return goes

    async def fail_entry(entry: dict[str, Any], e: Exception) -> bool:
        calls.append(["fail_entry", str(entry["key"]), _inbound_kind(e)])
        return consumed(case["entry_goes"])

    async def fail_entry_bare(entry: dict[str, Any]) -> bool:
        calls.append(["fail_entry_bare", str(entry["key"])])
        return consumed(case["entry_bare_goes"])

    async def unsettled(group_id: str | None, reason: str) -> None:
        calls.append(["gave_up", group_id, reason])

    engine = types.SimpleNamespace(
        store=types.SimpleNamespace(
            attempt=attempt, attempt_count=lambda k: counts.get(k, 0), attempt_clear=clear
        ),
        now=lambda: START,
        _counted=set(),
        _replaying=None,
        _frame_key=lambda _f: key,
        _dispatch_frame=dispatch,
        _retried=lambda _f, e: eng._transient(e) or isinstance(e, _Kept),
        _sleep=sleep,
        _fail_frame=fail_frame,
        _fail_entry=fail_entry,
        _fail_entry_bare=fail_entry_bare,
        _unsettled=unsettled,
    )
    for name in ("_count", "_uncount", "_stopped_at", "_fail_alone"):
        setattr(engine, name, types.MethodType(getattr(eng.Engine, name), engine))
    backoff = types.SimpleNamespace(next=lambda: 1.0, reset=lambda: None)
    frame = {"t": eng.REPLAY_JOURNAL} if replay else {"t": "deliver", "env": {}}
    asyncio.run(eng.Engine._process_frame(cast("eng.Engine", engine), frame, cast("Any", backoff)))
    return {**case, "calls": calls, "counts": dict(sorted(counts.items()))}


def _fail_frame_case(
    frame: dict[str, Any], entry: str, fails_at: str | None, exhausted: bool
) -> dict[str, Any]:
    """The calls ``Engine._fail_frame`` makes for ``frame``, the core holding
    ``entry`` for its message ("none", "message" or "welcome", a Welcome the
    core joined through an invite), the call named ``fails_at`` raising, and
    the handlings ``exhausted`` or not: recorded by a stand-in engine."""
    import asyncio  # noqa: PLC0415
    from types import MethodType, SimpleNamespace  # noqa: PLC0415

    from agentconnect.runtime.engine import Engine  # noqa: PLC0415 - the vectors' subject

    calls: list[str] = []

    def step(name: str) -> None:
        calls.append(name)
        if name.partition(":")[0] == fails_at:
            raise RuntimeError("injected")

    def journal_entry(_env: dict[str, Any]) -> Any:
        step("journal_entry")
        if entry == "none":
            return None
        context = json.dumps({"invite_id": "inv-1"}) if entry == "welcome" else "{}"
        return {
            "key": "k",
            "welcome": entry == "welcome",
            "group_id": b"\x01" * 16,
            "context": context,
            "event": {"type": "message"},
        }

    async def fail_message(_env: dict[str, Any], error: Exception, event: Any, **kw: Any) -> str:
        named = event is not None
        step(f"fail_message:{type(error).__name__}:{named}:{kw['joined']}:{kw['checked']}")
        return "failed"

    async def settle(_env: dict[str, Any]) -> None:
        step("settle")

    async def ack_recorded(sender: str, msg_id: str, group_id: Any, state: str) -> None:
        step(f"ack_recorded:{sender}:{msg_id}:{group_id}:{state}")

    async def fail_bare(_env: dict[str, Any]) -> bool:
        calls.append("fail_bare")
        return fails_at != "fail_bare"

    engine = SimpleNamespace(
        _journal_entry=journal_entry,
        _fail_message=fail_message,
        _settle_recorded=settle,
        _ack_recorded=ack_recorded,
        _fail_bare=fail_bare,
    )
    engine._joined = MethodType(Engine._joined, engine)
    settled = asyncio.run(
        Engine._fail_frame(cast("Engine", engine), frame, ValueError("bad"), exhausted=exhausted)
    )
    return {
        "frame": frame,
        "entry": entry,
        "fails_at": fails_at,
        "exhausted": exhausted,
        "calls": calls,
        "settled": settled,
    }


def fail_frame_vectors() -> list[dict[str, Any]]:
    """``Engine._fail_frame``, for ``testdata/runtime-inbound.json``."""
    env = {
        "v": 0,
        "kind": "application",
        "sender": "ac:v0:a",
        "msg_id": "m-1",
        "group_id": "Z3JvdXA",
    }
    frames: list[dict[str, Any]] = [
        {"t": "deliver", "env": env},
        {"t": "deliver", "env": {**env, "kind": "welcome_wrapped", "group_id": None}},
        {"t": "deliver", "env": {**env, "sender": 4}},
        {"t": "deliver", "env": {**env, "msg_id": None}},
        {"t": "deliver", "env": "x"},
        {"t": "_replay_journal"},
    ]
    cases = []
    for frame in frames:
        for entry in ("none", "message", "welcome"):
            for fails_at in (
                None,
                "journal_entry",
                "fail_message",
                "settle",
                "ack_recorded",
                "fail_bare",
            ):
                for exhausted in (False, True):
                    cases.append(_fail_frame_case(frame, entry, fails_at, exhausted))
    return cases


def inbound_vectors() -> dict[str, Any]:
    """``Engine._process_frame``'s failure rules, for
    ``testdata/runtime-inbound.json``."""
    from agentconnect.runtime import engine as eng  # noqa: PLC0415 - only these vectors

    most = eng.MAX_ENTRY_ATTEMPTS
    rng = random.Random(SEED + 40)  # noqa: S311 - test vectors, not secrets
    flags = ("report_fails", "bare_fails", "entry_goes", "entry_bare_goes")
    cases = [
        _inbound_case(
            {
                "frame": frame,
                "count": count,
                "script": script,
                **dict(zip(flags, settles, strict=True)),
            }
        )
        for frame in ("message", "replay")
        for count in (0, most - 1, most)
        for script in ([], ["fails"], ["kept"], ["transient"] * eng.MAX_TRANSIENT_RETRIES)
        for settles in itertools.product((False, True), repeat=4)
    ]
    for _ in range(200):
        cases.append(
            _inbound_case(
                {
                    "frame": rng.choice(("message", "replay")),
                    "count": rng.choice((0, 1, most - 2, most - 1, most, most + 1)),
                    "script": [rng.choice(INBOUND_KINDS) for _ in range(rng.randint(0, 12))],
                    **{flag: rng.random() < 0.5 for flag in flags},
                }
            )
        )
    return {
        "description": (
            "The Python runtime's inbound worker (Engine._process_frame with its _fail_alone, "
            "_count, _uncount and _stopped_at) on one frame against a stand-in engine: a "
            "delivered message (counted as 'message') or a journal replay that stops at the "
            "entry 'entry' while it fails. 'count' is the handlings counted before; 'script' "
            "is what each handling meets, in order, then success; the flags say whether "
            "recording a failure's report fails, whether its bare record does too, and "
            "whether failing the entry, and failing it bare, consume it. 'calls' is every "
            "call the worker made, in order, and 'counts' the handlings counted after. "
            "'failures' is the group and reason each kind is given up with (_retry_reason). "
            "The Rust worker must make the same calls (ADR-011). fail_frame: "
            "Engine._fail_frame for frames of a message or not, the core holding no entry, "
            "a message's or a joined Welcome's, each call failing in turn, and the handlings "
            "exhausted or not: the calls it made and whether the frame was settled. Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "max_entry_attempts": most,
        "max_transient_retries": eng.MAX_TRANSIENT_RETRIES,
        "failures": {kind: list(eng._retry_reason(_inbound_error(kind))) for kind in INBOUND_KINDS},
        "cases": cases,
        "fail_frame": fail_frame_vectors(),
    }


class _World:
    """A stand-in engine's state for settling journal entries: the inbox
    (``sender/msg_id`` to state), the groups, the core's journal and what
    was done, with the named operations failing. A transaction rolls the
    inbox, the groups and the finished joins back if it raises."""

    def __init__(
        self,
        fails: list[str],
        inbox: dict[str, str],
        groups: dict[str, dict[str, Any]],
        journal: list[dict[str, Any]],
    ) -> None:
        self.fails = set(fails)
        self.inbox = dict(inbox)
        self.groups = {g: dict(row) for g, row in groups.items()}
        self.journal = list(journal)
        self.joins: list[list[str]] = []
        self.consumed: list[list[Any]] = []
        self.forgets = 0

    def fail(self, op: str) -> None:
        if op in self.fails:
            raise RuntimeError(op)

    def tx(self) -> Any:
        import contextlib  # noqa: PLC0415 - only these vectors

        world = self

        @contextlib.contextmanager
        def tx() -> Any:
            saved = (
                dict(world.inbox),
                {g: dict(r) for g, r in world.groups.items()},
                list(world.joins),
            )
            try:
                yield
            except BaseException:
                world.inbox, world.groups, world.joins = saved
                raise

        return tx()

    def state(self) -> dict[str, Any]:
        """A copy of the state, as the vectors record it."""
        state = {
            "inbox": dict(sorted(self.inbox.items())),
            "groups": dict(sorted(self.groups.items())),
            "joins": self.joins,
            "journal": [str(e["key"]) for e in self.journal],
            "consumed": self.consumed,
            "forgets": self.forgets,
        }
        return json.loads(json.dumps(state))


def _world_engine(world: _World) -> Any:
    """A stand-in engine over ``world`` with the real ``_fail_entry_bare``,
    ``_joined`` and ``_record_failed``."""
    import types  # noqa: PLC0415 - only these vectors

    from agentconnect.runtime import engine as eng  # noqa: PLC0415

    def record_inbox(sender: str, msg_id: str, _group: Any, state: str, _now: int) -> None:
        world.fail("record_inbox")
        world.inbox[f"{sender}/{msg_id}"] = state

    def group(group_id: str) -> Any:
        row = world.groups.get(group_id)
        return None if row is None else types.SimpleNamespace(**row)

    def consume(key: str, group_id: bytes | None = None) -> None:
        world.fail("consume")
        world.journal = [e for e in world.journal if e["key"] != key]
        world.consumed.append([key, None if group_id is None else b64(group_id)])

    async def apply(_path: str, body: Any) -> str:
        with world.tx():
            return str(await body())

    async def joined_out_of_sync(group_id: str, invite_id: str | None) -> None:
        world.fail("out_of_sync")
        if group_id in world.groups:
            world.groups[group_id]["out_of_sync"] = "welcome_failed"
        else:
            world.groups[group_id] = {"status": "active", "out_of_sync": "welcome_failed"}
        if invite_id is not None:
            world.joins.append([invite_id, group_id])

    def forget() -> None:
        world.fail("forget")
        world.forgets += 1

    engine = types.SimpleNamespace(
        store=types.SimpleNamespace(
            inbox_state=lambda s, m: world.inbox.get(f"{s}/{m}"),
            record_inbox=record_inbox,
            tx=world.tx,
            group=group,
        ),
        client=types.SimpleNamespace(journal_consume=consume),
        now=lambda: START,
        _apply=apply,
        _joined_out_of_sync=joined_out_of_sync,
        _forget_join_secrets=forget,
    )
    for name in ("_fail_entry_bare", "_joined", "_record_failed"):
        setattr(engine, name, types.MethodType(getattr(eng.Engine, name), engine))
    return engine


def _bare_contexts() -> list[tuple[str, bool, str]]:
    """Journal entries to settle bare: a name, whether it is a Welcome's,
    and its context."""
    from agentconnect.runtime.engine import journal_context  # noqa: PLC0415

    message = {
        "v": 0,
        "kind": "application",
        "msg_id": "m",
        "sender": "s",
        "group_id": "Zw",
        "epoch": 3,
    }
    welcome = {"v": 0, "kind": "welcome_wrapped", "msg_id": "w", "sender": "s"}
    return [
        ("message", False, journal_context(message, from_relay=True).decode()),
        ("message_unnamed", False, json.dumps({"env": {**message, "msg_id": 5}})),
        ("message_unread", False, "[]"),
        (
            "welcome_invite",
            True,
            journal_context(welcome, from_relay=True, invite_id="inv").decode(),
        ),
        ("welcome_knock", True, journal_context(welcome, from_relay=True, knock_id="kn").decode()),
        (
            "welcome_unnamed",
            True,
            json.dumps({"env": {"kind": "welcome_wrapped"}, "invite_id": "inv"}),
        ),
        ("welcome_unread", True, "{"),
    ]


BARE_FAILS = ("record_inbox", "out_of_sync", "consume", "forget")


class _SettleWorld(_World):
    """A :class:`_World` that also keeps what settling a recorded message
    does: the relay acks, the groups deleted in the core and the delivery
    wake-ups. The core's operations fail as the core does (``CoreError``),
    the store's with ``ValueError``."""

    CORE_OPS = frozenset({"pending", "consume", "delete"})

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self.acked: list[str] = []
        self.deleted: list[str] = []
        self.wakes = 0
        #: Whether the leave after a mismatch is under way (it keeps the
        #: group's core state).
        self.leaving = False

    @override
    def fail(self, op: str) -> None:
        if op in self.fails:
            raise ac.CoreError(op) if op in self.CORE_OPS else ValueError(op)

    @override
    def state(self) -> dict[str, Any]:
        state = super().state()
        state.update(acked=list(self.acked), deleted=list(self.deleted), wakes=self.wakes)
        return state


def _settle_engine(world: _SettleWorld) -> Any:
    """:func:`_world_engine` with the real ``_settle_recorded``,
    ``_unrecorded_join``, ``_journal_entry`` and ``_fail_bare``."""
    import types  # noqa: PLC0415 - only these vectors

    from agentconnect.runtime import engine as eng  # noqa: PLC0415

    engine = _world_engine(world)

    def pending() -> list[dict[str, Any]]:
        world.fail("pending")
        return list(world.journal)

    def delete(group_id: bytes) -> None:
        world.fail("delete")
        world.deleted.append(b64(group_id))

    def wake() -> None:
        world.wakes += 1

    async def ack(msg_id: str) -> None:
        world.acked.append(msg_id)

    engine.client.journal_pending = pending
    engine.client.delete_group = delete
    engine._delivery_wake = types.SimpleNamespace(set=wake)
    engine.groups = types.SimpleNamespace(
        mismatch_leaves=types.SimpleNamespace(keeps=lambda _g: world.leaving)
    )
    engine._ack = ack
    for name in ("_settle_recorded", "_unrecorded_join", "_journal_entry", "_fail_bare"):
        setattr(engine, name, types.MethodType(getattr(eng.Engine, name), engine))
    return engine


SETTLE_GROUP = b"settle-group"
SETTLE_FAILS = ("pending", "consume", "record_inbox", "out_of_sync", "forget", "delete")


def _settle_messages() -> dict[str, tuple[dict[str, Any], dict[str, Any]]]:
    """Messages a recorded or failing frame carries: a name, its envelope
    and its journal entry."""
    from agentconnect.runtime.engine import (  # noqa: PLC0415
        inbox_sender,
        journal_context,
        journal_key,
    )

    gid = b64(SETTLE_GROUP)
    message = {
        "v": 0,
        "kind": "application",
        "msg_id": "m",
        "sender": "s",
        "group_id": gid,
        "epoch": 3,
    }
    welcome = {"v": 0, "kind": "welcome_wrapped", "msg_id": "w", "sender": "s"}
    named = {
        "message": (message, journal_context(message, from_relay=True)),
        "message_odd_group": (
            {**message, "group_id": "Zw="},
            journal_context(message, from_relay=True),
        ),
        "welcome_invite": (welcome, journal_context(welcome, from_relay=True, invite_id="inv")),
        "welcome_knock": (welcome, journal_context(welcome, from_relay=True, knock_id="kn")),
        # Journalled by an older daemon, under the envelope's sender alone.
        "welcome_legacy": (welcome, journal_context(welcome, from_relay=True, invite_id="inv")),
    }
    return {
        name: (
            env,
            {
                "key": journal_key(
                    str(env["sender"]) if name == "welcome_legacy" else inbox_sender(env),
                    str(env["msg_id"]),
                ),
                "welcome": env["kind"] == "welcome_wrapped",
                "group_id": SETTLE_GROUP,
                "context": context,
                "event": None,
            },
        )
        for name, (env, context) in named.items()
    }


def _settle_case(name: str, start: dict[str, Any], steps: list[dict[str, Any]]) -> dict[str, Any]:
    """Run ``steps`` (``fail_bare``: the frame's bare record;
    ``fail_entry_bare``: the replay's, skipped once the entry is consumed;
    ``settle_recorded``: a redelivery found recorded), each with its own
    failing operations, on one message from ``start``; the answers and the
    state after each."""
    import asyncio  # noqa: PLC0415 - only these vectors

    from agentconnect.runtime import engine as eng  # noqa: PLC0415

    env, entry = _settle_messages()[start["message"]]
    key = str(entry["key"])
    inbox = {key: "done"} if start["recorded"] else {}
    groups = (
        {}
        if start["group"] is None
        else {b64(SETTLE_GROUP): {"status": start["group"], "out_of_sync": None}}
    )
    world = _SettleWorld([], inbox, groups, [entry] if start["pending"] else [])
    world.leaving = bool(start.get("leaving"))
    before = world.state()
    engine = _settle_engine(world)
    done = []
    for step in steps:
        world.fails = set(step["fails"])
        answer: Any = None
        if step["op"] == "fail_bare":
            answer = asyncio.run(eng.Engine._fail_bare(engine, env))
        elif step["op"] == "fail_entry_bare":
            if any(e["key"] == key for e in world.journal):
                answer = asyncio.run(eng.Engine._fail_entry_bare(engine, entry))
            else:
                answer = "skipped"
        else:
            asyncio.run(eng.Engine._settle_recorded(engine, env))
        world.fails = set()
        done.append({**step, "answer": answer, "after": world.state()})
    return {
        "name": name,
        "start": start,
        "env": env,
        "entry": {
            **entry,
            "group_id": b64(SETTLE_GROUP),
            "context": bytes(entry["context"]).decode(),
        },
        "before": before,
        "steps": done,
    }


def settle_vectors() -> dict[str, Any]:
    """``Engine._fail_bare``, ``Engine._settle_recorded`` and the replay's
    ``_fail_entry_bare``, alone and in turn, for
    ``testdata/runtime-settle.json``."""
    rng = random.Random(SEED + 42)  # noqa: S311 - test vectors, not secrets
    ops = ("fail_bare", "fail_entry_bare", "settle_recorded")

    def start(
        message: str, *, pending: bool = True, recorded: bool = False, group: str | None = None
    ) -> dict[str, Any]:
        return {"message": message, "pending": pending, "recorded": recorded, "group": group}

    def step(op: str, *fails: str) -> dict[str, Any]:
        return {"op": op, "fails": list(fails)}

    cases = [
        # The frame path of a Welcome the core joined (its redelivery given
        # up too often): settled through its entry, the group visible.
        _settle_case("frame_path_welcome", start("welcome_invite"), [step("fail_bare")]),
        _settle_case("frame_path_welcome_knock", start("welcome_knock"), [step("fail_bare")]),
        # After a reconnect the relay's redelivery and the journal's replay
        # race to the bare record: either first, the message settles once.
        _settle_case(
            "race_redelivery_first",
            start("message"),
            [step("fail_bare", "record_inbox"), step("fail_entry_bare"), step("settle_recorded")],
        ),
        _settle_case(
            "race_replay_first", start("message"), [step("fail_entry_bare"), step("fail_bare")]
        ),
        _settle_case(
            "race_welcome_redelivery_first",
            start("welcome_invite"),
            [step("fail_bare", "out_of_sync"), step("fail_entry_bare"), step("settle_recorded")],
        ),
        _settle_case(
            "race_welcome_replay_first",
            start("welcome_invite"),
            [step("fail_entry_bare"), step("fail_bare"), step("settle_recorded")],
        ),
        # A Welcome found recorded is never consumed without its group.
        _settle_case(
            "welcome_recorded_no_group",
            start("welcome_invite", recorded=True),
            [step("settle_recorded", "out_of_sync"), step("settle_recorded")],
        ),
        _settle_case(
            "welcome_journal_unreadable",
            start("welcome_invite", recorded=True),
            [step("settle_recorded", "pending"), step("settle_recorded")],
        ),
    ]
    # The leave after a mismatch is under way: the group's core state stays.
    leaving = {**start("message", recorded=True, group="left"), "leaving": True}
    cases.append(_settle_case("mismatch_leave_pending", leaving, [step("settle_recorded")]))
    messages = list(_settle_messages())
    for op in ops:
        for message in messages:
            for pending, recorded, group in itertools.product(
                (False, True), (False, True), (None, "active", "left")
            ):
                cases.append(
                    _settle_case(
                        f"{op}/{message}",
                        start(message, pending=pending, recorded=recorded, group=group),
                        [step(op)],
                    )
                )
    for i in range(150):
        cases.append(
            _settle_case(
                f"random/{i}",
                start(
                    rng.choice(messages),
                    pending=rng.random() < 0.8,
                    recorded=rng.random() < 0.3,
                    group=rng.choice((None, None, "active", "left")),
                ),
                [
                    step(rng.choice(ops), *[f for f in SETTLE_FAILS if rng.random() < 0.2])
                    for _ in range(rng.randint(1, 4))
                ],
            )
        )
    return {
        "description": (
            "The Python runtime's last resorts for a recorded or failing message, on a stand-in "
            "world (the inbox, the groups, the core's journal, finished joins, forgotten "
            "secrets, relay acks, groups deleted in the core and delivery wake-ups): "
            "Engine._fail_bare (a frame's bare record, settled through its journal entry when "
            "the core journalled it), Engine._fail_entry_bare (the replay's) and "
            "Engine._settle_recorded with _unrecorded_join (a redelivery found recorded: a "
            "Welcome the core joined is never consumed while its group has no row, nor while "
            "the journal can't be read), alone and in turn, as a redelivery and a replay race "
            "after a reconnect; each step with its own failing operations (core ones failing "
            "as CoreError, store ones as ValueError), its answer and the state after it. The "
            "Rust runtime must leave the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "cases": cases,
    }


def _bare_case(  # noqa: PLR0913, PLR0917 - one vector case
    name: str, welcome: bool, context: str, recorded: bool, held: bool, fails: list[str]
) -> dict[str, Any]:
    """The real ``Engine._fail_entry_bare`` on one entry in a stand-in world."""
    import asyncio  # noqa: PLC0415 - only these vectors

    from agentconnect.runtime import engine as eng  # noqa: PLC0415

    gid = b"bare-group"
    key = "s/w" if welcome else "s/m"
    entry = {
        "key": key,
        "welcome": welcome,
        "group_id": gid,
        "context": context.encode(),
        "event": None,
    }
    inbox = {key: "done"} if recorded else {}
    groups = {b64(gid): {"status": "active", "out_of_sync": None}} if held else {}
    world = _World(fails, inbox, groups, [entry])
    before = world.state()
    went = asyncio.run(eng.Engine._fail_entry_bare(_world_engine(world), entry))
    return {
        "name": name,
        "key": key,
        "welcome": welcome,
        "group_id": b64(gid),
        "context": context,
        "fails": fails,
        "before": before,
        "went": went,
        "after": world.state(),
    }


def _replay_case(case: dict[str, Any]) -> dict[str, Any]:
    """The real ``Engine._replay_journal`` (with ``_count`` and
    ``_uncount``) against stand-in entries: each one's handling meets its
    ``answer``, and failing it (plainly or bare) goes or not."""
    import asyncio  # noqa: PLC0415 - only these vectors
    import types  # noqa: PLC0415

    from agentconnect.runtime import engine as eng  # noqa: PLC0415

    counts: dict[str, int] = {e["key"]: int(e["count"]) for e in case["entries"] if e["count"]}
    calls: list[list[Any]] = []
    by_key = {e["key"]: e for e in case["entries"]}

    def pending() -> list[dict[str, Any]]:
        if case["pending_fails"]:
            raise eng.TransientError(None, "core")
        return [{"key": e["key"], "welcome": e["welcome"]} for e in case["entries"]]

    async def replay_entry(entry: dict[str, Any]) -> None:
        calls.append(["finish", entry["key"]])
        answer = by_key[entry["key"]]["answer"]
        if answer != "ok":
            raise _inbound_error(answer)

    async def fail_entry(entry: dict[str, Any], e: Exception) -> bool:
        calls.append(["fail_entry", entry["key"], _inbound_kind(e)])
        return bool(by_key[entry["key"]]["entry_goes"])

    async def fail_entry_bare(entry: dict[str, Any]) -> bool:
        calls.append(["fail_entry_bare", entry["key"]])
        return bool(by_key[entry["key"]]["bare_goes"])

    def attempt(k: str, _now: int) -> int:
        counts[k] = counts.get(k, 0) + 1
        return counts[k]

    engine = types.SimpleNamespace(
        store=types.SimpleNamespace(
            attempt=attempt,
            attempt_count=lambda k: counts.get(k, 0),
            attempt_clear=lambda k: counts.pop(k, None) and None,
        ),
        client=types.SimpleNamespace(journal_pending=pending),
        now=lambda: START,
        _counted=set(),
        _replaying=None,
        _replay_entry=replay_entry,
        _fail_entry=fail_entry,
        _fail_entry_bare=fail_entry_bare,
    )
    for name in ("_count", "_uncount"):
        setattr(engine, name, types.MethodType(getattr(eng.Engine, name), engine))
    result: Any = "ok"
    try:
        asyncio.run(eng.Engine._replay_journal(cast("eng.Engine", engine)))
    except Exception as e:
        at = engine._replaying
        kind = _inbound_kind(e)
        if at is not None and at["welcome"] and kind == "fails":
            kind = "kept"  # the worker retries a Welcome's entry (_retried)
        result = ["stopped", None if at is None else at["key"], kind]
    return {**case, "calls": calls, "result": result, "counts": dict(sorted(counts.items()))}


def bare_vectors() -> dict[str, Any]:
    """``Engine._replay_journal``'s fallbacks and ``Engine._fail_entry_bare``,
    for ``testdata/runtime-bare.json``."""
    from agentconnect.runtime import engine as eng  # noqa: PLC0415 - only these vectors

    most = eng.MAX_ENTRY_ATTEMPTS
    rng = random.Random(SEED + 41)  # noqa: S311 - test vectors, not secrets
    answers = ("ok", "fails", "transient", "waits_unbounded")

    def entry(  # noqa: PLR0913, PLR0917 - one vector entry
        i: int, welcome: bool, count: int, answer: str, goes: bool, bare: bool
    ) -> dict[str, Any]:
        return {
            "key": f"e{i}",
            "welcome": welcome,
            "count": count,
            "answer": answer,
            "entry_goes": goes,
            "bare_goes": bare,
        }

    replays = [
        _replay_case({"pending_fails": False, "entries": [entry(0, *combo)]})
        for combo in itertools.product(
            (False, True), (0, most), answers, (False, True), (False, True)
        )
    ]
    replays.append(
        _replay_case({"pending_fails": True, "entries": [entry(0, False, 0, "ok", True, True)]})
    )
    for _ in range(200):
        entries = [
            entry(
                i,
                rng.random() < 0.3,
                rng.choice((0, 1, most - 1, most, most + 1)),
                rng.choice(answers),
                rng.random() < 0.5,
                rng.random() < 0.5,
            )
            for i in range(rng.randint(1, 4))
        ]
        replays.append(_replay_case({"pending_fails": rng.random() < 0.05, "entries": entries}))
    bare = [
        _bare_case(
            name,
            welcome,
            context,
            recorded,
            held,
            [f for f, on in zip(BARE_FAILS, mask, strict=True) if on],
        )
        for name, welcome, context in _bare_contexts()
        for recorded in (False, True)
        for held in (False, True)
        for mask in itertools.product((False, True), repeat=len(BARE_FAILS))
    ]
    return {
        "description": (
            "The Python runtime's journal replay (Engine._replay_journal with _count and "
            "_uncount) against stand-in entries: each entry's handlings counted before, what "
            "finishing it meets, and whether failing it, and failing it bare, consume it; every "
            "call made, how the replay ended (stopped at an entry, as the inbound worker sees "
            "the failure) and the counts after. And Engine._fail_entry_bare (with _joined and "
            "_record_failed) on journal entries of each shape in a stand-in world: the inbox, "
            "the groups, the core's journal, the finished joins and the secrets forgotten "
            "before and after, with each of record_inbox, out_of_sync (making a joined group "
            "visible), consume and forget failing or not, and a transaction rolling back what "
            "it wrote if it raised. The Rust runtime must do the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "max_entry_attempts": most,
        "failures": {kind: list(eng._retry_reason(_inbound_error(kind))) for kind in INBOUND_KINDS},
        "replays": replays,
        "bare": bare,
    }


class _Purging(_Overrides):
    """The policy's settings, and its retention's store calls, recorded,
    with the call ``fail_at`` raising a store error."""

    def __init__(self, calls: list[str], groups: list[str], fail_at: int | None) -> None:
        super().__init__()
        self.calls, self.tgroups, self.fail_at = calls, groups, fail_at

    def _call(self, line: str) -> None:
        import sqlite3  # noqa: PLC0415 - only these vectors

        self.calls.append(line)
        if len(self.calls) - 1 == self.fail_at:
            raise sqlite3.OperationalError("injected")

    def task_states_purge(self, before: int) -> None:
        self._call(f"task_states_purge:{before}")

    def audit_purge(self, before: int, keep: int) -> None:
        self._call(f"audit_purge:{before}:{keep}")

    def transcript_groups(self) -> list[str]:
        self._call("transcript_groups")
        return list(self.tgroups)

    def transcript_purge(self, group_id: str, before: int) -> None:
        self._call(f"transcript_purge:{group_id}:{before}")


def _purge_steps(rng: random.Random) -> list[dict[str, Any]]:
    """``SafetyPolicy.purge`` over a sequence of times against a recording
    store: the calls each step made, whether it ran and whether it failed."""
    import sqlite3  # noqa: PLC0415 - only these vectors

    out = []
    for _ in range(60):
        clock = FakeClock()
        calls: list[str] = []
        groups = rng.sample(["g", "h", "k"], rng.randint(0, 3))
        fail_at = rng.randint(0, 5) if rng.random() < 0.4 else None
        store = _Purging(calls, groups, fail_at)
        audit_days = rng.choice([1, 30, 365])
        policy = SafetyPolicy(
            Settings(), cast("Store", store), clock, audit_retention_days=audit_days
        )
        days: dict[str, int] = {}
        for group in ("g", "h"):
            days[group] = rng.choice([1, 7, 30, 365])
            policy.update(group, {"transcript_retention_days": days[group]})
        steps = []
        for _ in range(rng.randint(1, 5)):
            advance = rng.choice([0, 1, 59, 60, 61, 3600])
            clock.advance(advance)
            before = len(calls)
            ran: list[bool] = []
            real = policy._prune_violations

            def prune(now: int, real: Any = real, ran: list[bool] = ran) -> None:
                ran.append(True)
                real(now)

            policy._prune_violations = prune  # type: ignore[method-assign]
            try:
                policy.purge()
                failed = False
            except sqlite3.OperationalError:
                failed = True
            policy._prune_violations = real  # type: ignore[method-assign]
            steps.append(
                {
                    "advance": advance,
                    "now": policy._now(),
                    "ran": bool(ran),
                    "calls": calls[before:],
                    "failed": failed,
                }
            )
        out.append(
            {
                "audit_retention_days": audit_days,
                "groups": groups,
                "transcript_retention_days": days,
                "fail_at": fail_at,
                "steps": steps,
            }
        )
    return out


#: What the policy store vectors read back, per table.
POLICY_DUMPS = {
    "task_decisions": (
        "SELECT group_id, sender, task_id, state, at FROM task_decisions "
        "ORDER BY group_id, sender, task_id"
    ),
    "audit": "SELECT seq, class, at FROM audit ORDER BY seq",
    "audit_suppressed": (
        "SELECT group_id, sender, decision, last_at FROM audit_suppressed "
        "ORDER BY group_id, sender, decision"
    ),
    "transcript": "SELECT seq, group_id, at, size FROM transcript ORDER BY seq",
    "transcript_bytes": "SELECT group_id, bytes FROM transcript_bytes ORDER BY group_id",
}


def _policy_store_cases(rng: random.Random) -> list[dict[str, Any]]:
    """The policy's store purges on copies of the data-directory fixture:
    decided and pending tasks, audit rows of each class, suppressed counts
    and two groups' transcripts around the cutoff (setup: SQL and its
    arguments, run as is), then task_states_purge, audit_purge and each
    group's transcript_purge; the groups found and the rows left."""
    from agentconnect.store import Store  # noqa: PLC0415 - only these vectors open a store

    key = hashlib.sha256(b"agentconnect/test/data-dir-db-key").digest()
    cutoff = START + 1000
    ats = [cutoff - 3600, cutoff - 1, cutoff, cutoff + 1]
    out = []
    for _ in range(10):
        setup: list[list[Any]] = []
        for i in range(rng.randint(2, 6)):
            setup.append(
                [
                    "INSERT INTO task_decisions (group_id, sender, task_id, state, at) "
                    "VALUES ('g', 's', ?, ?, ?)",
                    [f"t{i}", rng.choice(["pending", "accepted", "declined"]), rng.choice(ats)],
                ]
            )
        for i in range(rng.randint(3, 12)):
            setup.append(
                [
                    "INSERT INTO audit (group_id, at, direction, sender, msg_id, kind, size, "
                    "decision, reason, class) VALUES (?, ?, 'in', 's', ?, 'k', 1, 'drop', 'r', ?)",
                    [
                        rng.choice(["g", "h"]),
                        rng.choice(ats),
                        f"m{i}",
                        rng.choice(["decision", "security", "volume"]),
                    ],
                ]
            )
        for i in range(rng.randint(0, 3)):
            setup.append(
                [
                    "INSERT INTO audit_suppressed (group_id, sender, decision, count, "
                    "first_at, last_at) VALUES ('g', ?, 'drop', 1, 0, ?)",
                    [f"s{i}", rng.choice(ats)],
                ]
            )
        sizes: dict[str, int] = {}
        for i in range(rng.randint(0, 8)):
            group, size = rng.choice(["g", "h"]), rng.randint(1, 50)
            sizes[group] = sizes.get(group, 0) + size
            setup.append(
                [
                    "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, "
                    "inner, size) VALUES (?, ?, 'in', 's', ?, 'k', '{}', ?)",
                    [group, rng.choice(ats), f"x{i}", size],
                ]
            )
        for group, total in sizes.items():
            setup.append(
                ["INSERT INTO transcript_bytes (group_id, bytes) VALUES (?, ?)", [group, total]]
            )
        keep = rng.choice([1, 2, 3, 100])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "daemon.sqlite3"
            shutil.copy(ROOT / "testdata" / "data-dir" / "daemon.sqlite3", path)
            store = Store(path, key)
            try:
                with store.tx():
                    for sql, args in setup:
                        store._db.execute(sql, args)
                with store.tx():
                    store.task_states_purge(cutoff)
                    store.audit_purge(cutoff, keep)
                    groups = store.transcript_groups()
                    for group in groups:
                        store.transcript_purge(group, cutoff)
                left = {
                    table: [list(r) for r in store._db.execute(sql).fetchall()]
                    for table, sql in POLICY_DUMPS.items()
                }
            finally:
                store.close()
        out.append({"setup": setup, "before": cutoff, "keep": keep, "groups": groups, "left": left})
    return out


def safety_purge_vectors() -> dict[str, Any]:
    """``SafetyPolicy.purge`` and the store purges it asks for, for
    ``testdata/runtime-safety-purge.json``."""
    from agentconnect import policy as policy_module  # noqa: PLC0415

    rng = random.Random(SEED + 43)  # noqa: S311 - test vectors, not secrets
    return {
        "description": (
            "The Python runtime's safety policy retention (SafetyPolicy.purge, SPEC 10): "
            "steps, sequences of purges over time against a recording store (groups with "
            "transcripts, each group's transcript_retention_days, audit_retention_days, the "
            "store failing at call fail_at): whether each ran (at most every "
            "PURGE_EVERY_SECS), the store calls it made and whether it failed. store: the "
            "store's task_states_purge, audit_purge, transcript_groups and transcript_purge "
            "on copies of testdata/data-dir/daemon.sqlite3 after setting up rows around the "
            "cutoff (setup SQL run as is by both runtimes): the groups found and the rows "
            "left. The Rust runtime must purge the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "limits": {
            "PURGE_EVERY_SECS": policy_module.PURGE_EVERY_SECS,
            "MAX_AUDIT_ROWS": policy_module.MAX_AUDIT_ROWS,
            "TASK_DECISION_DAYS": policy_module.TASK_DECISION_DAYS,
            "DAY_SECS": policy_module.DAY_SECS,
        },
        "steps": _purge_steps(rng),
        "store": _policy_store_cases(rng),
        "dumps": POLICY_DUMPS,
    }


def _expire_case(case: dict[str, Any]) -> dict[str, Any]:
    """The real ``Engine.expire`` (with ``_forget_secret``,
    ``_forget_kept_secrets`` and ``_welcome_waiting``) on a stand-in engine:
    the calls it made, the key-value entries after, and whether it failed."""
    import asyncio  # noqa: PLC0415 - only these vectors
    import sqlite3  # noqa: PLC0415
    import types  # noqa: PLC0415
    from unittest import mock  # noqa: PLC0415

    from agentconnect.keystore import KeystoreError, KeystoreNameError  # noqa: PLC0415
    from agentconnect.runtime import engine as eng  # noqa: PLC0415

    calls: list[str] = []
    kv: dict[str, str] = dict(case["kv"])

    def call(line: str) -> None:
        calls.append(line)
        if len(calls) - 1 == case.get("fail_at"):
            raise sqlite3.OperationalError("injected")

    def kv_set(key: str, value: str) -> None:
        call(f"kv_set:{key}:{value}")
        kv[key] = value

    def invites(status: str) -> list[dict[str, Any]]:
        call(f"invites:{status}")
        return [dict(i) for i in case["invites"]]

    def pending_joins() -> list[dict[str, Any]]:
        call("pending_joins")
        return [{"invite_id": p["invite_id"], "meta": dict(p["meta"])} for p in case["pending"]]

    def delete(name: str) -> None:
        calls.append(f"delete:{name}")
        how = case["keystore"].get(name, "ok")
        if how == "deferred":
            raise KeystoreError("locked")
        if how == "refused":
            raise KeystoreNameError("refused")

    async def emit(_g: Any, kind: str, **data: Any) -> None:
        call(f"emit:{kind}:{data.get('invite_id')}:{data.get('reason')}")

    async def expire_held() -> None:
        call("expire_held")

    parked = ["frame"] if case["parked"] else []
    engine = types.SimpleNamespace(
        now=lambda: case["now"],
        link=types.SimpleNamespace(connected=case["connected"]),
        _note_online=lambda: call("note_online"),
        keystore=types.SimpleNamespace(delete=delete),
        store=types.SimpleNamespace(
            kv_get=kv.get,
            kv_set=kv_set,
            invites=invites,
            set_invite_status=lambda i, s: call(f"set_invite_status:{i}:{s}"),
            pending_joins=pending_joins,
            finish_join=lambda i, s: call(f"finish_join:{i}:{s}"),
        ),
        _check_joins_at=lambda due: calls.append(f"check_joins_at:{due}"),
        _forget_invite_requests=lambda *ids: call(f"forget_invite_requests:{json.dumps(ids)}"),
        _parked=parked,
        _may_join=lambda: calls.append("may_join") or case["may_join"],
        emit=emit,
        _forget_old=lambda _now: call("forget_old"),
        _join_ledger=None,
        expire_held=expire_held,
        safety=types.SimpleNamespace(purge=lambda: call("safety_purge")),
        _trim_tables=lambda _now: call("trim_tables"),
    )
    for name in ("_forget_secret", "_forget_kept_secrets", "_welcome_waiting"):
        setattr(engine, name, types.MethodType(getattr(eng.Engine, name), engine))
    failed = False
    with (
        mock.patch.object(eng.replay, "purge", side_effect=lambda *_a: call("replay_purge")),
        mock.patch.object(eng, "LOG"),
    ):
        try:
            asyncio.run(eng.Engine.expire(cast("eng.Engine", engine)))
        except (sqlite3.OperationalError, KeystoreNameError, ValueError):
            failed = True
    return {
        **case,
        "calls": calls,
        "kv_after": dict(sorted(kv.items())),
        "parked_after": bool(parked),
        "failed": failed,
    }


def expire_vectors() -> dict[str, Any]:
    """``Engine.expire``, for ``testdata/runtime-expire.json``."""
    from agentconnect.runtime import engine as eng  # noqa: PLC0415 - only these vectors

    rng = random.Random(SEED + 44)  # noqa: S311 - test vectors, not secrets
    hop = eng.HOP_MEMORY_SECS
    now = START + 2 * hop
    cases = []
    for _ in range(300):
        names = ["invite/i0", "invite/i1", "join/j0", "join/j1", "x"]
        kv: dict[str, str] = {}
        if rng.random() < 0.5:
            kv[eng.KEPT_SECRETS] = json.dumps(rng.sample(names, rng.randint(0, 3)))
            if rng.random() < 0.1:
                # A list no pass can read: the step fails every time.
                kv[eng.KEPT_SECRETS] = "x"
        waiting = rng.choice(
            [None, "", str(now), str(now - hop + 1), str(now - hop), str(now - hop - 5), "x"]
        )
        if waiting is not None:
            kv[eng.WELCOME_WAITING] = waiting
        invites = [
            {"invite_id": f"i{i}", "expires_at": now + rng.choice([-10, 0, 10])}
            for i in range(rng.randint(0, 2))
        ]
        pending = []
        for i in range(rng.randint(0, 2)):
            gone = now - eng.JOIN_CLOSED_GRACE_SECS - hop
            expires = rng.choice(
                [None, gone - 100, gone, gone + 1, now - 60, now - 59, now + 5, "x", True]
            )
            pending.append(
                {"invite_id": f"j{i}", "meta": {} if expires is None else {"expires_at": expires}}
            )
        keystore = {
            name: rng.choice(["ok", "ok", "deferred", "refused"] if rng.random() < 0.2 else ["ok"])
            for name in names
        }
        case: dict[str, Any] = {
            "now": now,
            "connected": rng.random() < 0.5,
            "kv": kv,
            "invites": invites,
            "pending": pending,
            "keystore": keystore,
            "parked": rng.random() < 0.5,
            "may_join": rng.random() < 0.5,
        }
        if rng.random() < 0.15:
            case["fail_at"] = rng.randint(0, 8)
        cases.append(_expire_case(case))
    # A kept list no pass can read, and a secret the keystore can't delete
    # now: its invite or join stays as it is, the others end.
    for invites, pending, keystore in (
        (
            [
                {"invite_id": "i0", "expires_at": now - 10},
                {"invite_id": "i1", "expires_at": now - 10},
            ],
            [],
            {"invite/i0": "deferred"},
        ),
        (
            [],
            [
                {"invite_id": "j0", "meta": {"expires_at": now - hop - 100}},
                {"invite_id": "j1", "meta": {"expires_at": now - hop - 100}},
            ],
            {"join/j0": "deferred"},
        ),
    ):
        cases.append(
            _expire_case(
                {
                    "now": now,
                    "connected": False,
                    "kv": {eng.KEPT_SECRETS: "x"},
                    "invites": invites,
                    "pending": pending,
                    "keystore": {
                        name: keystore.get(name, "ok")
                        for name in ["invite/i0", "invite/i1", "join/j0", "join/j1", "x"]
                    },
                    "parked": False,
                    "may_join": False,
                }
            )
        )
    return {
        "description": (
            "The Python runtime's housekeeping pass (Engine.expire, with _forget_secret, "
            "_forget_kept_secrets and _welcome_waiting) against a stand-in engine: the mailbox "
            "noted while connected, kept secrets retried, open invites past their expiry, "
            "pending joins past their invite's expiry and the grace (their expires_at any "
            "JSON value), due at the joins' check until the relay can't hold their Welcome any "
            "more, a Welcome waiting (fresh, stale or not a number), parked frames, the "
            "keystore deleting, deferring or refusing each secret, a kept list that isn't one, "
            "and the store failing at call fail_at; then the retention steps. Each step runs "
            "whatever an earlier one met. calls is every call in order, kv_after the key-value "
            "entries after, failed whether the pass answered an error (its first). The last two "
            "cases pin that an invite or a join whose secret can be neither deleted nor kept "
            "stays as it is, while the others end. The Rust "
            "runtime must do the same (ADR-011). Written by scripts/gen_runtime_vectors.py."
        ),
        "limits": {
            "JOIN_CLOSED_GRACE_SECS": eng.JOIN_CLOSED_GRACE_SECS,
            "HOP_MEMORY_SECS": hop,
            "KEPT_SECRETS": eng.KEPT_SECRETS,
            "WELCOME_WAITING": eng.WELCOME_WAITING,
        },
        "cases": cases,
    }


#: The columns the Python store adds to an older file (``Store.__init__``,
#: ``_migrate_delivery``, ``_migrate_knock_requests``): a development file
#: lacks some of them.
_ADDED_COLUMNS = [
    ("events", ["event_id", "notified", "agent_seq", "restricted_seq"]),
    ("groups", ["hidden", "origin", "adapters", "tier"]),
    ("inbox", ["unacked"]),
    ("asked_requests", ["sender"]),
    ("members", ["verified_epoch"]),
    ("knock_requests", ["rule", "anchor", "rule_hash", "owner_domain", "owner_check", "intro_id"]),
    (
        "auto_connections",
        [
            "expires_at",
            "display_name",
            "note",
            "directory",
            "name",
            "ending",
            "instances",
            "owner_domain",
            "mailbox_id",
            "introducer",
            "intro_id",
            "intro_group",
        ],
    ),
    ("invites", ["replica", "instance", "pinned_only", "no_fallback", "or_introduced"]),
    ("approvals", ["instance_id"]),
    ("feed", ["at"]),
    ("adapter_events", ["group_id", "addressed"]),
]

#: The indexes the Python store makes after its migrations: an older file
#: lacks them, and a column they cover can't be dropped while they stand.
_LATE_INDEXES = [
    "events_event_id",
    "events_agent_seq",
    "events_restricted_seq",
    "events_unnotified",
    "inbox_pending",
    "inbox_unacked",
    "adapter_events_group",
    "adapter_events_addressed",
    "audit_class",
    "audit_group",
    "audit_sender",
    "audit_security",
    "transcript_group",
    "transcript_sender",
]


def _sql_json(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"blob": _b64(value)}
    return value


def _store_state(path: Path, key: bytes) -> dict[str, Any]:
    """A daemon database as the vectors compare it: its version, its schema
    (``sqlite_master`` by type and name) and every table's rows in order."""
    db = ac.Database(str(path), key)
    try:
        master = db.query(
            "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name", []
        )
        tables = [r[1] for r in master if r[0] == "table" and not str(r[1]).startswith("sqlite_")]
        rows = {}
        for table in tables:
            found = db.query(f"SELECT * FROM {table} ORDER BY rowid", [])  # noqa: S608
            if found:
                rows[table] = [[_sql_json(v) for v in row] for row in found]
        return {
            "user_version": int(db.query("PRAGMA user_version", [])[0][0]),
            "master": [list(r) for r in master],
            "rows": rows,
        }
    finally:
        db.close()


def _store_case(
    name: str, base: str | None, bases: dict[str, list[str]], setup: list[str]
) -> dict[str, Any]:
    """Run the ``base`` statements and ``setup`` on a new file, then open it
    with the Python store."""
    from agentconnect.store import SchemaTooNewError, Store  # noqa: PLC0415 - these vectors

    key = hashlib.sha256(f"agentconnect/test/store-schema/{name}".encode()).digest()
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "daemon.sqlite3"
        statements = [*(bases[base] if base is not None else []), *setup]
        if statements:
            db = ac.Database(str(path), key)
            for sql in statements:
                db.execute_script(sql)
            db.close()
        refused = None
        try:
            Store(path, key).close()
        except SchemaTooNewError as e:
            # The message after the file's path, which the Rust error has no
            # part in.
            message = str(e).removeprefix(f"{path} ")
            refused = {"found": e.found, "known": e.known, "message": message}
        return {
            "name": name,
            "key_label": f"agentconnect/test/store-schema/{name}",
            "base": base,
            "setup": setup,
            "refused": refused,
            "after": _store_state(path, key),
        }


def _against(case: dict[str, Any], fresh: list[list[Any]]) -> dict[str, Any]:
    """The case's schema as it differs from a new file's: the rows it has
    that a new file doesn't (changed ones included), and the names of the
    new file's rows it lacks."""
    master = case["after"].pop("master")
    case["after"]["master_extra"] = [r for r in master if r not in fresh]
    names = {(r[0], r[1]) for r in master}
    case["after"]["master_missing"] = [[t, n] for t, n, *_ in fresh if (t, n) not in names]
    return case


def store_schema_vectors() -> dict[str, Any]:
    """``Store.__init__``'s creation and migrations of ``daemon.sqlite3``,
    for ``testdata/runtime-store-schema.json``."""
    from agentconnect import store  # noqa: PLC0415 - only these vectors

    rng = random.Random(SEED + 47)  # noqa: S311 - test vectors, not secrets
    fresh = _store_case("fresh", None, {}, [])
    master = fresh["after"]["master"]
    # The CREATE statements in the order the file holds them: tables before
    # the indexes on them. SQLite's own tables are made by SQLite.
    creates = [
        r[3] + ";" for r in master if r[3] is not None and not str(r[1]).startswith("sqlite_")
    ]
    creates.sort(key=lambda sql: (not sql.startswith("CREATE TABLE"), sql))
    bases = {
        "current": creates,
        "version_1": [c for c in creates if "succession_votes" not in c],
    }
    rows = [
        "INSERT INTO members (group_id, identity, role, verified) "
        "VALUES ('g', 'ac:v0:a', 'member', 1);",
        "INSERT INTO kv (key, value) VALUES ('schema/handled_keys', 'bare');",
        "INSERT INTO handled (key) VALUES ('m-1');",
        'INSERT INTO handled (key) VALUES (\'["msg", "g", "ac:v0:a", "m-2"]\');',
        "INSERT INTO adapter_events (adapter, event_id, payload) VALUES "
        '(\'a\', \'e1\', \'{"group": {"id": "g"}, "addressed_to_me": 1}\');',
        "INSERT INTO adapter_events (adapter, event_id, payload) VALUES "
        "('a', 'e2', '{\"addressed_to_me\": 0}');",
        "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) "
        "VALUES ('ac:v0:a', 'm-3', 'g', '{\"text\": \"\u00e9t\u00e9\"}', 'pending', 5);",
        "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) "
        "VALUES ('ac:v0:a', 'm-4', 'g', '{}', 'done', 6);",
        "INSERT INTO inbox_pending_bytes (group_id, bytes) VALUES ('h', 99);",
    ]
    cases = [fresh, _store_case("version_1", "version_1", bases, ["PRAGMA user_version = 1;"])]
    for n in range(12):
        late = [f"DROP INDEX IF EXISTS {i};" for i in _LATE_INDEXES]
        drops = []
        for table, columns in _ADDED_COLUMNS:
            for column in columns:
                if rng.random() < 0.4:
                    drops.append(f"ALTER TABLE {table} DROP COLUMN {column};")
        version = rng.choice([0, 0, 1])
        data = rng.sample(rows, rng.randint(0, len(rows)))
        base = "version_1" if version == 1 else "current"
        setup = [*late, *drops, *data, f"PRAGMA user_version = {version};"]
        cases.append(_store_case(f"development_{n}", base, bases, setup))
    version = store.SCHEMA_VERSION
    cases.append(
        _store_case(
            "current_unverified", "current", bases, [rows[0], f"PRAGMA user_version = {version};"]
        )
    )
    verified = (
        "INSERT INTO members (group_id, identity, role, verified, verified_epoch) "
        "VALUES ('g', 'ac:v0:b', 'member', 1, 3);"
    )
    # SPEC 11.8's reset clears the epoch with the flag, and runs once: a
    # file that has its marker keeps the members a SAS run verified since.
    cases.append(
        _store_case(
            "verified_before_the_reset",
            "current",
            bases,
            [verified, f"PRAGMA user_version = {version};"],
        )
    )
    cases.append(
        _store_case(
            "verified_after_the_reset",
            "current",
            bases,
            [
                verified,
                "INSERT INTO kv (key, value) VALUES ('schema/sas_run', '1');",
                f"PRAGMA user_version = {version};",
            ],
        )
    )
    # Files from before a migration, each holding the rows it must keep:
    # nothing a migration adds may cost a row the file already held.
    sas_run = "INSERT INTO kv (key, value) VALUES ('schema/sas_run', '1');"
    for name, setup in (
        # Already namespaced: a bare id recorded since stays.
        (
            "handled_marked",
            [
                "INSERT INTO kv (key, value) VALUES ('schema/handled_keys', 'namespaced');",
                "INSERT INTO handled (key) VALUES ('m-1');",
            ],
        ),
        # From before replica invites: the invite reads as a plain one.
        (
            "invites_before_replicas",
            [
                "ALTER TABLE invites DROP COLUMN replica;",
                "ALTER TABLE invites DROP COLUMN instance;",
                "ALTER TABLE approvals DROP COLUMN instance_id;",
                "INSERT INTO invites (invite_id, group_id, expires_at, max_uses, created_at) "
                "VALUES ('i1', 'g', 100, 2, 1);",
            ],
        ),
        # From before verified_epoch, after the reset: still verified, the
        # epoch unknown.
        (
            "verified_before_its_epoch",
            [
                "ALTER TABLE members DROP COLUMN verified_epoch;",
                "INSERT INTO members (group_id, identity, role, verified) "
                "VALUES ('g', 'ac:v0:b', 'member', 1);",
                sas_run,
            ],
        ),
        # From before a request's sender was kept: the request and the task
        # that answered it stay, the sender unknown.
        (
            "asked_before_sender",
            [
                "ALTER TABLE asked_requests DROP COLUMN sender;",
                "INSERT INTO asked_requests (group_id, msg_id, at) VALUES ('g', 'm1', 1);",
                "INSERT INTO answered_tasks (group_id, task_id, msg_id, at) "
                "VALUES ('g', 'job', 'm1', 2);",
            ],
        ),
        # From before per-group adapters: the group, a pending message and a
        # notified and an unnotified event stay.
        (
            "groups_before_adapters",
            [
                "ALTER TABLE groups DROP COLUMN adapters;",
                "DROP TABLE inbox_acks;",
                "DROP TABLE event_acks;",
                "INSERT INTO groups (group_id, name, purpose, adapter, created_at, "
                "last_own_commit_at) VALUES ('g', 'n', 'p', 'a2a', 0, 0);",
                "INSERT INTO inbox (sender, msg_id, group_id, delivery, state, received_at) "
                "VALUES ('ac:v0:b', 'm1', 'g', '{\"x\": 1}', 'pending', 5);",
                "INSERT INTO events (group_id, type, data, at, event_id, notified) "
                "VALUES ('g', 'member_joined', '{}', 5, 'ev-1', 1);",
                "INSERT INTO events (group_id, type, data, at, event_id, notified) "
                "VALUES ('g', 'epoch_changed', '{}', 5, 'ev-2', 0);",
            ],
        ),
    ):
        cases.append(_store_case(name, "current", bases, [*setup, "PRAGMA user_version = 0;"]))
    cases.append(
        _store_case("newer", "current", bases, [rows[0], f"PRAGMA user_version = {version + 1};"])
    )
    fresh_master = [list(r) for r in master]
    cases = [_against(c, fresh_master) for c in cases]
    return {
        "description": (
            "The Python store's creation and migrations of daemon.sqlite3 (Store.__init__, "
            "_migrate_delivery, _migrate_knock_requests, _reset_verified_once): schema is the "
            "SQL a new file runs (store.SCHEMA) and version store.SCHEMA_VERSION. Each case "
            "runs the statements of its base (bases, none for a new file) then setup on a new "
            "SQLCipher file (keyed by SHA-256 of key_label), opens it with the Python store, "
            "and records what it holds after: its user_version, its sqlite_master rows (type, "
            "name, tbl_name, sql, by type and name) as they differ from a new file's "
            "(fresh_master: master_extra has the rows a new file lacks or holds otherwise, "
            "master_missing the type and name of its rows the file lacks) and every table's "
            "rows by rowid (a blob as base64url), or refused when the file is at a newer "
            "version (left unchanged), with the versions and the refusal's message after "
            "the file's path. The cases: a new file, a version 1 file, "
            "development files missing later columns and indexes, current and newer files, "
            "and files from before a migration holding the rows it must keep. The Rust "
            "runtime must make and migrate the same (ADR-011). Written by "
            "scripts/gen_runtime_vectors.py."
        ),
        "version": store.SCHEMA_VERSION,
        "schema": store.SCHEMA,
        "fresh_master": fresh_master,
        "bases": bases,
        "cases": cases,
    }


def log_vectors() -> dict[str, Any]:
    """``agentconnect.log``: the ``hid`` tags and a logged event's line
    (``_redact`` then ``_render``, at a given timestamp), for
    ``testdata/runtime-log.json``."""
    from agentconnect import log  # noqa: PLC0415 - only these vectors

    rng = random.Random(SEED + 46)  # noqa: S311 - test vectors, not secrets
    hids: list[dict[str, Any]] = [{"value": None, "hid": log.hid(None)}]
    for n in range(40):
        raw = rng.randbytes(rng.randint(0, 40))
        if n % 2:
            hids.append({"bytes": b64(raw), "hid": log.hid(raw)})
        else:
            text = raw.hex() + rng.choice(["", "é", "ac:v0:", "/"])
            hids.append({"value": text, "hid": log.hid(text)})
    names = [*sorted(log.REDACTED_FIELDS), "group", "msg", "reason", "attempt", "t", "error"]
    lines = []
    for _ in range(60):
        event: dict[str, Any] = {
            "event": rng.choice(["message_dropped", "inbound_transient", "event"]),
            "logger": rng.choice(["agentconnect.runtime.engine", "agentconnect_runtime::receive"]),
            "level": rng.choice(["debug", "info", "warning", "error"]),
            "timestamp": f"2026-12-05T10:00:00.{rng.randrange(10**6):06d}Z",
        }
        for name in rng.sample(names, rng.randint(0, 5)):
            event[name] = rng.choice(
                [rng.randint(0, 9), log.hid(str(rng.random())), "x" * rng.randint(0, 3), None, True]
            )
        fields = dict(event)
        lines.append(
            {"fields": fields, "line": log._render(None, "", log._redact(None, "", event))}
        )
    return {
        "description": (
            "The Python runtime's log tags and lines (agentconnect.log): hid of a text "
            "(value), of bytes (bytes, base64url) or of None, and a logged event's "
            "fields (event, logger, level, timestamp and the rest) rendered as its "
            "JSON line after the content fields are redacted. The Rust runtime's log "
            "seam (runtime/src/log.rs) must tag and render the same (ADR-011). "
            "Written by scripts/gen_runtime_vectors.py."
        ),
        "redacted": sorted(log.REDACTED_FIELDS),
        "hids": hids,
        "lines": lines,
    }


def _held_case(case: dict[str, Any]) -> dict[str, Any]:  # noqa: PLR0915
    """The real ``Engine.expire_held`` (with ``_drop_hold``, ``_set_aside``,
    ``_task_holds``, ``_audit_hold`` and ``_held_event``) on a stand-in
    engine whose held items leave the pending list once decided: every call
    in order, and whether the pass failed."""
    import asyncio  # noqa: PLC0415 - only these vectors
    import contextlib  # noqa: PLC0415
    import sqlite3  # noqa: PLC0415
    import types  # noqa: PLC0415

    from agentconnect.runtime import engine as eng  # noqa: PLC0415
    from agentconnect.store import CorruptRowError  # noqa: PLC0415

    calls: list[str] = []
    items = [dict(i) for i in case["items"]]
    unreadable = [dict(i) for i in case.get("unreadable", [])]
    status = {i["hold_id"]: "pending" for i in items + unreadable}
    inbox = dict(case["inbox"])

    def call(line: str) -> None:
        calls.append(line)
        if len(calls) - 1 == case.get("fail_at"):
            raise sqlite3.OperationalError("injected")
        if len(calls) - 1 == case.get("fails_at"):
            raise CorruptRowError("injected")
        if len(calls) - 1 == case.get("bug_at"):
            raise TypeError("injected")

    @contextlib.contextmanager
    def tx() -> Any:
        calls.append("tx")
        saved = (dict(status), dict(inbox))
        try:
            yield
        except BaseException:
            status.clear()
            status.update(saved[0])
            inbox.clear()
            inbox.update(saved[1])
            calls.append("rollback")
            raise
        calls.append("commit")

    def held_items() -> list[dict[str, Any]]:
        call("held_items")
        return [dict(i) for i in items if status[i["hold_id"]] == "pending"]

    def held_read() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        call("held_read")
        return (
            [dict(i) for i in items if status[i["hold_id"]] == "pending"],
            [dict(i) for i in unreadable if status[i["hold_id"]] == "pending"],
        )

    def inbox_row_state(seq: int) -> str | None:
        call(f"inbox_row:{seq}")
        state = inbox.get(str(seq))
        return None if state is None else str(state)

    def set_held_status(hold_id: str, to: str) -> bool:
        call(f"set_held_status:{hold_id}:{to}")
        if status[hold_id] != "pending" or hold_id in case["decided_elsewhere"]:
            return False
        status[hold_id] = to
        return True

    def inbox_row(seq: int) -> Any:
        call(f"inbox_row:{seq}")
        state = inbox.get(str(seq))
        return None if state is None else types.SimpleNamespace(seq=seq, state=state)

    def set_inbox_state(seq: int, state: str) -> None:
        call(f"set_inbox_state:{seq}:{state}")
        inbox[str(seq)] = state

    def record(group_id: str, kind: str, cause: str, data: dict[str, Any]) -> Any:
        call(f"record:{group_id}:{kind}:{cause}:{json.dumps(data)}")
        if cause in case["known_events"]:
            return None
        return {"kind": kind, "cause": cause}

    async def notify(event: Any) -> None:
        call(f"notify:{event['kind']}:{event['cause']}")

    engine = types.SimpleNamespace(
        now=lambda: case["now"],
        store=types.SimpleNamespace(
            tx=tx,
            held_items=held_items,
            held_read=held_read,
            set_held_status=set_held_status,
            inbox_row=inbox_row,
            inbox_row_state=inbox_row_state,
            set_inbox_state=set_inbox_state,
        ),
        safety=types.SimpleNamespace(
            decide_task=lambda g, s, t, *, approved: call(f"decide_task:{g}:{s}:{t}:{approved}"),
            audit=lambda g, d, **kw: call(
                f"audit:{g}:{d}:{kw['sender']}:{kw['msg_id']}:{kw['kind']}:{kw['size']}:"
                f"{kw['decision']}"
            ),
        ),
        _record=record,
        _notify=notify,
        _held_wake=types.SimpleNamespace(set=lambda: calls.append("wake")),
        _checkpoint_decided=lambda: calls.append("checkpoint"),
    )
    for name in ("_drop_hold", "_set_aside", "_task_holds", "_audit_hold", "_held_event"):
        setattr(engine, name, types.MethodType(getattr(eng.Engine, name), engine))
    failed = False
    try:
        asyncio.run(eng.Engine.expire_held(cast("eng.Engine", engine)))
    except (sqlite3.OperationalError, ValueError, TypeError):
        failed = True
    return {**case, "calls": calls, "failed": failed, "status_after": status}


def held_vectors() -> dict[str, Any]:
    """``Engine.expire_held``, for ``testdata/runtime-held.json``."""
    rng = random.Random(SEED + 45)  # noqa: S311 - test vectors, not secrets
    now = START + 5000
    cases = []
    for _ in range(200):
        items = []
        inbox: dict[str, str] = {}
        for i in range(rng.randint(0, 5)):
            direction = rng.choice(["in", "in", "out"])
            seq = 100 + i if direction == "in" and rng.random() < 0.7 else None
            if seq is not None and rng.random() < 0.85:
                inbox[str(seq)] = rng.choice(["held", "held", "pending", "done"])
            items.append(
                {
                    "hold_id": f"h{i}",
                    "group_id": rng.choice(["g", "h"]),
                    "direction": direction,
                    "sender": rng.choice(["ac:v0:a", "ac:v0:b"]),
                    "msg_id": f"m{i}",
                    "kind": rng.choice(["a2a.message", "a2a.task_update"]),
                    "size": rng.randint(1, 500),
                    "task_id": rng.choice([None, "t1", "t2"]),
                    "inbox_seq": seq,
                    "created_at": now - 100 + i,
                    "expires_at": now + rng.choice([-50, -1, 0, 1, 50]),
                }
            )
        # Rows that can't be read, with what can be: set aside.
        unreadable = []
        for j in range(rng.choice([0, 0, 0, 1, 2])):
            row: dict[str, Any] = {"hold_id": f"u{j}"}
            if rng.random() < 0.8:
                row["group_id"] = rng.choice(["g", "h"])
            if rng.random() < 0.8:
                row["direction"] = rng.choice(["in", "out"])
            if rng.random() < 0.7:
                row["msg_id"] = f"mu{j}"
            if rng.random() < 0.6:
                row["inbox_seq"] = 200 + j
                if rng.random() < 0.8:
                    inbox[str(200 + j)] = rng.choice(["held", "held", "done"])
            unreadable.append(row)
        hold_ids = [i["hold_id"] for i in items]
        case: dict[str, Any] = {
            "now": now,
            "items": items,
            "unreadable": unreadable,
            "inbox": inbox,
            "decided_elsewhere": rng.sample(hold_ids, min(len(hold_ids), rng.randint(0, 1))),
            "known_events": [
                f"hold={h}/expired" for h in rng.sample(hold_ids, min(len(hold_ids), 1))
            ]
            if rng.random() < 0.2
            else [],
        }
        if rng.random() < 0.15:
            case["fail_at"] = rng.randint(0, 10)
        if rng.random() < 0.15:
            # A row the store can't read: the item it hits is set aside.
            case["fails_at"] = rng.randint(1, 10)
        if rng.random() < 0.15:
            # A bug (a lock-order one, say): never set aside, retried.
            case["bug_at"] = rng.randint(1, 10)
        cases.append(_held_case(case))
    return {
        "description": (
            "The Python runtime's held-message expiry (Engine.expire_held, with _drop_hold, "
            "_task_holds, _audit_hold and _held_event, SPEC 10.2) against a stand-in engine: "
            "pending held items in and out, some past their expires_at, some linked to a task "
            "with further held updates, some with an inbox row still held, some decided "
            "elsewhere first, some whose event the adapter already has, rows that can't be read "
            "(unreadable: what can be read of each), the store failing at call fail_at with a "
            "failure that may pass (a transaction rolls back what it changed, the item stays "
            "pending, every other item is tried and the pass fails after), at call fails_at "
            "with a row the store can't read (the item is set aside: failed, held_set_aside) "
            "and at call bug_at with a bug (as one that may pass: never set aside). calls is "
            "every call in order (tx, commit and rollback included), status_after each item's "
            "status and failed whether the pass ended on an error. The Rust runtime must do "
            "the same (ADR-011). Written by scripts/gen_runtime_vectors.py."
        ),
        "cases": cases,
    }


SECTIONS = ROOT / "scripts" / "runtime_vector_sections"
SECTION_FILE = re.compile(r"runtime-[a-z0-9]+(-[a-z0-9]+)*\.json")


def _sections(directory: Path = SECTIONS, taken: frozenset[Path] = frozenset()) -> dict[Path, Any]:
    """The modules in ``directory`` by the file each writes, in the order of their
    names. Each has ``FILE``, the name of its file in ``testdata/``
    (``runtime-<name>.json``), and ``vectors(gen)``, which is given this module
    and answers what the file holds. A name that starts with ``_`` isn't one."""
    found: dict[Path, Any] = {}
    for path in sorted(directory.glob("*.py")):
        if path.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"runtime_vector_sections.{path.stem}", path)
        if spec is None or spec.loader is None:
            raise SystemExit(f"{path.name}: cannot be loaded")
        section = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(section)
        name = str(section.FILE)
        if not SECTION_FILE.fullmatch(name):
            raise SystemExit(f"{path.name}: FILE {name!r} is not runtime-<name>.json")
        out = ROOT / "testdata" / name
        if out in found or out in taken:
            raise SystemExit(f"{path.name}: {name} is written by another section")
        found[out] = section
    return found


def section_files(directory: Path = SECTIONS, taken: frozenset[Path] = frozenset()) -> list[Path]:
    """The vector files of the modules in ``directory``, in the order of their
    names, without making what each holds."""
    return list(_sections(directory, taken))


def section_outputs(
    directory: Path = SECTIONS, taken: frozenset[Path] = frozenset()
) -> dict[Path, str]:
    """The vector files of the modules in ``directory``, in the order of their
    names, and what each holds."""
    return {
        out: render(section.vectors(sys.modules[__name__]))
        for out, section in _sections(directory, taken).items()
    }


def _builtin() -> dict[Path, Callable[[], str]]:
    """The vector files this module writes itself, each with what renders it."""
    return {
        OUT: render,
        POLICY_OUT: lambda: render(policy_vectors()),
        SCHEMAS_OUT: lambda: render(schemas_vectors()),
        JSON_OUT: lambda: render(json_vectors()),
        BASE64URL_OUT: lambda: render(base64url_vectors()),
        CONFIG_OUT: lambda: render(config_vectors()),
        INBOX_OUT: lambda: render(inbox_vectors()),
        EVENTS_OUT: lambda: render(events_vectors()),
        QUEUE_OUT: lambda: render(queue_vectors()),
        INBOUND_OUT: lambda: render(inbound_vectors()),
        ENVELOPES_OUT: lambda: render(envelope_vectors()),
        JOURNAL_OUT: lambda: render(journal_vectors()),
        BARE_OUT: lambda: render(bare_vectors()),
        RECEIVE_OUT: lambda: render(receive_vectors()),
        SETTLE_OUT: lambda: render(settle_vectors()),
        EFFECTS_OUT: lambda: render(effects_vectors()),
        MAKE_OUT: lambda: render(make_vectors()),
        DELIVER_OUT: lambda: render(deliver_vectors()),
        EMIT_OUT: lambda: render(emit_vectors()),
        NOTIFY_OUT: lambda: render(notify_vectors()),
        RETENTION_OUT: lambda: render(retention_vectors()),
        VIOLATIONS_OUT: lambda: render(violations_vectors()),
        FORGET_OUT: lambda: render(forget_vectors()),
        SAFETY_PURGE_OUT: lambda: render(safety_purge_vectors()),
        EXPIRE_OUT: lambda: render(expire_vectors()),
        STORE_SCHEMA_OUT: lambda: render(store_schema_vectors()),
        LOG_OUT: lambda: render(log_vectors()),
        HELD_OUT: lambda: render(held_vectors()),
    }


def output_names() -> set[str]:
    """The names of the files :func:`outputs` writes, from the list
    ``check_manifest`` reads (``scripts/runtime_vector_names.py``), which must be
    the files this script's own tables and its sections write."""
    spec = importlib.util.spec_from_file_location(
        "runtime_vector_names", ROOT / "scripts" / "runtime_vector_names.py"
    )
    if spec is None or spec.loader is None:
        raise SystemExit("scripts/runtime_vector_names.py cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    listed: set[str] = set(module.output_names(SECTIONS))
    builtin = _builtin()
    written = {path.name for path in builtin} | {
        path.name for path in _sections(taken=frozenset(builtin))
    }
    if written != listed:
        raise SystemExit(
            "scripts/runtime_vector_names.py lists other files than this script writes: "
            f"{sorted(written ^ listed)}"
        )
    return listed


def render_output(name: str) -> str:
    """What one vector file should hold, computed on its own."""
    builtin = {path.name: render_it for path, render_it in _builtin().items()}
    if name in builtin:
        return builtin[name]()
    for path, section in _sections(taken=frozenset(_builtin())).items():
        if path.name == name:
            return render(section.vectors(sys.modules[__name__]))
    raise SystemExit(f"{name} is not a file this script writes")


def outputs() -> dict[Path, str]:
    """Each vector file and what it should hold."""
    return {ROOT / "testdata" / name: render_output(name) for name in sorted(output_names())}


def main(argv: list[str]) -> int:
    for path, text in outputs().items():
        if "--check" not in argv:
            path.write_text(text, encoding="utf-8")
        elif path.read_text(encoding="utf-8") != text:
            print(
                f"{path.relative_to(ROOT)} is stale: run scripts/gen_runtime_vectors.py",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
