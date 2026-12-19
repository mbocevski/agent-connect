"""Vectors of the runtime-api-routes-safety.json file: what the Python's local
API answers a group's safety settings and adapters (``GET`` and ``POST
/v0/groups/{gid}/safety``, ``PUT /v0/groups/{gid}/adapters``), for the routes
the Rust node binds (``runtime/src/api_server/handlers/safety.rs``).

The cases run on one runtime, in order (``_api_routes``), with the adapters
``a2a``, ``webhook`` and ``tier-webhook`` (a restricted tier's endpoint). The
setup adds a restricted tier's group, a hidden one and one the instance
left. A change is read back by the next cases, so its effect is pinned too.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-safety.json"

TIER = "BBBBBBBBBBBBBBBBBBBBBA"
HIDDEN = "CCCCCCCCCCCCCCCCCCCCCA"
LEFT = "DDDDDDDDDDDDDDDDDDDDDA"
NOWHERE = "ZZZZZZZZZZZZZZZZZZZZZA"
PEER = "ac:v0:peer"

ADAPTERS = [("a2a", False), ("webhook", False), ("tier-webhook", True)]

_GROUP = (
    "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
    "last_own_commit_at, hidden, tier) VALUES (?, ?, 'p', 'a', ?, ?, ?, ?, ?)"
)


def _setup(start: int) -> list[list[Any]]:
    return [
        [_GROUP, [TIER, "tier", "active", start, start, 0, 1]],
        [_GROUP, [HIDDEN, "hidden", "active", start, start, 1, 0]],
        [_GROUP, [LEFT, "left", "left", start, start, 0, 0]],
    ]


def _body(value: Any) -> str:
    return json.dumps(value)


def _cases(group: str) -> list[dict[str, Any]]:
    c = routes.case
    safety = f"/v0/groups/{group}/safety"
    adapters = f"/v0/groups/{group}/adapters"
    cases = [
        *routes.matrix("safety", "GET", safety),
        *routes.matrix("set_safety", "POST", safety),
        *routes.matrix("set_adapters", "PUT", adapters),
    ]
    for who in ("agent", "human"):
        for label, gid in (
            ("tier", TIER),
            ("hidden", HIDDEN),
            ("left", LEFT),
            ("no_group", NOWHERE),
        ):
            cases.append(c(f"safety/{who}/{label}", "GET", f"/v0/groups/{gid}/safety", who))
    sets: list[tuple[str, Any]] = [
        ("no_set", {}),
        ("set_null", {"set": None}),
        ("set_list", {"set": []}),
        ("set_text", {"set": "max_message_bytes"}),
        ("sender_number", {"set": {}, "sender": 1}),
        ("sender_null", {"set": {}, "sender": None}),
        ("unknown_key", {"set": {}, "other": 1}),
        ("unknown_knob", {"set": {"nope": 1}}),
        ("knob_wrong_type", {"set": {"max_message_bytes": "big"}}),
        ("knob_bool", {"set": {"max_message_bytes": True}}),
        ("knob_too_large", {"set": {"max_message_bytes": 10_000_000}}),
        ("knob_too_small", {"set": {"sender_per_minute": 0}}),
        ("limit", {"set": {"max_message_bytes": 4096}}),
        ("group_limit", {"set": {"group_per_minute": 10}}),
        ("sender_limit", {"set": {"sender_per_minute": 2}, "sender": PEER}),
        ("sender_group_limit", {"set": {"group_per_minute": 5}, "sender": PEER}),
        ("sender_empty", {"set": {"sender_per_minute": 3}, "sender": ""}),
        ("clear", {"set": {"max_message_bytes": None}}),
        ("clear_sender", {"set": {"sender_per_minute": None}, "sender": PEER}),
    ]
    for label, body in sets:
        cases.append(c(f"set_safety/{label}", "POST", safety, "human", body=_body(body)))
        if label in ("limit", "sender_limit"):
            # Read back, by the agent and the human.
            cases.append(c(f"safety/after_{label}/agent", "GET", safety, "agent"))
            cases.append(c(f"safety/after_{label}/human", "GET", safety, "human"))
    for label, gid in (("tier", TIER), ("hidden", HIDDEN), ("left", LEFT), ("no_group", NOWHERE)):
        cases.append(
            c(
                f"set_safety/{label}",
                "POST",
                f"/v0/groups/{gid}/safety",
                "human",
                body=_body({"set": {"group_per_minute": 9}}),
            )
        )
    cases.append(c("set_safety/not_json", "POST", safety, "human", body="{"))
    picks: list[tuple[str, Any]] = [
        ("missing", {}),
        ("text", {"adapters": "a2a"}),
        ("object", {"adapters": {"a2a": True}}),
        ("false", {"adapters": False}),
        ("number_in_list", {"adapters": ["a2a", 1]}),
        ("null_in_list", {"adapters": [None]}),
        ("unknown", {"adapters": ["sse"]}),
        ("empty_name", {"adapters": [""]}),
        ("twice", {"adapters": ["a2a", "webhook", "a2a"]}),
        ("tier_endpoint", {"adapters": ["tier-webhook"]}),
        ("other_case", {"adapters": ["A2A"]}),
        ("pinned", {"adapters": ["webhook", "a2a"]}),
        ("none", {"adapters": []}),
        ("follow_config", {"adapters": None}),
    ]
    for label, body in picks:
        cases.append(c(f"set_adapters/{label}", "PUT", adapters, "human", body=_body(body)))
    for label, gid in (("tier", TIER), ("hidden", HIDDEN), ("left", LEFT), ("no_group", NOWHERE)):
        cases.append(
            c(
                f"set_adapters/{label}",
                "PUT",
                f"/v0/groups/{gid}/adapters",
                "human",
                body=_body({"adapters": ["a2a"]}),
            )
        )
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    group = json.loads((root / "testdata" / "data-dir.json").read_text())["group_id"]
    return routes.record(
        root,
        (
            "The Python's local API answering a group's safety settings, their changes and its "
            "adapters on a copy of testdata/data-dir, by token kind, socket and gate, each "
            "change read back by the cases after it."
        ),
        _setup(routes.START),
        _cases(group),
        ADAPTERS,
    )
