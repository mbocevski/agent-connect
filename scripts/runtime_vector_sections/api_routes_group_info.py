"""Vectors of the runtime-api-routes-group-info.json file: what the Python's
local API answers ``GET /v0/groups/{gid}`` (``ApiServer._group_info``,
``Engine.group_info`` and ``AgentApi.group_info``), for the route the Rust
node binds (``runtime/src/api_server/handlers/groups.rs``) and the node's
view (``runtime/src/node/api/group_info.rs``).

The cases run on one runtime, in order (``_api_routes``), with the adapters
``a2a``, ``webhook`` and ``tier-webhook``. The setup gives the fixture's
group peers of every kind (verified with and without the epoch, an instance
joined since, one a rule connected, one the listing named, one with a card,
instances whose stored keys aren't sorted), a leave under way, and groups
the agent sees differently: a hidden one, the restricted tier's, and one
the instance left whose origin is stored. Only the fixture's group has a
state in the core: the human's view of the setup's other active groups,
which reads it, isn't asked for. The restricted tier's view of a group it
holds is ``runtime-api-routes-group-info-tier.json``'s.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-group-info.json"

TIER = "BBBBBBBBBBBBBBBBBBBBBA"
HIDDEN = "CCCCCCCCCCCCCCCCCCCCCA"
LEFT = "DDDDDDDDDDDDDDDDDDDDDA"
NOWHERE = "ZZZZZZZZZZZZZZZZZZZZZA"

ADAPTERS = [("a2a", False), ("webhook", False), ("tier-webhook", True)]

_GROUP = (
    "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
    "last_own_commit_at, hidden, tier, origin, adapters) "
    "VALUES (?, ?, 'p', 'a', ?, ?, ?, ?, ?, ?, ?)"
)
_MEMBER = (
    "INSERT INTO members (group_id, identity, display_name, role, verified, instances, "
    "verified_epoch) VALUES (?, ?, ?, ?, ?, ?, ?)"
)


def who(label: str) -> str:
    """An identity of the test's, its key derived from ``label``."""
    digest = hashlib.sha256(f"agentconnect/test/group-info/{label}".encode()).digest()
    return "ac:v0:" + base64.urlsafe_b64encode(digest).decode().rstrip("=")


def _instance(n: int, label: str, epoch: int | None) -> dict[str, Any]:
    """An instance as the store keeps it, its keys in an order that isn't
    sorted."""
    out: dict[str, Any] = {"mailbox_id": f"mb-{label}", "instance_id": f"{n:016x}"}
    if epoch is not None:
        out["joined_epoch"] = epoch
    return out


def setup(start: int, group: str) -> list[list[Any]]:
    verified, unknown_epoch, auto, listed = (
        who("verified"),
        who("unknown"),
        who("auto"),
        who("listed"),
    )
    origin = json.dumps({"name": "desk", "kind": "knock", "directory": "directory.example.org"})
    return [
        [_GROUP, [TIER, "tier", "active", start, start, 0, 1, None, None]],
        [_GROUP, [HIDDEN, "hidden", "active", start, start, 1, 0, None, None]],
        [_GROUP, [LEFT, "left", "left", start, start, 0, 0, origin, json.dumps(["webhook"])]],
        [
            _MEMBER,
            [
                group,
                verified,
                "Vera",
                "admin",
                1,
                json.dumps(
                    [_instance(1, "v1", 0), _instance(2, "v2", 3), _instance(3, "v3", None)]
                ),
                1,
            ],
        ],
        [
            _MEMBER,
            [group, unknown_epoch, None, "member", 1, json.dumps([_instance(4, "u", 2)]), None],
        ],
        [_MEMBER, [group, auto, "Auto", "member", 0, json.dumps([_instance(5, "a", 1)]), None]],
        [_MEMBER, [group, listed, None, "member", 0, json.dumps([_instance(6, "l", 0)]), 4]],
        [_MEMBER, [LEFT, listed, None, "member", 0, json.dumps([]), None]],
        [
            "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, "
            "rule_hash, approved_at, mailbox_id) VALUES (?, ?, 'pinned', 'pin', 'knock', "
            "'req-a', 'h1', ?, 'mb-a')",
            [group, auto, start],
        ],
        [
            "INSERT INTO agent_cards (group_id, identity, card) VALUES (?, ?, ?)",
            [group, auto, json.dumps({"name": "Auto's agent", "skills": [], "description": "x"})],
        ],
        [
            "INSERT INTO listed_peers (group_id, identity, directory, name, owner_domain, "
            "owner_state, listing_sha256, recorded_at) VALUES (?, ?, 'directory.example.org', "
            "'desk', 'example.org', 'verified', 'aa', ?)",
            [group, listed, start],
        ],
        ["INSERT INTO kv (key, value) VALUES (?, '1')", [f"leaving/{group}"]],
        ["INSERT INTO kv (key, value) VALUES (?, ?)", [f"leaving_since/{group}", str(start)]],
        ["INSERT INTO kv (key, value) VALUES (?, 'x')", [f"leave_blocked/{group}"]],
    ]


def _cases(group: str) -> list[dict[str, Any]]:
    c = routes.case
    cases = [*routes.matrix("group_info", "GET", f"/v0/groups/{group}")]
    for label, gid, whose in (
        ("left", LEFT, ("agent", "human")),
        ("no_group", NOWHERE, ("agent", "human")),
        ("tier", TIER, ("agent",)),
        ("hidden", HIDDEN, ("agent",)),
    ):
        for w in whose:
            cases.append(c(f"group_info/{w}/{label}", "GET", f"/v0/groups/{gid}", w))
    for label, gid in (("own", group), ("hidden", HIDDEN), ("left", LEFT), ("no_group", NOWHERE)):
        cases.append(
            c(
                f"group_info/restricted/{label}",
                "GET",
                f"/v0/groups/{gid}",
                "restricted",
                socket="restricted",
            )
        )
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    group = json.loads((root / "testdata" / "data-dir.json").read_text())["group_id"]
    return routes.record(
        root,
        (
            "The Python's local API answering a group's view on a copy of testdata/data-dir, "
            "its group given peers of every kind and a leave under way, by token kind, socket "
            "and gate."
        ),
        setup(routes.START, group),
        _cases(group),
        ADAPTERS,
    )
