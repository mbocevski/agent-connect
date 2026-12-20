"""Vectors of the runtime-api-routes-invites.json file: what the Python's local
API answers the invite routes (``POST /v0/groups/{gid}/invites``, ``DELETE
/v0/invites/{invite_id}``, ``POST /v0/invites/inspect`` and ``POST
/v0/invites/accept``), for the routes the Rust node binds
(``runtime/src/api_server/handlers/invites.rs``).

The cases run on one runtime, in order (``_api_routes``), with no relay. No
case gets as far as the relay: one that did would wait out the runtime's
retries, and what the invites do there is the invite vectors'
(``runtime-group-invite-api.json``). So the admission cases of the routes
that would reach it carry a body refused past admission.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-invites.json"

TIER = "BBBBBBBBBBBBBBBBBBBBBA"
HIDDEN = "CCCCCCCCCCCCCCCCCCCCCA"
LEFT = "DDDDDDDDDDDDDDDDDDDDDA"
NOWHERE = "ZZZZZZZZZZZZZZZZZZZZZA"
# An invite link for another relay, and one for this runtime's.
OTHER_RELAY = "https://relay.example.org/i/abc#v=0&s=xyz"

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
    create = f"/v0/groups/{group}/invites"
    bad_create: list[tuple[str, Any]] = [
        ("inviter_name_number", {"inviter_name": 1}),
        ("replica_text", {"replica": "yes"}),
        ("instance_without_replica", {"instance": "abc"}),
        ("instance_number", {"replica": True, "instance": 1}),
        ("pinned_only_text", {"pinned_only": "yes"}),
        ("no_fallback_number", {"no_fallback": 1}),
        ("or_introduced_null", {"or_introduced": None}),
        ("ttl_text", {"ttl_secs": "60"}),
        ("ttl_zero", {"ttl_secs": 0}),
        ("ttl_past_a_week", {"ttl_secs": 7 * 86_400 + 1}),
        ("ttl_float", {"ttl_secs": 60.0}),
        ("max_uses_bool", {"max_uses": True}),
    ]
    cases = [
        *routes.matrix("create_invite", "POST", create, _body({"ttl_secs": 0})),
        *routes.matrix("revoke", "DELETE", "/v0/invites/inv-none"),
        *routes.matrix("inspect", "POST", "/v0/invites/inspect"),
        *routes.matrix("accept", "POST", "/v0/invites/accept"),
    ]
    for who in ("agent", "human"):
        for label, body in bad_create:
            cases.append(c(f"create_invite/{who}/{label}", "POST", create, who, body=_body(body)))
        human_only = [] if who == "human" else [("replica", {"replica": True})]
        for label, body in (
            *human_only,
            ("pinned_only", {"pinned_only": True}),
            ("no_fallback", {"no_fallback": True}),
            ("or_introduced", {"or_introduced": True}),
        ):
            cases.append(c(f"create_invite/{who}/{label}", "POST", create, who, body=_body(body)))
        for label, gid in (
            ("tier", TIER),
            ("hidden", HIDDEN),
            ("left", LEFT),
            ("no_group", NOWHERE),
        ):
            cases.append(
                c(f"create_invite/{who}/{label}", "POST", f"/v0/groups/{gid}/invites", who)
            )
        cases.append(c(f"revoke/{who}/unknown", "DELETE", "/v0/invites/inv-unknown", who))
        for label, body in (
            ("no_url", {}),
            ("url_number", {"url": 1}),
            ("not_a_link", {"url": "not a link"}),
            ("other_relay", {"url": OTHER_RELAY}),
        ):
            cases.append(
                c(f"inspect/{who}/{label}", "POST", "/v0/invites/inspect", who, body=_body(body))
            )
        for label, body in (
            ("no_url", {}),
            ("url_number", {"url": 1}),
            ("display_name_number", {"url": OTHER_RELAY, "display_name": 1}),
            ("rejoin_number", {"url": OTHER_RELAY, "rejoin": 1}),
            ("rejoin", {"url": OTHER_RELAY, "rejoin": group}),
            ("not_a_link", {"url": "not a link"}),
            ("other_relay", {"url": OTHER_RELAY}),
        ):
            cases.append(
                c(f"accept/{who}/{label}", "POST", "/v0/invites/accept", who, body=_body(body))
            )
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    group = json.loads((root / "testdata" / "data-dir.json").read_text())["group_id"]
    return routes.record(
        root,
        (
            "The Python's local API answering the invite routes on a copy of testdata/data-dir "
            "with no relay, by token kind, socket and gate."
        ),
        _setup(routes.START),
        _cases(group),
    )
