"""Vectors of the runtime-api-routes-connections.json file: what the Python's
local API answers the routes of the connections standing rules made and of
introductions (``GET /v0/trust/connections``, ``POST
/v0/trust/connections/revoke`` and ``.../revoke-introduced``, ``POST
/v0/trust/agent-introductions`` and ``POST /v0/groups/{gid}/introductions``),
for the routes the Rust node binds
(``runtime/src/api_server/handlers/connections.rs``).

The cases run on one runtime, in order (``_api_routes``), with standing
rules counting. The setup has a peer a pinned rule let into the fixture's
group and a second peer that peer introduced into another group; the cases
list the connections, refuse the bodies the handlers refuse, revoke the
introduced peer's connection and the first's, and let the agent ask for
introductions. A hidden group and a restricted tier's, where the agent's
introductions are allowed, refuse the main agent's as an unknown group
does. What the rule service then does is the trust vectors'
(``runtime-api.json``).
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

FILE = "runtime-api-routes-connections.json"

SECOND = "AAAAAAAAAAAAAAAAAAAAAA"
NOWHERE = "ZZZZZZZZZZZZZZZZZZZZZA"
HIDDEN = "HHHHHHHHHHHHHHHHHHHHHA"
TIER = "TTTTTTTTTTTTTTTTTTTTTA"

_AUTO = (
    "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, "
    "rule_hash, approved_at, mailbox_id, introducer) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)


def who(label: str) -> str:
    digest = hashlib.sha256(f"agentconnect/test/connections/{label}".encode()).digest()
    return "ac:v0:" + base64.urlsafe_b64encode(digest).decode().rstrip("=")


PEER, OTHER = who("peer"), who("other")


def _setup(start: int, group: str) -> list[list[Any]]:
    member = "INSERT INTO members (group_id, identity, role, instances) VALUES (?, ?, ?, ?)"
    return [
        [
            "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, "
            "profile, purpose, fields) VALUES ('pinned', 'pinned', 1, ?, ?, ?, 'standard', "
            "NULL, ?)",
            [
                start,
                start,
                json.dumps(
                    {
                        "lifetime_secs": None,
                        "new_per_day": 20,
                        "new_per_hour": 5,
                        "open_at_once": 10,
                    },
                    sort_keys=True,
                ),
                # A pin that isn't the peers': the rule matches neither now.
                json.dumps(
                    {"entries": [{"fingerprint": "0" * 32, "label": "someone else"}]},
                    sort_keys=True,
                ),
            ],
        ],
        [
            "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
            "last_own_commit_at) VALUES (?, 'second', 'p', 'a', 'active', ?, ?)",
            [SECOND, start, start],
        ],
        [
            member,
            [
                group,
                PEER,
                "member",
                '[{"instance_id": "5e1f0c2a9d3b7e64", "mailbox_id": "mb-peer"}]',
            ],
        ],
        [
            member,
            [
                SECOND,
                OTHER,
                "member",
                '[{"instance_id": "a07c3d91e2f45b68", "mailbox_id": "mb-other"}]',
            ],
        ],
        # Groups the main agent doesn't see, its introductions allowed there:
        # its introduction is refused as in an unknown group all the same.
        *(
            [
                "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
                "last_own_commit_at, hidden, tier) VALUES (?, ?, 'p', 'a', 'active', ?, ?, ?, ?)",
                [gid, gid[:1], start, start, hidden, tier],
            ]
            for gid, hidden, tier in ((HIDDEN, 1, 0), (TIER, 0, 1))
        ),
        *(
            [
                member,
                [
                    gid,
                    PEER,
                    "member",
                    '[{"instance_id": "5e1f0c2a9d3b7e64", "mailbox_id": "mb-peer"}]',
                ],
            ]
            for gid in (HIDDEN, TIER)
        ),
        [
            "INSERT INTO kv (key, value) VALUES ('introductions/agent_allowed', ?)",
            [json.dumps([HIDDEN, TIER])],
        ],
        [_AUTO, [group, PEER, "pinned", "pin", "knock", "req-peer", "h1", start, "mb-peer", None]],
        [
            _AUTO,
            [SECOND, OTHER, "pinned", "pin", "knock", "req-other", "h1", start, "mb-other", PEER],
        ],
    ]


def _body(value: Any) -> str:
    return json.dumps(value)


def _cases(group: str) -> list[dict[str, Any]]:
    c = routes.case
    revoke = "/v0/trust/connections/revoke"
    introduced = "/v0/trust/connections/revoke-introduced"
    allow = "/v0/trust/agent-introductions"
    intro = f"/v0/groups/{group}/introductions"
    cases = [
        *routes.matrix("trust_connections", "GET", "/v0/trust/connections"),
        *routes.matrix("trust_revoke", "POST", revoke, _body({})),
        *routes.matrix("trust_revoke_introduced", "POST", introduced, _body({})),
        *routes.matrix("agent_introductions", "POST", allow, _body({})),
        *routes.matrix("introduce", "POST", intro, _body({})),
    ]
    for label, body in (
        ("group_number", {"group_id": 1}),
        ("identity_number", {"group_id": group, "identity": 1}),
        ("all_text", {"group_id": group, "all_instances": "yes"}),
        ("abandon_null", {"group_id": group, "abandon": None}),
        ("no_connection", {"group_id": NOWHERE, "identity": PEER}),
    ):
        cases.append(c(f"trust_revoke/{label}", "POST", revoke, "human", body=_body(body)))
    for label, body in (
        ("extra", {"introducer": PEER, "expect": [], "x": 1}),
        ("introducer_number", {"introducer": 1, "expect": []}),
        ("expect_text", {"introducer": PEER, "expect": SECOND}),
        ("expect_numbers", {"introducer": PEER, "expect": [1]}),
        ("expect_wrong", {"introducer": PEER, "expect": []}),
        ("good", {"introducer": PEER, "expect": [SECOND]}),
    ):
        cases.append(
            c(f"trust_revoke_introduced/{label}", "POST", introduced, "human", body=_body(body))
        )
    cases.append(c("trust_connections/after_introduced", "GET", "/v0/trust/connections", "human"))
    cases.append(
        c(
            "trust_revoke/good",
            "POST",
            revoke,
            "human",
            body=_body({"group_id": group, "identity": PEER}),
        )
    )
    cases.append(c("trust_connections/after_revoke", "GET", "/v0/trust/connections", "human"))
    for label, body in (
        ("extra", {"group_id": group, "allow": True, "x": 1}),
        ("group_number", {"group_id": 1, "allow": True}),
        ("allow_text", {"group_id": group, "allow": "yes"}),
        ("no_group", {"group_id": NOWHERE, "allow": True}),
    ):
        cases.append(c(f"agent_introductions/{label}", "POST", allow, "human", body=_body(body)))
    for who_, body in (
        ("human", {"identity": 1}),
        ("human", {"identity": PEER, "x": 1}),
        ("human", {"identity": PEER, "confirm_stale": "yes"}),
        ("agent", {"identity": PEER}),
    ):
        label = "_".join(sorted(body)) + ("_bad" if who_ == "human" else "")
        cases.append(c(f"introduce/{who_}/{label}", "POST", intro, who_, body=_body(body)))
    cases.append(
        c(
            "agent_introductions/allow",
            "POST",
            allow,
            "human",
            body=_body({"group_id": group, "allow": True}),
        )
    )
    cases.append(
        c("introduce/agent/allowed", "POST", intro, "agent", body=_body({"identity": PEER}))
    )
    for label, gid in (("nowhere", NOWHERE), ("hidden", HIDDEN), ("tier", TIER)):
        path = f"/v0/groups/{gid}/introductions"
        cases.append(
            c(f"introduce/agent/{label}", "POST", path, "agent", body=_body({"identity": OTHER}))
        )
    cases.append(
        c(
            "introduce/human/not_a_member",
            "POST",
            intro,
            "human",
            body=_body({"identity": OTHER}),
        )
    )
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    group = json.loads((root / "testdata" / "data-dir.json").read_text())["group_id"]
    return routes.record(
        root,
        (
            "The Python's local API answering the routes of rule-made connections and "
            "introductions on a copy of testdata/data-dir with standing rules counting, by "
            "token kind, socket and gate, each change read back by the cases after it."
        ),
        _setup(routes.START, group),
        _cases(group),
        rules_active=True,
    )
