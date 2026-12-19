"""Vectors of the runtime-api-routes-groups.json file: what the Python's local
API answers the routes that make and change a group (``POST /v0/groups``,
``POST /v0/groups/{gid}/policy``, ``.../members/{identity}/role``,
``.../owner``, ``.../members/{identity}/remove``, ``.../leave`` and
``.../stay``), for the routes the Rust node binds
(``runtime/src/api_server/handlers/groups.rs``).

The cases run on one runtime, in order (``_api_routes``), with no relay: a
change the routes queue waits in the outbox. Both runtimes draw a new
group's id from the fixture's seeded randomness alike, and its first draw is
the fixture's own group's: the first group asked for collides, the next ones
are made. Leaving the fixture's group, its only member, ends it: that case is
last, and the groups list after it shows it left and the others as they were.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-groups.json"

TIER = "BBBBBBBBBBBBBBBBBBBBBA"
HIDDEN = "CCCCCCCCCCCCCCCCCCCCCA"
LEFT = "DDDDDDDDDDDDDDDDDDDDDA"
NOWHERE = "ZZZZZZZZZZZZZZZZZZZZZA"
PEER = "ac:v0:peer"

_GROUP = (
    "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
    "last_own_commit_at, hidden, tier) VALUES (?, ?, 'p', 'a', ?, ?, ?, ?, ?)"
)


def _setup(start: int, group: str) -> list[list[Any]]:
    return [
        [_GROUP, [TIER, "tier", "active", start, start, 0, 1]],
        [_GROUP, [HIDDEN, "hidden", "active", start, start, 1, 0]],
        [_GROUP, [LEFT, "left", "left", start, start, 0, 0]],
        # The owner's close of the fixture's group waits for the human.
        ["INSERT INTO kv (key, value) VALUES (?, '1')", [f"close_pending/{group}"]],
    ]


def _body(value: Any) -> str:
    return json.dumps(value)


def _cases(group: str, me: str) -> list[dict[str, Any]]:
    c = routes.case
    g = f"/v0/groups/{group}"
    cases = [
        *routes.matrix("create_group", "POST", "/v0/groups", _body({"name": 3})),
        *routes.matrix("policy", "POST", f"{g}/policy", _body({"floor": 1})),
        *routes.matrix("role", "POST", f"{g}/members/{PEER}/role", _body({})),
        *routes.matrix("owner", "POST", f"{g}/owner", _body({})),
        *routes.matrix("remove", "POST", f"{g}/members/{PEER}/remove", _body({})),
        *routes.matrix("stay", "POST", f"/v0/groups/{TIER}/stay"),
        *routes.matrix("leave", "POST", f"/v0/groups/{NOWHERE}/leave"),
    ]
    for who in ("agent", "human"):
        # The human's policy beyond require_verified makes a group: the
        # agent's is refused first.
        beyond = [("policy_beyond", {"name": "n", "policy": {"floor": "moderated"}})]
        for label, body in (
            ("no_name", {}),
            ("name_null", {"name": None}),
            ("purpose_number", {"name": "n", "purpose": 1}),
            ("policy_list", {"name": "n", "policy": []}),
            ("verified_text", {"name": "n", "policy": {"require_verified": "yes"}}),
            *(beyond if who == "agent" else []),
        ):
            cases.append(
                c(f"create_group/{who}/{label}", "POST", "/v0/groups", who, body=_body(body))
            )
        for label, body in (
            ("empty", {}),
            ("verified_on", {"require_verified": True}),
            ("verified_text", {"require_verified": "yes"}),
            ("verified_and_more", {"require_verified": True, "floor": "free"}),
            ("floor", {"floor": "moderated"}),
            ("unknown_field", {"nope": 1}),
            ("same_again", {"require_verified": True}),
        ):
            cases.append(c(f"policy/{who}/{label}", "POST", f"{g}/policy", who, body=_body(body)))
        # The setup's groups have no state in the core, which the human's
        # change reaches: the agent's is refused before it.
        shown = [("tier", TIER), ("hidden", HIDDEN)] if who == "agent" else []
        for label, gid in (*shown, ("left", LEFT), ("no_group", NOWHERE)):
            cases.append(
                c(
                    f"policy/{who}/{label}",
                    "POST",
                    f"/v0/groups/{gid}/policy",
                    who,
                    body=_body({"require_verified": True}),
                )
            )
            cases.append(c(f"leave/{who}/{label}", "POST", f"/v0/groups/{gid}/leave", who))
    for label, identity, body in (
        ("role_number", PEER, {"role": 1}),
        ("role_unknown", PEER, {"role": "king"}),
        ("not_a_member", PEER, {"role": "admin"}),
        ("self", me, {"role": "member"}),
    ):
        cases.append(
            c(f"role/{label}", "POST", f"{g}/members/{identity}/role", "human", body=_body(body))
        )
    for label, body in (
        ("identity_number", {"identity": 1}),
        ("keep_admin_text", {"identity": PEER, "keep_admin": "yes"}),
        ("not_a_member", {"identity": PEER}),
        ("self", {"identity": me}),
    ):
        cases.append(c(f"owner/{label}", "POST", f"{g}/owner", "human", body=_body(body)))
    for label, identity, body in (
        ("not_a_member", PEER, {}),
        ("self", me, {}),
        ("instances_text", PEER, {"instances": "a"}),
        ("instances_numbers", PEER, {"instances": [1]}),
        ("instances_not_a_member", PEER, {"instances": ["a"]}),
    ):
        cases.append(
            c(
                f"remove/{label}",
                "POST",
                f"{g}/members/{identity}/remove",
                "human",
                body=_body(body),
            )
        )
    for label, gid in (("tier", TIER), ("hidden", HIDDEN), ("left", LEFT), ("no_group", NOWHERE)):
        cases.append(c(f"stay/{label}", "POST", f"/v0/groups/{gid}/stay", "human"))
        cases.append(
            c(
                f"remove/{label}",
                "POST",
                f"/v0/groups/{gid}/members/{PEER}/remove",
                "human",
                body=_body({}),
            )
        )
    # The seeded randomness's first group id is the fixture's: that create
    # collides, and the next ones make their groups.
    cases.append(
        c("create_group/human/collides", "POST", "/v0/groups", "human", body=_body({"name": "Ops"}))
    )
    cases.append(
        c(
            "create_group/human/made",
            "POST",
            "/v0/groups",
            "human",
            body=_body({"name": "Desk", "policy": {"floor": "moderated"}}),
        )
    )
    cases.append(
        c(
            "create_group/agent/made",
            "POST",
            "/v0/groups",
            "agent",
            body=_body({"name": "Ops", "policy": {"require_verified": True}}),
        )
    )
    cases.append(c("groups/after_made", "GET", "/v0/groups", "human"))
    # The owner's close waits for the human: the agent can't leave until the
    # human's stay. Then the fixture's group, its only member, ends with the
    # agent's leave: last.
    cases.append(c("leave/agent/close_pending", "POST", f"{g}/leave", "agent"))
    cases.append(c("stay/human/answers_the_close", "POST", f"{g}/stay", "human"))
    cases.append(c("leave/agent/sole_member", "POST", f"{g}/leave", "agent"))
    # The list after it: the fixture's group left, the others as they were.
    cases.append(c("groups/after_leave", "GET", "/v0/groups", "human"))
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    fixture = json.loads((root / "testdata" / "data-dir.json").read_text())
    return routes.record(
        root,
        (
            "The Python's local API answering the routes that make and change a group on a copy "
            "of testdata/data-dir with no relay, by token kind, socket and gate, the fixture's "
            "group left last."
        ),
        _setup(routes.START, fixture["group_id"]),
        _cases(fixture["group_id"], fixture["identity"]),
    )
