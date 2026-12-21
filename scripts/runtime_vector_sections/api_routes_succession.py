"""Vectors of the runtime-api-routes-succession.json file: what the Python's
local API answers the human's owner-succession routes (``GET
/v0/groups/{gid}/succession`` and ``POST
/v0/groups/{gid}/succession/{vote,withdraw,present}``), for the routes the
Rust node binds (``runtime/src/api_server/handlers/succession.rs``).

The cases run on one runtime, in order (``_api_routes``), with no relay. The
setup adds a group the human left; the fixture's group has the human as its
owner and only member, and succession off: a group can't be made with it on,
and turning it on is a commit that waits for a relay. So these cases pin the
routes' own work (admission, the vote's body, the refusals' mapping); what
the succession service does with a vote, in a group with succession on, is
the trust vectors' (``runtime-api.json``). A group row the core has no state
for is left out, as the groups' routes leave it out for the human: the
Python's catch-all answers its ``ValueError`` as a malformed request.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-succession.json"

LEFT = "DDDDDDDDDDDDDDDDDDDDDA"
NOWHERE = "ZZZZZZZZZZZZZZZZZZZZZA"
PEER = "ac:v0:peer"

_GROUP = (
    "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
    "last_own_commit_at, hidden, tier) VALUES (?, ?, 'p', 'a', ?, ?, ?, ?, ?)"
)


def _setup(start: int) -> list[list[Any]]:
    return [
        [_GROUP, [LEFT, "left", "left", start, start, 0, 0]],
    ]


def _body(value: Any) -> str:
    return json.dumps(value)


def _cases(group: str, me: str) -> list[dict[str, Any]]:
    c = routes.case
    g = f"/v0/groups/{group}/succession"
    cases = [
        *routes.matrix("succession", "GET", f"/v0/groups/{NOWHERE}/succession"),
        *routes.matrix("vote", "POST", f"{g}/vote", _body({"other": 1})),
        *routes.matrix("withdraw", "POST", f"/v0/groups/{NOWHERE}/succession/withdraw"),
        *routes.matrix("present", "POST", f"/v0/groups/{NOWHERE}/succession/present"),
        c("succession/group", "GET", g, "human"),
    ]
    for label, gid in (("left", LEFT), ("no_group", NOWHERE)):
        cases.append(c(f"succession/{label}", "GET", f"/v0/groups/{gid}/succession", "human"))
    for label, body in (
        ("empty", {}),
        ("other_key", {"new_owner": PEER, "other": 1}),
        ("old_owner_number", {"new_owner": PEER, "old_owner": 1}),
        ("old_owner_list", {"new_owner": PEER, "old_owner": []}),
        ("new_owner_number", {"new_owner": 1}),
        ("new_owner_null", {"new_owner": None}),
        ("old_owner_null", {"new_owner": PEER, "old_owner": None}),
        ("not_a_member", {"new_owner": PEER}),
        ("self", {"new_owner": me}),
        ("old_owner_wrong", {"new_owner": PEER, "old_owner": PEER}),
        ("old_owner_me", {"new_owner": PEER, "old_owner": me}),
    ):
        cases.append(c(f"vote/{label}", "POST", f"{g}/vote", "human", body=_body(body)))
    for label, gid in (("left", LEFT), ("no_group", NOWHERE)):
        for route in ("vote", "withdraw", "present"):
            body = _body({"new_owner": PEER}) if route == "vote" else ""
            cases.append(
                c(
                    f"{route}/{label}",
                    "POST",
                    f"/v0/groups/{gid}/succession/{route}",
                    "human",
                    body=body,
                )
            )
    cases += [
        c("withdraw/group", "POST", f"{g}/withdraw", "human"),
        c("present/group", "POST", f"{g}/present", "human"),
        c("succession/after", "GET", g, "human"),
    ]
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    fixture = json.loads((root / "testdata" / "data-dir.json").read_text())
    return routes.record(
        root,
        (
            "The Python's local API answering the human's owner-succession routes on a copy of "
            "testdata/data-dir with no relay, by token kind, socket and gate, succession off in "
            "the fixture's group."
        ),
        _setup(routes.START),
        _cases(fixture["group_id"], fixture["identity"]),
    )
