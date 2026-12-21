"""Vectors of the runtime-api-routes-deliveries.json file: what the Python's
local API answers the MCP host's deliveries routes (``GET /v0/deliveries``,
``POST /v0/deliveries/ack`` and ``.../release``) with its delivery queue as
the ``mcp`` adapter, for the routes the Rust node binds
(``runtime/src/api_server/handlers/deliveries.rs``).

The cases run on one runtime, in order (``_api_routes``), with no relay.
The setup queues three messages in the fixture's group, one addressing this
agent, and one in each of two other groups. No case waits: each poll asks for
``timeout=0``. A poll that leases messages answers a lease drawn at random,
fresh in each runtime (``drawn``); so the acks and releases here are of a
lease no poll answered, and what a real lease acks is pinned by the queue's
own vectors and the node's tests. The admission cases poll a group with
nothing queued, so they lease nothing.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

FILE = "runtime-api-routes-deliveries.json"

OTHER = "OOOOOOOOOOOOOOOOOOOOOA"
PLAIN = "PPPPPPPPPPPPPPPPPPPPPA"
EMPTY = "EEEEEEEEEEEEEEEEEEEEEA"

_ROW = (
    "INSERT INTO adapter_events (adapter, event_id, payload, group_id, addressed) "
    "VALUES ('mcp', ?, ?, ?, ?)"
)


def _payload(group: str, msg_id: str, text: str) -> str:
    """A queued message's payload as the store keeps it (keys sorted)."""
    return json.dumps(
        {
            "a2a": {"parts": [{"text": text}]},
            "event": "message",
            "group": {"id": group, "name": "Trip"},
            "msg_id": msg_id,
            "untrusted": True,
        },
        sort_keys=True,
    )


def _setup(group: str) -> list[list[Any]]:
    return [
        [_ROW, ["e-1", _payload(group, "m-1", "first"), group, 0]],
        [_ROW, ["e-2", _payload(group, "m-2", "to you"), group, 1]],
        [_ROW, ["e-3", _payload(group, "m-3", "third"), group, 0]],
        [_ROW, ["e-4", _payload(OTHER, "m-4", "elsewhere"), OTHER, 0]],
        [_ROW, ["e-5", _payload(PLAIN, "m-5", "to everyone"), PLAIN, 0]],
    ]


def _cases(group: str) -> list[dict[str, Any]]:
    c = routes.case
    a = "agent"
    empty = f"/v0/deliveries?group={EMPTY}&timeout=0"
    ack, release = "/v0/deliveries/ack", "/v0/deliveries/release"
    guessed = json.dumps({"lease": "guessed", "ids": ["1"]})
    cases = [
        *routes.matrix("deliveries", "GET", empty),
        *routes.matrix("deliveries_ack", "POST", ack, guessed),
        *routes.matrix("deliveries_release", "POST", release, guessed),
    ]
    for name, query in [
        ("addressed_only_2", "addressed_only=2"),
        ("addressed_only_yes", "addressed_only=yes"),
        ("timeout_x", "timeout=x"),
        ("timeout_negative", "timeout=-1"),
        ("timeout_61", "timeout=61"),
    ]:
        cases.append(c(f"deliveries/{name}", "GET", f"/v0/deliveries?{query}", a))
    lease = ("lease",)
    plain = f"/v0/deliveries?group={PLAIN}&timeout=0"
    cases += [
        # None of the plain group's messages addresses this agent: nothing
        # is leased until a poll takes any.
        c("deliveries/addressed_only/none", "GET", f"{plain}&addressed_only=1", a),
        c("deliveries/plain", "GET", plain, a, drawn=lease),
        # The fixture's group: its addressed message is among the oldest, so
        # the batch is all three; then nothing of the group is left.
        c(
            "deliveries/addressed_only",
            "GET",
            f"/v0/deliveries?group={group}&addressed_only=1&timeout=0",
            a,
            drawn=lease,
        ),
        c("deliveries/group/leased", "GET", f"/v0/deliveries?group={group}&timeout=0", a),
        c("deliveries/any", "GET", "/v0/deliveries?timeout=0", a, drawn=lease),
        c("deliveries/any/leased", "GET", "/v0/deliveries?timeout=0", a),
    ]
    for name, body in [
        ("not_a_lease", {"lease": "guessed", "ids": ["1", "007", "2"]}),
        ("empty_ids", {"lease": "guessed", "ids": []}),
        ("ids_a_string", {"lease": "guessed", "ids": "1"}),
        ("ids_not_digits", {"lease": "guessed", "ids": ["x"]}),
        ("ids_a_number", {"lease": "guessed", "ids": [1]}),
        ("ids_signed", {"lease": "guessed", "ids": ["-1"]}),
        ("ids_empty_string", {"lease": "guessed", "ids": [""]}),
        ("no_lease", {"ids": ["1"]}),
        ("lease_a_number", {"lease": 5, "ids": ["1"]}),
    ]:
        text = json.dumps(body)
        cases.append(c(f"deliveries_ack/{name}", "POST", ack, a, body=text))
        cases.append(c(f"deliveries_release/{name}", "POST", release, a, body=text))
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    fixture = json.loads((root / "testdata" / "data-dir.json").read_text())
    group = fixture["group_id"]
    return routes.record(
        root,
        (
            "The Python's local API answering the MCP host's deliveries routes on a copy of "
            "testdata/data-dir, its delivery queue the mcp adapter, by token kind, socket and "
            "gate: polls by group and addressed only, with a drawn lease, and acks and "
            "releases of a lease no poll answered."
        ),
        _setup(group),
        _cases(group),
        delivery_queue=True,
    )
