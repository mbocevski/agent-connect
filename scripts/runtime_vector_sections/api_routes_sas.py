"""Vectors of the runtime-api-routes-sas.json file: what the Python's local API
answers the human's short-code routes (``POST
/v0/groups/{gid}/members/{identity}/sas``, a run's ``GET``,
``peer-started``, ``cancel`` and ``labels``, ``POST
/v0/groups/{gid}/sas/mismatch`` and ``POST
/v0/groups/{gid}/members/{identity}/verify``), for the routes the Rust node
binds (``runtime/src/api_server/handlers/sas.rs``).

The cases run on one runtime, in order (``_api_routes``), with no relay.
The fixture's group has a peer in the store. A run started draws its id
from the runtime's randomness, which the two runtimes don't draw alike, so
no case starts one: the cases are each route's admission, what it refuses,
the runs it doesn't know, and the human's mark taken off. What a run does
is the SAS vectors'. The mismatch, which leaves the group, is last.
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

FILE = "runtime-api-routes-sas.json"

LEFT = "DDDDDDDDDDDDDDDDDDDDDA"
NOWHERE = "ZZZZZZZZZZZZZZZZZZZZZA"


def _who(label: str) -> str:
    digest = hashlib.sha256(f"agentconnect/test/sas/{label}".encode()).digest()
    return "ac:v0:" + base64.urlsafe_b64encode(digest).decode().rstrip("=")


PEER = _who("peer")


def _setup(start: int, group: str) -> list[list[Any]]:
    return [
        [
            "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
            "last_own_commit_at) VALUES (?, 'left', 'p', 'a', 'left', ?, ?)",
            [LEFT, start, start],
        ],
        [
            "INSERT INTO members (group_id, identity, role, verified, instances, verified_epoch) "
            "VALUES (?, ?, 'member', 1, ?, 0)",
            [group, PEER, json.dumps([{"instance_id": "5e1f0c2a9d3b7e64", "mailbox_id": "mb-p"}])],
        ],
    ]


def _body(value: Any) -> str:
    return json.dumps(value)


def _cases(group: str, me: str) -> list[dict[str, Any]]:
    c = routes.case
    g = f"/v0/groups/{group}"
    sas, verify = f"{g}/members/{PEER}/sas", f"{g}/members/{PEER}/verify"
    run = f"{g}/sas/runs/run-none"
    cases = [
        *routes.matrix("sas_start", "POST", sas, _body({"instance": 1})),
        *routes.matrix("sas_run", "GET", run),
        *routes.matrix("sas_peer_started", "POST", f"{run}/peer-started"),
        *routes.matrix("sas_cancel", "POST", f"{run}/cancel"),
        *routes.matrix("sas_labels", "POST", f"{run}/labels", _body({})),
        *routes.matrix("verify", "POST", verify, _body({"verified": "yes"})),
        # The mismatch's admission, its human case on a group that isn't
        # there: never refused for its body.
        *routes.matrix(
            "sas_mismatch", "POST", f"/v0/groups/{NOWHERE}/sas/mismatch", _body({"run": 1})
        ),
    ]
    h = "human"
    for label, body in (
        ("instance_number", {"instance": 1}),
        ("acknowledge_text", {"acknowledge": "yes"}),
        ("unknown_instance", {"instance": "0000000000000000"}),
    ):
        cases.append(c(f"sas_start/{label}", "POST", sas, h, body=_body(body)))
    for label, target in (
        ("self", f"{g}/members/{me}/sas"),
        ("left_group", f"/v0/groups/{LEFT}/members/{PEER}/sas"),
        ("no_group", f"/v0/groups/{NOWHERE}/members/{PEER}/sas"),
    ):
        cases.append(c(f"sas_start/{label}", "POST", target, h))
    for label, body in (
        ("self_number", {"self": 1, "peer": "b"}),
        ("peer_missing", {"self": "a"}),
        ("unknown_run", {"self": "a", "peer": "b"}),
    ):
        cases.append(c(f"sas_labels/{label}", "POST", f"{run}/labels", h, body=_body(body)))
    for label, target in (
        ("left_group", f"/v0/groups/{LEFT}"),
        ("no_group", f"/v0/groups/{NOWHERE}"),
    ):
        cases.append(c(f"sas_run/{label}", "GET", f"{target}/sas/runs/run-none", h))
        cases.append(c(f"sas_cancel/{label}", "POST", f"{target}/sas/runs/run-none/cancel", h))
    for label, body in (
        ("verified_text", {"verified": "yes"}),
        ("epoch", {"epoch": 3}),
        ("epoch_null", {"run": "r", "epoch": None}),
        ("no_run", {}),
        ("run_null", {"run": None}),
        ("run_number", {"run": 1}),
        ("unknown_run", {"run": "run-none"}),
        ("unmark_run_number", {"verified": False, "run": 1}),
        ("unmark", {"verified": False}),
    ):
        cases.append(c(f"verify/{label}", "POST", verify, h, body=_body(body)))
    for label, target in (
        ("self", f"{g}/members/{me}/verify"),
        ("not_a_member", f"{g}/members/{_who('stranger')}/verify"),
        ("left_group", f"/v0/groups/{LEFT}/members/{PEER}/verify"),
    ):
        cases.append(c(f"verify/{label}", "POST", target, h, body=_body({"verified": False})))
    # Last: the mismatch leaves the fixture's group.
    for label, body in (("run_number", {"run": 1}), ("no_run", {})):
        cases.append(c(f"sas_mismatch/{label}", "POST", f"{g}/sas/mismatch", h, body=_body(body)))
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    fixture = json.loads((root / "testdata" / "data-dir.json").read_text())
    return routes.record(
        root,
        (
            "The Python's local API answering the human's short-code routes on a copy of "
            "testdata/data-dir with no relay, by token kind, socket and gate, the mismatch "
            "that leaves the group last."
        ),
        _setup(routes.START, fixture["group_id"]),
        _cases(fixture["group_id"], fixture["identity"]),
    )
