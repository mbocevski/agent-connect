"""Vectors of the runtime-api-routes-reads.json file: what the Python's local
API answers the reads (``GET /v0/status``, ``/v0/groups``, ``/v0/audit``,
``/v0/groups/{gid}/transcript`` and ``/v0/events`` as JSON), for the routes
the Rust node binds (``runtime/src/api_server/handlers/reads.rs``), and
what its parameter readers (``_str``, ``_int``, ``_opt_str``, ``_opt_bool``,
``_query_int``) answer, for ``runtime/src/api_server/params.rs``.

The cases run on one runtime, in order (``_api_routes``). The setup adds
groups the agent and the restricted tier's agent see differently (the
tier's, a hidden one, one of the tier's still hidden, one the instance
left), events of each audience, audit rows and a transcript.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import _api_routes as routes

from agentconnect.runtime import api
from agentconnect.runtime.errors import ApiError

FILE = "runtime-api-routes-reads.json"

TIER = "BBBBBBBBBBBBBBBBBBBBBA"
HIDDEN = "CCCCCCCCCCCCCCCCCCCCCA"
TIER_HIDDEN = "EEEEEEEEEEEEEEEEEEEEEA"
LEFT = "DDDDDDDDDDDDDDDDDDDDDA"
NOWHERE = "ZZZZZZZZZZZZZZZZZZZZZA"
# Past an i64: the Python's store can't bind it.
HUGE = "9223372036854775808"

_GROUP = (
    "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
    "last_own_commit_at, hidden, tier) VALUES (?, ?, 'p', 'a', ?, ?, ?, ?, ?)"
)
_EVENT = (
    "INSERT INTO events (group_id, type, data, at, event_id, agent_seq, restricted_seq, "
    "notified) VALUES (?, ?, ?, ?, ?, CASE WHEN ? THEN (SELECT COALESCE(MAX(agent_seq), 0) "
    "+ 1 FROM events) END, CASE WHEN ? THEN (SELECT COALESCE(MAX(restricted_seq), 0) + 1 "
    "FROM events) END, 0)"
)
_AUDIT = (
    "INSERT INTO audit (group_id, at, direction, sender, msg_id, kind, size, decision, "
    "reason, class) VALUES (?, ?, ?, 'ac:v0:peer', ?, 'message', ?, ?, ?, ?)"
)
_TRANSCRIPT = (
    "INSERT INTO transcript (group_id, at, direction, sender, msg_id, kind, inner, size) "
    "VALUES (?, ?, ?, 'ac:v0:peer', ?, 'message', ?, ?)"
)


def _setup(group: str, start: int) -> list[list[Any]]:
    rows: list[list[Any]] = [
        [_GROUP, [TIER, "tier", "active", start, start, 0, 1]],
        [_GROUP, [HIDDEN, "hidden", "active", start, start, 1, 0]],
        [_GROUP, [TIER_HIDDEN, "tier, hidden", "active", start, start, 1, 1]],
        [_GROUP, [LEFT, "left", "left", start, start, 0, 0]],
    ]
    events = [
        (group, "member_joined", True, False),
        (None, "relay_connected", True, False),
        (TIER, "member_joined", False, True),
        (HIDDEN, "knock_approved", False, False),
        (group, "message_held", False, False),
        (group, "member_left", True, False),
    ]
    for i, (gid, kind, agent, restricted) in enumerate(events):
        data = json.dumps({"n": i, "note": "café"})
        rows.append([_EVENT, [gid, kind, data, start + i, f"ev-{i}", agent, restricted]])
    for i, (gid, decision, cls) in enumerate(
        [
            (group, "deliver", "decision"),
            (TIER, "hold", "decision"),
            (group, "reject", "security"),
            (group, "deliver", "decision"),
        ]
    ):
        rows.append([_AUDIT, [gid, start + i, "in", f"m-{i}", 10 + i, decision, "r", cls]])
    rows.append(
        [
            "INSERT INTO audit_suppressed (group_id, sender, decision, count, first_at, "
            "last_at) VALUES (?, 'ac:v0:peer', 'reject', 3, ?, ?)",
            [group, start, start + 5],
        ]
    )
    for i, gid in enumerate([group, TIER, group]):
        inner = json.dumps({"parts": [{"kind": "text", "text": f"hello {i}"}]})
        rows.append([_TRANSCRIPT, [gid, start + i, "in", f"t-{i}", inner, len(inner)]])
    return rows


def _cases(group: str) -> list[dict[str, Any]]:
    c = routes.case
    bad_after = {"status": 400, "code": "bad_request"}
    cases = [
        *routes.matrix("status", "GET", "/v0/status"),
        c("status/body_not_json", "GET", "/v0/status", body="x"),
        c("status/body_not_an_object", "GET", "/v0/status", body="[]"),
        *routes.matrix("groups", "GET", "/v0/groups"),
        *routes.matrix("audit", "GET", "/v0/audit"),
        c("audit/group", "GET", f"/v0/audit?group={group}", "human"),
        c("audit/tier_group", "GET", f"/v0/audit?group={TIER}", "human"),
        c("audit/empty_group", "GET", "/v0/audit?group=", "human"),
        c("audit/after", "GET", "/v0/audit?after=2", "human"),
        c("audit/after_empty", "GET", "/v0/audit?after=", "human"),
        c("audit/after_last_wins", "GET", "/v0/audit?after=9&after=1", "human"),
        c("audit/after_padded", "GET", "/v0/audit?after=0001", "human"),
        c("audit/after_negative", "GET", "/v0/audit?after=-1", "human"),
        c("audit/after_word", "GET", "/v0/audit?after=x", "human"),
        c("audit/after_encoded", "GET", "/v0/audit?after=%31", "human"),
        c(
            "audit/after_huge",
            "GET",
            f"/v0/audit?after={HUGE}",
            "human",
            kind=routes.RUST_DIFFERS,
            rust={**bad_after, "message": "after must be a non-negative integer"},
        ),
        *routes.matrix("transcript", "GET", f"/v0/groups/{group}/transcript"),
        c("transcript/after", "GET", f"/v0/groups/{group}/transcript?after=1", "human"),
        c("transcript/after_word", "GET", f"/v0/groups/{group}/transcript?after=x", "human"),
        c("transcript/tier_group", "GET", f"/v0/groups/{TIER}/transcript", "human"),
        c("transcript/left_group", "GET", f"/v0/groups/{LEFT}/transcript", "human"),
        c("transcript/no_group", "GET", f"/v0/groups/{NOWHERE}/transcript", "human"),
        c(
            "transcript/no_group_after_word",
            "GET",
            f"/v0/groups/{NOWHERE}/transcript?after=x",
            "human",
        ),
        c(
            "transcript/query_gid_ignored",
            "GET",
            f"/v0/groups/{NOWHERE}/transcript?gid={group}",
            "human",
        ),
        c(
            "transcript/after_huge",
            "GET",
            f"/v0/groups/{group}/transcript?after={HUGE}",
            "human",
            kind=routes.RUST_DIFFERS,
            rust={**bad_after, "message": "after must be a non-negative integer"},
        ),
        *routes.matrix("events", "GET", "/v0/events"),
    ]
    for who, socket in (("agent", "main"), ("human", "main"), ("restricted", "restricted")):
        for label, query in (
            ("after", "after=1"),
            ("after_empty", "after="),
            ("after_spaced", "after=%202"),
            ("after_word", "after=x"),
            ("group", f"group={group}"),
            ("tier_group", f"group={TIER}"),
            ("hidden_group", f"group={HIDDEN}"),
            ("no_group", f"group={NOWHERE}"),
            ("empty_group", "group="),
        ):
            cases.append(
                c(f"events/{who}/{label}", "GET", f"/v0/events?{query}", who, socket=socket)
            )
        cases.append(
            c(
                f"events/{who}/after_huge",
                "GET",
                f"/v0/events?after={HUGE}",
                who,
                socket=socket,
                kind=routes.RUST_DIFFERS,
                rust={**bad_after, "message": "malformed request"},
            )
        )
        cases.append(
            c(
                f"events/{who}/stream",
                "GET",
                "/v0/events",
                who,
                socket=socket,
                accept="text/event-stream",
                kind=routes.NOT_PORTED,
            )
        )
    return cases


# The readers' inputs: a body, the field, and the default where the reader
# takes one.
_READS: list[tuple[str, str, Any]] = [
    ("str", "{}", "a"),
    ("str", "{}", None),
    ("str", '{"k": "v"}', None),
    ("str", '{"k": ""}', "a"),
    ("str", '{"k": null}', "a"),
    ("str", '{"k": 1}', None),
    ("str", '{"k": true}', None),
    ("str", '{"k": ["v"]}', None),
    ("int", "{}", 7),
    ("int", '{"k": 0}', 7),
    ("int", '{"k": -3}', 7),
    ("int", '{"k": 9223372036854775807}', 7),
    ("int", '{"k": 1.0}', 7),
    ("int", '{"k": true}', 7),
    ("int", '{"k": null}', 7),
    ("int", '{"k": "1"}', 7),
    ("opt_str", "{}", None),
    ("opt_str", '{"k": null}', None),
    ("opt_str", '{"k": "v"}', None),
    ("opt_str", '{"k": 0}', None),
    ("opt_bool", "{}", None),
    ("opt_bool", '{"k": null}', None),
    ("opt_bool", '{"k": false}', None),
    ("opt_bool", '{"k": 0}', None),
    ("opt_bool", '{"k": "true"}', None),
]

_QUERY_INTS = ["", "0", "7", "0042", "-1", "+1", " 1", "1 ", "x", "1.5", "9223372036854775807"]


def _readers() -> dict[str, Any]:
    def run(f: Any) -> dict[str, Any]:
        try:
            return {"value": f()}
        except ApiError as e:
            return {"error": {"status": e.status, "code": e.code, "message": str(e)}}

    fields = []
    for reader, body, default in _READS:
        data = json.loads(body)
        if reader == "str":
            out = run(lambda d=data, f=default: api._str(d, "k", f))
        elif reader == "int":
            out = run(lambda d=data, f=default: api._int(d, "k", f))
        elif reader == "opt_str":
            out = run(lambda d=data: api._opt_str(d, "k"))
        else:
            out = run(lambda d=data: api._opt_bool(d, "k"))
        fields.append({"reader": reader, "body": body, "default": default, **out})
    queries = [
        {"raw": raw, **run(lambda raw=raw: api._query_int({"k": raw}, "k"))} for raw in _QUERY_INTS
    ]
    queries.append({"raw": None, **run(lambda: api._query_int({}, "k"))})
    return {"fields": fields, "query_ints": queries}


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    group = json.loads((root / "testdata" / "data-dir.json").read_text())["group_id"]
    out = routes.record(
        root,
        (
            "The Python's local API answering the reads (status, groups, audit, transcript, "
            "events as JSON) on a copy of testdata/data-dir, by token kind, socket and gate; "
            "and its parameter readers."
        ),
        _setup(group, routes.START),
        _cases(group),
    )
    out["readers"] = _readers()
    return out
