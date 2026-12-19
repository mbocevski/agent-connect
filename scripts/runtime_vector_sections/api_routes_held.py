"""Vectors of the runtime-api-routes-held.json file: what the Python's local
API answers what waits for the human (``GET /v0/approvals``, and a held
message's ``GET /v0/approvals/messages/{hid}``, ``.../approve`` and
``.../reject``), for the routes the Rust node binds
(``runtime/src/api_server/handlers/held.rs``) and the node's approvals list
(``runtime/src/node/api/approvals.rs``).

The cases run on one runtime, in order (``_api_routes``), with no relay.
The setup holds an outbound and an inbound message, one past its window,
one set aside and one decided, and outbound ones in a restricted tier's
group and a hidden group; a join request waiting and one past its hour; a
knock waiting; and a connection a rule made, live, and one ended. The
human's list shows them all; the agent's only its own held sends in the
groups it sees, never the tier's or the hidden group's. An
approved outbound send is queued by the node's send path, which serves it
once the outbound holds land (``not_ported`` until then).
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

FILE = "runtime-api-routes-held.json"

TIER = "TTTTTTTTTTTTTTTTTTTTTA"
HIDDEN = "HHHHHHHHHHHHHHHHHHHHHA"


def _who(label: str) -> str:
    digest = hashlib.sha256(f"agentconnect/test/held/{label}".encode()).digest()
    return "ac:v0:" + base64.urlsafe_b64encode(digest).decode().rstrip("=")


PEER, JOINER, LATE, KNOCKER, AUTO, ENDED = (
    _who(x) for x in ("peer", "joiner", "late", "knocker", "auto", "ended")
)

_HELD = (
    "INSERT INTO held (hold_id, group_id, direction, sender, instance, msg_id, kind, size, "
    "task_id, inbox_seq, payload, created_at, expires_at, status) "
    "VALUES (?, ?, ?, ?, '', ?, 'a2a.message', ?, ?, NULL, ?, ?, ?, ?)"
)
_APPROVAL = (
    "INSERT INTO approvals (request_id, invite_id, group_id, request, identity, display_name, "
    "mailbox_id, received_at, status, instance_id) VALUES (?, 'inv-1', ?, 'e30', ?, ?, ?, ?, "
    "'pending', ?)"
)
_AUTO = (
    "INSERT INTO auto_connections (group_id, identity, rule, anchor, via, request_id, "
    "rule_hash, approved_at, mailbox_id, ended_at) VALUES (?, ?, 'pinned', 'pin', 'knock', ?, "
    "'h1', ?, ?, ?)"
)


def _setup(start: int, group: str, me: str) -> list[list[Any]]:
    inner = {
        "kind": "a2a.message",
        "to": ["*"],
        "body": {"parts": [{"kind": "text", "text": "hello"}]},
    }
    out = json.dumps({"inner": inner})
    window = start + 86_400
    group_row = (
        "INSERT INTO groups (group_id, name, purpose, adapter, status, created_at, "
        "last_own_commit_at, hidden, tier) VALUES (?, ?, 'p', 'a', 'active', ?, ?, ?, ?)"
    )
    return [
        [group_row, [TIER, "tier", start, start, 0, 1]],
        [group_row, [HIDDEN, "hidden", start, start, 1, 0]],
        # Held sends in groups the main agent doesn't see: never its to list.
        [_HELD, ["h-tier", TIER, "out", me, "m-tier", 42, None, out, start, window, "pending"]],
        [_HELD, ["h-hidden", HIDDEN, "out", me, "m-hid", 42, None, out, start, window, "pending"]],
        [_HELD, ["h-out", group, "out", me, "m-out", 40, None, out, start, window, "pending"]],
        [_HELD, ["h-in", group, "in", PEER, "m-in", 30, "task-1", None, start, window, "pending"]],
        [
            _HELD,
            ["h-old", group, "out", me, "m-old", 20, None, out, start - 10, start - 1, "pending"],
        ],
        [_HELD, ["h-aside", group, "in", PEER, "m-aside", 10, None, None, start, window, "failed"]],
        [_HELD, ["h-done", group, "in", PEER, "m-done", 10, None, None, start, window, "approved"]],
        [_APPROVAL, ["rq-1", group, JOINER, "Jo", "mb-j", start - 60, "0011223344556677"]],
        [_APPROVAL, ["rq-late", group, LATE, "La", "mb-l", start - 7_200, None]],
        [
            "INSERT INTO trust_rules (name, kind, enabled, created_at, changed_at, caps, "
            "profile, purpose, fields) VALUES ('pinned', 'pinned', 1, ?, ?, ?, 'standard', NULL, "
            "?)",
            [
                start,
                start,
                json.dumps(
                    {
                        "lifetime_secs": None,
                        "new_per_day": 20,
                        "new_per_hour": 5,
                        "open_at_once": 9,
                    },
                    sort_keys=True,
                ),
                json.dumps({"entries": [{"fingerprint": "0" * 32, "label": "x"}]}, sort_keys=True),
            ],
        ],
        [_AUTO, [group, AUTO, "rq-auto", start - 100, "mb-a", None]],
        [_AUTO, [group, ENDED, "rq-ended", start - 200, "mb-e", start - 50]],
        [
            "INSERT INTO doors (door_id, directory, name, secret, expires_at, created_at, state) "
            "VALUES ('d-alice', 'directory.example.org', 'alice', NULL, ?, ?, 'published')",
            [start + 3_600, start],
        ],
        [
            "INSERT INTO knock_requests (request_id, knock_id, door_id, directory, name, "
            "identity, mailbox_id, kp_ref, display_name, note, ts, lapses_at, received_at, "
            "status) VALUES ('kn-1', 'k-1', 'd-alice', 'directory.example.org', 'alice', ?, "
            "'mb-k', 'kp-1', 'Kay', 'hello', ?, ?, ?, 'pending')",
            [KNOCKER, start, start + 3_600, start],
        ],
    ]


def _cases() -> list[dict[str, Any]]:
    c = routes.case
    m = "/v0/approvals/messages"
    cases = [
        *routes.matrix("list_approvals", "GET", "/v0/approvals"),
        *routes.matrix("held_message", "GET", f"{m}/h-none"),
        *routes.matrix("approve_message", "POST", f"{m}/h-none/approve"),
        *routes.matrix("reject_message", "POST", f"{m}/h-none/reject"),
    ]
    h = "human"
    for hid in ("h-out", "h-in", "h-old", "h-aside", "h-done"):
        cases.append(c(f"held_message/{hid}", "GET", f"{m}/{hid}", h))
    for hid in ("h-old", "h-aside", "h-done"):
        cases.append(c(f"approve_message/{hid}", "POST", f"{m}/{hid}/approve", h))
        cases.append(c(f"reject_message/{hid}", "POST", f"{m}/{hid}/reject", h))
    cases += [
        c("reject_message/h-in", "POST", f"{m}/h-in/reject", h),
        c("reject_message/h-in_again", "POST", f"{m}/h-in/reject", h),
        c("list_approvals/human/after_reject", "GET", "/v0/approvals", h),
        c("list_approvals/agent/after_reject", "GET", "/v0/approvals", "agent"),
        # Queued by the node's send path once the outbound holds land.
        c(
            "approve_message/h-out",
            "POST",
            f"{m}/h-out/approve",
            h,
            kind=routes.NOT_PORTED,
        ),
    ]
    return cases


def vectors(gen: Any) -> dict[str, Any]:
    root = Path(gen.ROOT)
    fixture = json.loads((root / "testdata" / "data-dir.json").read_text())
    return routes.record(
        root,
        (
            "The Python's local API answering what waits for the human on a copy of "
            "testdata/data-dir, by token kind, socket and gate: held messages of every state, "
            "join requests, a knock and rule-made connections."
        ),
        _setup(routes.START, fixture["group_id"], fixture["identity"]),
        _cases(),
    )
